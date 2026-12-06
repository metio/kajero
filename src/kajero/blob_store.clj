;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.blob-store
  "A notebook's flat-file layout over kajero.blob/Blobs (ADR 0002, point
   6): each record is the blob under the path it has below a flat-file
   notebook, its signature the blob beside it with .sig appended, and
   layout.edn names the layout. Over an S3 bucket it is what `kajero sync`
   backs a notebook up to and restores it from.

   It is a replica, not a store a service writes to: it answers the
   reads and the Replica protocol, and refuses append!. A writer must see
   the entry's heads and land its revision atomically against them (ADR
   0002, point 4); object stores give no lock to do that under, so a
   notebook is served from a directory or SQLite and copied to a bucket.

   A put writes the signature before the record and the record only when
   its key is absent, so every record a reader lists carries the
   signature it was put with, and a sync cut off at any point leaves a
   copy holding fewer records, each whole and signed, never a record that
   reads as unsigned or a part of one.

   Only keys of the layout are read as records: entries/<entry>/revisions
   and observations, links and pages, each <name>.edn, where <entry> is a
   plain name. Another .edn key under entries/, links/ or pages/ is listed
   as a record that can not be read, so a sync from it is refused; keys
   outside those trees - layout.edn, checkpoints, signatures without a
   record - are no records."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [kajero.blob :as blob]
            [kajero.print :as kp]
            [kajero.record :as record]
            [kajero.revisions :as revs]
            [kajero.store :as store])
  (:import (java.nio.charset StandardCharsets)
           (java.util.concurrent Callable ExecutorService Executors Future TimeUnit)))

(set! *warn-on-reflection* true)

(def default-parallelism
  "How many blobs a listing reads at once."
  8)

(defn classify
  "What the key `k` holds: [:record kind] for a record of the layout,
   [:bad problem] for an .edn key under a record tree that is no record
   of the layout, nil for anything else."
  [k]
  (if-let [[_ e sub] (re-matches #"entries/([^/]+)/(revisions|observations)/[^/]+\.edn" k)]
    (if (store/plain-entry? e)
      [:record (if (= "revisions" sub) :revision :observation)]
      [:bad "the key names an entry directory that is not a plain name"])
    (if-let [[_ sub] (re-matches #"(links|pages)/[^/]+\.edn" k)]
      [:record (if (= "links" sub) :link :page)]
      (when (and (re-find #"^(entries|links|pages)/" k) (str/ends-with? k ".edn"))
        [:bad "the key fits no record of the layout"]))))

(defn- in-parallel
  "(f x) of every x of `xs`, in order, `n` at a time."
  [n f xs]
  (let [xs (vec xs)]
    (if (or (<= (long n) 1) (< (count xs) 2))
      (mapv f xs)
      (let [^ExecutorService pool (Executors/newFixedThreadPool (int (min (long n) (count xs))))]
        (try
          (let [futures (mapv (fn [x] (.submit pool ^Callable (fn [] (f x)))) xs)]
            (mapv (fn [^Future fu]
                    (try (.get fu)
                         (catch java.util.concurrent.ExecutionException e
                           (throw (or (.getCause e) e)))))
                  futures))
          (finally
            (.shutdownNow pool)
            (.awaitTermination pool 10 TimeUnit/SECONDS)))))))

(defn- read-item
  "The listing item of the record key `k` of `kind`, its signature read
   when `signed?`."
  [blobs kind k signed?]
  (try
    (if-let [bs (blob/fetch blobs k)]
      {:kind kind :key k :record (store/parse-record bs (when signed? (blob/fetch blobs (str k ".sig"))))}
      {:kind kind :key k :error "the record was listed but can not be fetched"})
    (catch Exception e
      {:kind kind :key k :error (or (ex-message e) (.getName (class e)))})))

(defn- read-records
  "The records under `prefix` of `kind`, read `n` at a time; unreadable
   ones are left out, as a directory's reader leaves out what it can not
   read."
  [blobs n kind prefix]
  (let [ks (blob/keys-under blobs prefix)
        sigs (into #{} (filter #(str/ends-with? % ".edn.sig")) ks)]
    (->> (filter #(= [:record kind] (classify %)) ks)
         (in-parallel n #(read-item blobs kind % (contains? sigs (str % ".sig"))))
         (keep :record)
         (vec))))

(defn- entry-prefix
  [entry sub]
  (when-not (store/plain-entry? entry)
    (throw (ex-info "an entry id that is not a plain name" {:reason :kajero/bad-entry})))
  (str "entries/" entry "/" sub "/"))

(defn layout-of
  "The layout of the notebook in `blobs`: what layout.edn names, else 1
   when it holds entries, else nil (no notebook)."
  [blobs]
  (if-let [bs (blob/fetch blobs store/layout-file)]
    (let [{:keys [layout]} (edn/read-string (String. ^bytes bs StandardCharsets/UTF_8))]
      (if (int? layout)
        layout
        (throw (ex-info (str store/layout-file " names no layout") {:reason :kajero/bad-layout}))))
    (when (seq (blob/keys-under blobs "entries/")) 1)))

(defn- refuse-append!
  []
  (throw (ex-info "a notebook in object storage is a replica: write to a directory or SQLite notebook and kajero sync it"
                  {:reason :kajero/replica-only})))

(defrecord BlobStore [blobs parallelism read-only?]
  store/Store
  (revisions [_ entry]
    (revs/ordered record/hash-of (read-records blobs parallelism :revision (entry-prefix entry "revisions"))))
  (observations [_ entry]
    (read-records blobs parallelism :observation (entry-prefix entry "observations")))
  (links [_ entry]
    (filterv #(or (= entry (:source %)) (= entry (:target %))) (read-records blobs parallelism :link "links/")))
  (entries [_]
    (into [] (comp (keep #(second (re-matches #"entries/([^/]+)/revisions/[^/]+\.edn" %)))
                   (filter store/plain-entry?)
                   (distinct))
          (blob/keys-under blobs "entries/")))
  (page-versions [_] (read-records blobs parallelism :page "pages/"))
  (append! [_ _ _ _] (refuse-append!))

  store/Inventory
  (inventory [_]
    ;; a record named by its hash is known by its name alone, so a sync
    ;; into a bucket lists keys instead of reading every object; a
    ;; revision named by :seq is read to learn its hash
    (let [ks (blob/keys-under blobs "")
          sigs (into #{} (filter #(str/ends-with? % ".edn.sig")) ks)
          recs (filter #(= :record (first (classify %))) ks)
          named (fn [k] (let [n (subs k (inc (str/last-index-of k "/")))]
                          (when (store/content-addressed-name? n) (subs n 0 (- (count n) 4)))))
          by-seq (remove named recs)]
      (into (into {} (map (fn [k] [(named k) (contains? sigs (str k ".sig"))])) (filter named recs))
            (keep (fn [{:keys [record]}] (when record [(record/hash-of record) (some? (:sig record))])))
            (in-parallel parallelism #(read-item blobs (second (classify %)) % (contains? sigs (str % ".sig"))) by-seq))))

  store/Replica
  (layout [_] (or (layout-of blobs) store/current-layout))
  (listing [_]
    (let [ks (blob/keys-under blobs "")
          sigs (into #{} (filter #(str/ends-with? % ".edn.sig")) ks)
          items (keep (fn [k] (when-let [[what x] (classify k)] [what x k])) ks)]
      (in-parallel parallelism
                   (fn [[what x k]]
                     (if (= :bad what)
                       {:kind :revision :key k :error x}
                       (read-item blobs x k (contains? sigs (str k ".sig")))))
                   items)))
  (put! [_ kind rec sig]
    (when read-only? (throw (ex-info "the notebook is open read-only" {:reason :kajero/read-only})))
    (when (and (= :revision kind) (= 1 (layout-of blobs))) (store/layout-refused!))
    (let [rec (dissoc rec :sig)
          k (store/record-key kind rec (record/hash-of rec))
          sk (str k ".sig")]
      (when (and (#{:revision :observation} kind) (not (store/plain-entry? (:entry rec))))
        (throw (ex-info "an entry id that is not a plain name" {:reason :kajero/bad-entry})))
      (if (blob/present? blobs k)
        (if (and sig (not (blob/present? blobs sk)) (= :written (blob/put-blob! blobs sk sig true)))
          :signed
          :present)
        (do
          ;; no record names this signature yet, so a signature already
          ;; under its key is left from a put cut off before its record
          (when sig (blob/put-blob! blobs sk sig false))
          (if (= :written (blob/put-blob! blobs k (.getBytes ^String (kp/edn-str rec) StandardCharsets/UTF_8) true))
            :added
            :present))))))

(defn open
  "The notebook in `blobs`. A missing one - no layout.edn and no entries
   - is created in layout 2 by writing layout.edn, or refused with
   :kajero/no-notebook when :read-only?. Option :parallelism, how many
   blobs a listing reads at once: default-parallelism."
  ([blobs] (open blobs nil))
  ([blobs {:keys [read-only? parallelism]}]
   (when-not (layout-of blobs)
     (when read-only?
       (throw (ex-info (str "no notebook at " (blob/describe blobs))
                       {:reason :kajero/no-notebook :path (blob/describe blobs)})))
     (blob/put-blob! blobs store/layout-file
                     (.getBytes (str (kp/edn-str {:layout store/current-layout}) "\n") StandardCharsets/UTF_8)
                     true))
   (->BlobStore blobs (or parallelism default-parallelism) (boolean read-only?))))

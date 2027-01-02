;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.replica
  "Copies of one notebook merge by taking the union of their records (ADR
   0002). Every record is immutable and named by its content hash, so
   copying the records a copy lacks is idempotent, the order of syncs does
   not matter, and two syncs in opposite directions leave both copies
   holding the same records. Two revisions written on the same base while
   the copies were apart both arrive; the entry is then forked, which
   kajero.revisions derives and nobody resolves but a writer.

   A record is copied only after it passed the checks a notebook vouches
   for: its name fits its content (the file name is its hash, or for a
   revision of layout 1 its :seq, below the directory of its entry; the
   hash column of a SQLite row is its hash), and its signature verifies
   against the receiving side's actors file. One record that fails refuses
   the whole sync before anything is written, so a tampered copy can not
   leak part of itself into another."
  (:require [clojure.string :as str]
            [kajero.blob :as blob]
            [kajero.record :as record]
            [kajero.revisions :as revs]
            [kajero.store :as store]
            [kajero.verify :as verify])
  (:import (java.util.concurrent Callable ExecutionException ExecutorService Executors Future TimeUnit)
           (java.util.concurrent.atomic AtomicBoolean)))

(def kinds
  "The kinds of records in the order a sync writes them: a revision before
   the observations of it, links and pages last."
  [:revision :observation :link :page])

(def problems-shown
  "The most problems a report lists one by one."
  100)

(defn- flat-name-problem
  "Why the flat-file path `key` does not fit the record `rec` of `kind`
   whose hash is `h`, or nil."
  [kind key rec h]
  (let [parts (str/split key #"/")
        n (peek parts)]
    (cond
      (and (#{:revision :observation} kind) (not= (nth parts 1 nil) (:entry rec)))
      "the record names another entry than the directory it lies in"

      (store/content-addressed-name? n)
      (when (not= n (str h ".edn")) "the file name is not the record's hash")

      (and (= :revision kind) (store/seq-name? n))
      (when (not= n (store/seq-file-name rec)) "the file name is not the revision's :seq")

      :else "the file name is neither a content hash nor a revision's :seq")))

(defn name-problem
  "Why the name a store keeps the record of `item` - see
   kajero.store/listing - under does not fit it, or nil. `h` is the
   record's hash. A revision or observation must name its entry by a
   plain name (kajero.store/plain-entry?), since a flat-file or bucket
   copy keeps it in a directory of that name."
  [{:keys [kind key record]} h]
  (cond
    (and (#{:revision :observation} kind) (not (store/plain-entry? (:entry record))))
    "the record's entry id is not a plain name"

    (str/includes? (str key) "/")
    (flat-name-problem kind key record h)

    :else (when (not= key h) "the stored hash is not the record's hash")))

(defn examine-items
  "Every item of a store/listing as {:kind :key :hash :record :verdict},
   with :scheme, :sshsig or the type of a composite, when its signature
   verifies, and with :problem when it must not be vouched for: unreadable, a name that
   does not fit, a signature that does not verify against the actors file
   of `verifier`, or - unless :allow-unsigned? - no signature at all.
   Unless :allow-unsigned?, a record the store read before its writer
   wrote its signature (:sig-pending?, see kajero.store/listing) is left
   out as not yet written, so a sync of a notebook a server writes to
   copies it on its next run rather than refusing it as unsigned."
  [items verifier {:keys [allow-unsigned?]}]
  (let [reg (verify/registry verifier)]
    (vec (for [{:keys [kind key record error sig-pending?] :as item} items
               :when (or allow-unsigned? (not sig-pending?))]
           (if error
             {:kind kind :key key :problem (str "the record can not be read: " error)}
             (let [h (record/hash-of record)
                   {v :signature :keys [scheme unjudged]} (verify/verdict verifier reg kind record h)
                   p (or (name-problem item h)
                         (case v
                           :bad-signature (if unjudged
                                            (str "the signature could not be judged: " unjudged)
                                            "the signature does not verify against the actors file")
                           :unsigned (when-not allow-unsigned? "the record carries no signature")
                           nil))]
               (cond-> {:kind kind :key key :hash h :record record :verdict v}
                 (= :verified v) (assoc :scheme (or scheme :sshsig))
                 p (assoc :problem p))))))))

(defn examine
  "Every record of `store`, examined as examine-items examines them."
  [s verifier opts]
  (examine-items (store/listing s) verifier opts))

(defn belongs?
  "Whether the record of `kind` travels with the entries `chosen`: a
   revision or observation of one of them, or a link between two of them.
   Pages are named selectors over the whole notebook, so none travels
   with a part of it."
  [chosen kind rec]
  (case kind
    (:revision :observation) (contains? chosen (:entry rec))
    :link (and (contains? chosen (:source rec)) (contains? chosen (:target rec)))
    false))

(defn- chosen-items
  "The items of a listing a sync with :select considers, and the entries
   `select` picked from them: the records belonging to those entries -
   see belongs? - and every unreadable item, which names no entry it could
   be told apart by and so refuses the sync as it would a whole one."
  [items select]
  (let [chosen (set (select (store/snapshot items)))]
    [chosen (filterv (fn [{:keys [kind record]}] (or (nil? record) (belongs? chosen kind record))) items)]))

(defn problem-report
  "The problems of `examined` as a report lists them."
  [examined]
  (let [ps (filterv :problem examined)]
    {:problems (count ps)
     :problem-records (mapv #(select-keys % [:kind :key :hash :problem]) (take problems-shown ps))}))

(defn fingerprint
  "The set of [kind hash signature-digest] of every readable record of
   `s`: what a checkpoint leaf commits to besides the verdict. Two stores
   with the same fingerprint hold the same records with the same
   signatures."
  [s]
  (into (sorted-set)
        (keep (fn [{:keys [kind record]}]
                (when record
                  [kind (record/hash-of record) (some-> ^bytes (:sig record) record/sha256)])))
        (store/listing s)))

(defn- wanted
  "The records of `examined` that `held` - {hash signed?} of the receiving
   store - lacks, or holds without the signature they carry; each hash
   once, its signed copy preferred, in the order of `kinds`. Revisions go
   shallowest :seq first, so every revision lands after the one it builds
   on: a sync cut off midway leaves each entry with a prefix of its
   history rather than with revisions whose base is missing, which would
   read as heads of a fork nobody wrote."
  [examined held]
  (let [best (reduce (fn [m {:keys [hash record] :as i}]
                       (if (and (contains? m hash) (or (:sig (:record (m hash))) (nil? (:sig record)))) m (assoc m hash i)))
                     {}
                     examined)
        by-kind (group-by :kind (vals best))]
    (for [k kinds
          {:keys [hash record] :as i} (sort-by (juxt #(or (:seq (:record %)) 0) :hash) (by-kind k))
          :when (or (not (contains? held hash)) (and (:sig record) (not (held hash))))]
      i)))

(defn levels
  "The records `todo`, in the order of `wanted`, cut into runs of one kind
   and, for revisions, one :seq: the records of a run need none of each
   other, and each one may need any record of an earlier run (a revision
   its base, an observation its revision)."
  [todo]
  (partition-by (fn [{:keys [kind record]}] [kind (when (= :revision kind) (or (:seq record) 0))]) todo))

(defn put-levels
  "(put x) of every record of `todo`, level by level (see levels), at
   most `n` at a time within a level and every put of a level returned
   before the next level starts. A put that throws stops the sync: no put
   starts after it, the puts already running are waited for, and the
   exception of the first failed put in the order of `todo` is thrown
   once none runs. So an interrupted sync
   leaves every level before the failing one whole and nothing of the
   levels after it, and each record whole with its signature, since
   store/put! writes the signature before the record. Returns the results
   in the order of `todo`."
  [n put todo]
  (let [n (long (or n 1))]
    (if (<= n 1)
      (mapv put todo)
      (let [^ExecutorService pool (Executors/newFixedThreadPool (int n))
            failed (AtomicBoolean. false)]
        (try
          (into []
                (mapcat
                 (fn [level]
                   (let [futures (mapv (fn [x]
                                         (.submit pool ^Callable
                                                  (fn []
                                                    (if (.get failed)
                                                      ::skipped
                                                      (let [done (volatile! false)]
                                                        (try (let [r (put x)] (vreset! done true) r)
                                                             (finally (when-not @done (.set failed true)))))))))
                                       level)
                         outcomes (mapv (fn [^Future f]
                                          (try {:value (.get f)}
                                               (catch ExecutionException e {:error (or (.getCause e) e)})))
                                        futures)]
                     (when-let [e (some :error outcomes)] (throw e))
                     (map :value outcomes))))
                (levels todo))
          (finally
            (.shutdownNow pool)
            (.awaitTermination pool 60 TimeUnit/SECONDS)))))))

(defn sync!
  "Copies every record and signature `from` holds that `to` lacks - see
   the namespace doc - and reports what it did: how many records of each
   kind were added, how many signatures were added to records `to` held
   unsigned, and the entries of `to` that are forked afterwards. With
   :dry-run? it writes nothing and reports what it would write. When any
   record of `from` fails its checks, nothing is written and the report
   lists the problems under :refused with :kajero/exit 1 in its metadata.
   `to` must be of layout 2; a store of layout 1 can not hold a fork and is
   refused with :kajero/layout-1. With :parallelism n above 1, the records
   of one level - see levels - are put n at a time, which only a `to`
   whose put! is safe to call from several threads may be given (see
   put-levels).

   :select, a function of a read-only store - see store/snapshot - to
   entry ids, copies a part: the entries it picks from the records `from`
   holds, with their revisions, observations and signatures, and the links
   whose source and target it both picks. Only those records are checked
   and counted, and the report carries how many entries were picked as
   :selected."
  [from to verifier {:keys [dry-run? parallelism select] :as opts}]
  (when (= 1 (store/layout to))
    (throw (ex-info "the receiving notebook names revisions by :seq; run kajero store migrate on it first"
                    {:reason :kajero/layout-1})))
  (let [items (store/listing from)
        [chosen items] (if select (chosen-items items select) [nil items])
        examined (examine-items items verifier opts)
        {:keys [problems] :as report} (problem-report examined)
        report (cond-> report select (assoc :selected (count chosen)))]
    (if (pos? (long problems))
      (with-meta (assoc report :refused true :dry-run? (boolean dry-run?)
                        :added {} :signed 0 :forked [])
        {:kajero/exit 1})
      (let [held (store/inventory to)
            todo (wanted examined held)
            put (fn [{:keys [kind hash record]}]
                  [kind (if dry-run?
                          (if (contains? held hash) :signed :added)
                          (store/put! to kind (dissoc record :sig) (:sig record)))
                   record])
            results (if dry-run? (mapv put todo) (put-levels parallelism put todo))
            added (frequencies (keep (fn [[kind r]] (when (= :added r) kind)) results))
            touched (into (sorted-set) (keep (fn [[kind _ rec]] (when (= :revision kind) (:entry rec)))) results)]
        (cond-> {:examined (count examined)
                 :added (into (sorted-map) added)
                 :signed (count (filter #(= :signed (second %)) results))
                 :present (- (count examined) (count results))
                 :forked (if dry-run?
                           []
                           (filterv #(revs/forked? (store/heads to %)) touched))
                 :dry-run? (boolean dry-run?)
                 :refused false}
          select (assoc :selected (count chosen)))))))

(def ^:private checkpoint-name #"[0-9A-Za-z]+-[0-9a-f]+\.checkpoint")

(def ^:private signature-suffixes
  "The signatures a checkpoint may carry: Ed25519 (.sig) and composite
   (.csig), see kajero.checkpoint."
  [".sig" ".csig"])

(defn newest-checkpoint
  "The name of the newest checkpoint the kajero.blob/Blobs `from` holds
   with a .sig or a .csig - a <time>-<root>.checkpoint, see
   kajero.checkpoint - or nil."
  [from]
  (let [ks (set (blob/keys-under from ""))]
    (last (sort (filter #(and (re-matches checkpoint-name %) (some (fn [s] (ks (str % s))) signature-suffixes)) ks)))))

(defn sync-checkpoint!
  "Copies the checkpoint `newest` of the kajero.blob/Blobs `from` - see
   newest-checkpoint - to the Blobs `to` unless it holds that checkpoint
   already: every signature `from` holds of it first, then the
   checkpoint only if absent, so `to` never holds a checkpoint without a
   signature. Nothing is
   checked here; a reader trusts a checkpoint only under its pinned key.
   Choose `newest` before the records are listed for the sync and copy
   it after they are synced: records are never removed, so a checkpoint
   signed before the listing covers only records the sync copied, while
   one a server signs during the sync may cover records it wrote after
   the listing. A sync cut off before the checkpoint leaves the older
   one, under which kajero store verify reports the records it covers as
   missing if any are. Returns {:checkpoint name :copied bool}, with
   :checkpoint nil when `newest` is nil."
  [from to newest {:keys [dry-run?]}]
  (cond
    (nil? newest) {:checkpoint nil :copied false}
    (blob/present? to newest) {:checkpoint newest :copied false}
    dry-run? {:checkpoint newest :copied false :would-copy true}
    :else (let [sigs (into {} (keep (fn [s] (when-let [b (blob/fetch from (str newest s))] [s b])))
                           signature-suffixes)
                body (blob/fetch from newest)]
            (when-not (and (seq sigs) body)
              (throw (ex-info (str "the checkpoint " newest " vanished while it was copied") {:reason :kajero/checkpoint-gone})))
            (doseq [[s b] sigs] (blob/put-blob! to (str newest s) b false))
            (blob/put-blob! to newest body true)
            {:checkpoint newest :copied true})))

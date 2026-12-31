;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.anchor
  "Retained anchors: the long-lived root of a notebook's records and
   their signature verdicts.

   A checkpoint (kajero.checkpoint) is a cache. It is signed with an
   Ed25519 key, kept only among the newest few and spares a start from
   judging again what it covers. An anchor says what a checkpoint says,
   for as long as the anchor is kept, under a signature that a quantum
   computer does not break: it carries one checkpoint's header and
   leaves, is never pruned, and each witness signs it with the RFC 10073
   composite id-MLDSA87-ECDSA-P384-SHA512 under the context string
   `kajero-anchor`. The witness keys are tik's witness keys; the context
   keeps a signature over a kajero anchor from ever passing as one over a
   tik anchor or any other object of either product.

   An anchor is files in a directory beside the store, never inside it:

     <time>-<root>.anchor                  the anchor
     <time>-<root>.anchor.csig.<fpr>       one witness signature each

   where <fpr> is the hex SHA-256 of the witness's composite public key.
   The anchor's first line is canonical EDN:

     {:format 1 :checkpoint :root :actors :tree :leaves :missing
      :missing-tree :at :anchored :previous}

   :checkpoint names the checkpoint it was made from, :root through :at
   are that checkpoint's header, :anchored is when the anchor was made
   and :previous the `digest` of the anchor before it, nil for the first.
   The lines after it are the checkpoint's leaf lines. A signature covers
   every byte of the file, and a reader pins an anchor by its digest,
   which involves no signature at all.

   The witnesses are pinned in a file of one line per key,

     <name> mldsa87-p384 <base64 of the 2689-byte public key>

   where the base64 is the canonical text of the key, and an anchor counts only when every pinned witness signed it. A
   witness key the actors file grants to a record signer pins nothing,
   so a writer's key can never vouch for verdicts."
  (:require [briko.composite :as composite]
            ;; a native image cannot load a namespace at run time, and
            ;; briko.composite reaches its backend through requiring-resolve
            [briko.composite.bc]
            [briko.composite.signers :as signers]
            [briko.edn :as bedn]
            [briko.fs :as bfs]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.checkpoint :as checkpoint]
            [kajero.merkle :as merkle]
            [kajero.record :as record])
  (:import (java.io File IOException)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files)
           (java.time Instant ZoneOffset)
           (java.time.format DateTimeFormatter)
           (java.util Arrays)))

(set! *warn-on-reflection* true)

(def context
  "The context string every anchor signature is made under."
  "kajero-anchor")

(def scheme
  "The composite every anchor signature is made with."
  composite/mldsa87-ecdsa-p384-sha512)

(def key-type
  "The key type that names `scheme` on a line of the witnesses file, as
   tik's actors file names it."
  signers/key-type)

(def format-version
  "The version of the anchor's own format, inside the signed bytes."
  1)

(def ^:private suffix ".anchor")

(def ^:private sidecar-infix ".csig.")

;; ------------------------------------------------------------- witnesses

(defn parse-witnesses
  "The witnesses of the witnesses file text `text`: {:witnesses [{:name
   :public-key :fingerprint}] :warnings [...]}. Blank lines and lines
   starting with # are skipped; a malformed line, and every line of a key
   named more than once, pins nothing and is warned about."
  [text]
  (let [parsed (for [[i line] (map-indexed vector (str/split-lines (str text)))
                     :let [l (str/trim line)]
                     :when (not (or (str/blank? l) (str/starts-with? l "#")))]
                 (let [[nm t b64 & more] (str/split l #"\s+")
                       pk (when (and (= t key-type) (empty? more)
                                     (signers/principal? nm))
                            (signers/decode-public-key b64))]
                   (if pk
                     {:name nm :public-key pk :fingerprint (signers/fingerprint pk)}
                     {:warning (str "line " (inc (long i)) " of the witnesses file is not <name> "
                                    key-type " <base64>, so it pins nothing")})))
        ws (remove :warning parsed)
        twice (set (for [[f n] (frequencies (map :fingerprint ws)) :when (< 1 (long n))] f))]
    {:witnesses (vec (remove #(twice (:fingerprint %)) ws))
     :warnings (vec (concat (keep :warning parsed)
                            (for [f (sort twice)]
                              (str "the witness key " f " is named more than once, so it pins nothing"))))}))

(defn prepare
  "The witnesses of `text` checked against the actors file text
   `actors-text`: as `parse-witnesses`, without any witness whose key the
   actors file names, and warned about. A key counts as named when
   `briko.composite.signers/named-keys` finds it, on a line of any
   principal and namespaces. A commented line, a bare public key line or
   one led by an OpenSSH key names none, because no reader grants a key
   on such a line, so it is no writer's key."
  [text actors-text]
  (let [{:keys [witnesses warnings]} (parse-witnesses text)
        granted (set (keys (signers/named-keys actors-text)))]
    {:witnesses (vec (remove #(granted (:fingerprint %)) witnesses))
     :warnings (into warnings
                     (for [w witnesses :when (granted (:fingerprint w))]
                       (str "the actors file names the witness key of " (:name w)
                            " for a record signer, so it pins nothing")))}))

(defn settings
  "The anchor settings of the environment `env` (a function of a
   variable's name) for the store `store-opts`:

     KAJERO_ANCHOR_DIR        where anchors live, by default <store>.anchors
     KAJERO_ANCHOR_WITNESSES  the witnesses file

   :witnesses-file is nil when no witnesses file is named."
  [env store-opts]
  {:dir (or (env "KAJERO_ANCHOR_DIR")
            (str (str/replace (str (or (:dir store-opts) (:path store-opts))) #"/+$" "") ".anchors"))
   :witnesses-file (env "KAJERO_ANCHOR_WITNESSES")})

;; ------------------------------------------------------------ the format

(defn digest
  "The digest of the anchor bytes `b`, `sha256-<hex>`, by which a reader
   pins an anchor and its successor names it."
  [^bytes b]
  (record/sha256 b))

(defn- check-header
  "nil when the anchor header `h` is consistent, else the reason."
  [{:keys [format checkpoint anchored previous] :as h}]
  (cond
    (not= format-version format) (str "unknown format " (pr-str format))
    (not (and (string? checkpoint) (str/ends-with? checkpoint ".checkpoint")
              (not (str/includes? checkpoint "/")))) "malformed checkpoint name"
    (not (string? anchored)) "malformed time"
    (not (or (nil? previous) (merkle/valid-key? previous))) "malformed predecessor"
    :else (checkpoint/check-header (assoc h :format merkle/format-version))))

(defn read-anchor
  "The anchor whose bytes are `b`: {:header :leaves :missing-leaves}, or
   {:error why}. The first line must be exactly the canonical form of its
   header, so one anchor has one byte string."
  [^bytes b]
  (try
    (let [[first-line & body] (str/split-lines (String. b StandardCharsets/UTF_8))
          h (bedn/read-string (str first-line))]
      (cond
        (not (map? h)) {:error "the header is not a map"}
        (not= first-line (String. (record/->bytes h) StandardCharsets/UTF_8))
        {:error "the header is not exactly its canonical form"}
        :else
        (if-let [reason (check-header h)]
          {:error reason}
          (if-let [[leaves missing] (checkpoint/parse-body body)]
            (cond
              (not= (:leaves h) (count leaves)) {:error "the leaf count does not match"}
              (not= (:missing h) (count missing)) {:error "the missing count does not match"}
              (not= (:tree h) (merkle/digest (merkle/build leaves))) {:error "the leaves do not match the tree digest"}
              (not= (:missing-tree h) (merkle/digest (merkle/build missing)))
              {:error "the missing records do not match their digest"}
              :else {:header h :leaves leaves :missing-leaves missing})
            {:error "a malformed line"}))))
    (catch Exception e {:error (str "unreadable: " (or (ex-message e) (.getName (class e))))})))

(defn anchor-bytes
  "The bytes of the anchor of `checkpoint` (as kajero.checkpoint/latest
   returns it), made at the instant `at`, whose predecessor has the digest
   `previous` (nil for the first)."
  ^bytes [checkpoint ^Instant at previous]
  (let [h (:header checkpoint)
        header (-> (select-keys h [:root :actors :tree :leaves :missing :missing-tree :at])
                   (assoc :format format-version
                          :checkpoint (:file checkpoint)
                          :anchored (str at)
                          :previous previous))]
    (.getBytes (str (String. (record/->bytes header) StandardCharsets/UTF_8) "\n"
                    (str/join (map #(str (checkpoint/leaf-line "L" %) "\n") (:leaves checkpoint)))
                    (str/join (map #(str (checkpoint/leaf-line "M" %) "\n") (:missing-leaves checkpoint))))
               StandardCharsets/UTF_8)))

;; ------------------------------------------------------------- the files

(defn- anchor-files
  "The anchor files in `dir`, oldest first."
  [dir]
  (->> (.listFiles (io/file dir))
       (filter #(and (.isFile ^File %) (str/ends-with? (.getName ^File %) suffix)))
       (sort-by #(.getName ^File %))))

(defn sidecar-name
  "The name of the signature of the anchor file `anchor-name` by the key
   with fingerprint `fingerprint`."
  [anchor-name fingerprint]
  (str anchor-name sidecar-infix fingerprint))

(defn- read-bytes ^bytes [^File f] (Files/readAllBytes (.toPath f)))

(def ^:private stamp (.withZone (DateTimeFormatter/ofPattern "yyyyMMdd'T'HHmmssSSS'Z'") ZoneOffset/UTC))

(defn make!
  "Writes the anchor of `checkpoint` into `dir`, made at the instant
   `at` and naming the newest anchor there as its predecessor, unsigned:
   {:file :digest :previous :root}. Refuses when the newest anchor already
   holds the same root and missing records, as it would say nothing new."
  [dir checkpoint ^Instant at]
  (let [newest (last (anchor-files dir))
        prev-bytes (some-> newest read-bytes)
        prev (when prev-bytes (read-anchor prev-bytes))
        h (:header checkpoint)]
    (when (:error prev)
      (throw (ex-info (str "the newest anchor " (.getName ^File newest) " is not valid: " (:error prev)
                           "; no anchor names it as its predecessor")
                      {:reason :anchor/bad-predecessor})))
    (when (and prev (= (:root h) (get-in prev [:header :root]))
               (= (:missing-tree h) (get-in prev [:header :missing-tree])))
      (throw (ex-info (str "the newest anchor " (.getName ^File newest) " already holds root " (:root h))
                      {:reason :anchor/unchanged})))
    (let [previous (some-> prev-bytes digest)
          b (anchor-bytes checkpoint at previous)
          f (io/file dir (str (.format ^DateTimeFormatter stamp at) "-" (subs (:root h) 7 23) suffix))]
      (.mkdirs (io/file dir))
      (when (.exists f)
        (throw (ex-info (str "the anchor " (.getName f) " exists already") {:reason :anchor/exists})))
      (bfs/atomic-write! f b {:ops bfs/real-ops})
      {:file (.getName f) :digest (digest b) :previous previous :root (:root h)})))

(defn sign!
  "Signs the anchor file `file` with the composite private key in the
   key file `key-path` and writes the signature beside it:
   {:file :fingerprint}. Refuses an anchor that is not valid and a
   signature that does not verify under the key's own public key."
  [file key-path]
  (let [f (io/file file)
        b (read-bytes f)
        {:keys [error]} (read-anchor b)]
    (when error
      (throw (ex-info (str "the anchor " (.getName f) " is not valid: " error) {:reason :anchor/invalid})))
    (let [sk (composite/read-private-key scheme key-path)]
      (try
        (let [pk (composite/public-key scheme sk)
              sig (composite/sign scheme sk context b)
              fpr (composite/fingerprint scheme pk)
              side (io/file (.getParentFile (.getAbsoluteFile f)) (sidecar-name (.getName f) fpr))]
          (when-not (composite/verify scheme pk context b sig)
            (throw (ex-info "the anchor signature does not verify under the key's own public key"
                            {:reason :anchor/self-check})))
          (bfs/atomic-write! side sig {:ops bfs/real-ops})
          {:file (.getName side) :fingerprint fpr})
        (finally (Arrays/fill ^bytes sk (byte 0)))))))

(defn- judge-one
  "The verdict on the anchor file `f` with bytes `b` for every witness of
   `witnesses`: {fingerprint verdict}, verdict :verified, :missing or
   :bad-signature."
  [witnesses ^File f ^bytes b]
  (into (sorted-map)
        (for [{:keys [fingerprint public-key]} witnesses
              :let [side (io/file (.getParentFile f) (sidecar-name (.getName f) fingerprint))]]
          [fingerprint
           (cond
             (not (.isFile side)) :missing
             (some->> (try (read-bytes side) (catch IOException _ nil))
                      (composite/verify scheme public-key context b)) :verified
             :else :bad-signature)])))

(defn- held
  "The records an anchor holds, or carries as missing: record hash to the
   set of the signature digests it holds the record under, nil among them
   for an unsigned one."
  [{:keys [leaves missing-leaves]}]
  (reduce (fn [m {:keys [hash sig]}] (update m hash (fnil conj #{}) sig))
          {}
          (concat leaves missing-leaves)))

(defn judged-dir
  "Every anchor in `dir` judged against `witnesses`, oldest first, as
   `verify-dir` answers it, each readable one with its records under :held:
   a map of record hash to the set of signature digests it holds the record
   under."
  [dir witnesses]
  (loop [[^File f & more] (anchor-files dir) prev-digest nil out []]
    (if (nil? f)
      out
      (let [[b unreadable] (try [(read-bytes f) nil]
                                (catch IOException e
                                  [nil (str "unreadable: " (.getSimpleName (class e)))]))
            d (some-> b digest)
            {:keys [header error] :as anchor} (if b (read-anchor b) {:error unreadable})
            sigs (if error {} (judge-one witnesses f b))
            problems (cond-> []
                       error (conj error)
                       (and header (not= prev-digest (:previous header)))
                       (conj (str "names " (pr-str (:previous header)) " as its predecessor, not "
                                  (pr-str prev-digest)))
                       (empty? witnesses) (conj "no witness is pinned")
                       :always (into (for [[fpr v] sigs :when (not= :verified v)]
                                       (str "the signature of witness " fpr
                                            (if (= :missing v) " is missing" " does not verify")))))]
        (recur more d (conj out (cond-> {:file (.getName f) :signatures sigs :problems problems}
                                  d (assoc :digest d)
                                  header (merge (select-keys header [:root :at :anchored :previous])
                                                {:held (held anchor)}))))))))

(defn verify-dir
  "Every anchor in `dir` judged against `witnesses`, oldest first:
   [{:file :digest :root :at :anchored :previous :signatures :problems}].
   :problems is empty when the anchor is valid, names the digest of the
   anchor before it as its predecessor (nil for the first) and carries a
   verifying signature of every witness. With no witness pinned, every
   anchor has a problem, as nothing vouches for it. An anchor file that
   can not be read has that problem and no :digest, so the anchor after it
   names a wrong predecessor too; a signature that can not be read is one
   that does not verify."
  [dir witnesses]
  (mapv #(dissoc % :held) (judged-dir dir witnesses)))

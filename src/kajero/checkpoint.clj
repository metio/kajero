;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.checkpoint
  "Signed checkpoints of the Merkle tree over a notebook's records and
   their signature verdicts - see kajero.merkle.

   A checkpoint says: one verifier judged exactly this set of records
   against the actors file of this digest and reached these verdicts. It
   is signed by a checkpoint key of its own, whose public key the
   operator pins in the configuration; the key signs nothing else, and a
   key the actors file grants to a record signer is refused, so holding a
   writer's key is never enough to vouch for verdicts. Each record keeps
   its own signature: the checkpoint only spares a later start from
   judging again what it covers.

   A checkpoint is a file and its signature in a directory beside the
   store, never inside it, so no sync, git checkout or store listing
   treats one as a record:

     <time>-<root>.checkpoint        the header, then one line per leaf
     <time>-<root>.checkpoint.sig    an Ed25519 SSHSIG over the header
     <time>-<root>.checkpoint.csig   or an RFC 10073 composite
                                     id-MLDSA87-ECDSA-P384-SHA512
                                     signature over the header

   The type of the pinned key alone picks the signature that is read: an
   `ssh-ed25519` pin reads .sig, an `mldsa87-p384` pin reads .csig, and
   neither pin ever trusts the other's file.

   The header is one line of canonical EDN:

     {:format 1 :root :actors :tree :leaves :missing :missing-tree :at}

   :tree is the digest of the leaves below it, :root the sha256 of format,
   :actors and :tree (merkle/root), and :missing-tree the digest of the
   records an earlier checkpoint held that were gone when this one was
   signed. A leaf line is `L <hash> <sig> <verdict> <kind> <entries>` and a
   missing record's line `M ...` with the same fields; an absent signature
   or no entries is `-`, and entries are URL-encoded and comma-separated.

   A checkpoint is taken whole or not at all: a wrong signature, an unknown
   format, a malformed line or any digest that does not match the lines
   makes the whole file ignored with a warning, and nothing of it is used."
  (:require [briko.composite :as composite]
            ;; a native image cannot load a namespace at run time, and
            ;; briko.composite reaches its backend through requiring-resolve
            [briko.composite.bc]
            [briko.composite.signers :as signers]
            [briko.edn :as bedn]
            [briko.fs :as bfs]
            [briko.ssh-sign :as sign]
            [briko.sshsig :as sshsig]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.merkle :as merkle]
            [kajero.record :as record]
            [kajero.verify :as verify])
  (:import (java.io File)
           (java.net URLDecoder URLEncoder)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files)
           (java.time Instant ZoneOffset)
           (java.time.format DateTimeFormatter)
           (java.util Arrays)))

(def signature-namespace
  "The ssh-keygen -Y namespace of Ed25519 checkpoint signatures and the
   context string of composite ones, so a checkpoint signature can never
   pass as a record's or an anchor's signature or the reverse."
  "kajero-checkpoint")

(def ^:private principal "kajero-checkpoint")

(def ^:private suffix ".checkpoint")

(def ^:private scheme composite/mldsa87-ecdsa-p384-sha512)

(def ^:private ed25519 "ssh-ed25519")

(def ^:private sidecars {ed25519 ".sig" signers/key-type ".csig"})

(def defaults
  "How often the service signs a checkpoint, after how many writes, and
   how many it keeps."
  {:interval-ms (* 10 60 1000) :writes 64 :keep 8})

;; ------------------------------------------------------------------ leaves

(defn record-entries
  "The entries a record of `kind` belongs to: its entry for a revision or
   an observation, source and target for a link, none for a page."
  [kind rec]
  (case kind
    (:revision :observation) [(str (:entry rec))]
    :link (vec (distinct [(str (:source rec)) (str (:target rec))]))
    :page []))

(defn leaf
  "The Merkle leaf of the record `rec` of `kind`, whose hash is `hash` and
   whose verdict is `verdict`."
  [kind rec hash verdict]
  {:hash hash
   :sig (some-> ^bytes (:sig rec) record/sha256)
   :verdict (verify/verdict->str verdict)
   :kind kind
   :entries (record-entries kind rec)})

(defn- enc
  "`s` URL-encoded, so an entry id holds no space or comma of a leaf line."
  [s] (URLEncoder/encode (str s) StandardCharsets/UTF_8))
(defn- dec*
  "`s` URL-decoded, the inverse of `enc`."
  [s] (URLDecoder/decode (str s) StandardCharsets/UTF_8))

(defn leaf-line
  "The line of a leaf in a checkpoint file: `tag` (L or M), its hash,
   signature, verdict, kind and URL-encoded entries, `-` for none."
  [tag {:keys [hash sig verdict kind entries]}]
  (str tag " " hash " " (or sig "-") " " verdict " " (name kind) " "
       (if (seq entries) (str/join "," (map enc entries)) "-")))

(def ^:private kinds {"revision" :revision "observation" :observation "link" :link "page" :page})

(defn- parse-leaf
  "The leaf of the fields of one line, or nil when any field is malformed."
  [[hash sig verdict kind entries]]
  (when (and (merkle/valid-key? hash)
             (or (= "-" sig) (merkle/valid-key? sig))
             (verify/str->verdict verdict)
             (kinds kind)
             (some? entries))
    {:hash hash :sig (when-not (= "-" sig) sig) :verdict verdict :kind (kinds kind)
     :entries (if (= "-" entries) [] (mapv dec* (str/split entries #",")))}))

;; ------------------------------------------------------------- configuration

(defn beside
  "The directory beside a store for its checkpoints: <dir>.checkpoints for
   a flat-file notebook, <database>.checkpoints for SQLite."
  [{:keys [dir path]}]
  (str (str/replace (str (or dir path)) #"/+$" "") ".checkpoints"))

(defn- key-blob
  "The key bytes of the public key `line` as a seq, nil when it holds none."
  [line] (some-> (sshsig/key-blob line) seq))

(defn key-type
  "The type of the public key line `line`: \"ssh-ed25519\" for an Ed25519
   key, \"mldsa87-p384\" for a composite key, nil for anything else."
  [line]
  (let [line (str line)]
    (cond
      (and (str/starts-with? line (str ed25519 " ")) (key-blob line)) ed25519
      (signers/parse-public-key-line line) signers/key-type)))

(defn fingerprint
  "The fingerprint of the composite public key line `line`, the hex
   SHA-256 of its raw key, nil for any other line."
  [line]
  (some-> (signers/parse-public-key-line (str line)) signers/fingerprint))

(defn- key-id
  "What identifies the key of the public key line `line`: its type with
   its key blob or its fingerprint."
  [line]
  (case (key-type line)
    "ssh-ed25519" [ed25519 (key-blob line)]
    "mldsa87-p384" [signers/key-type (fingerprint line)]
    nil))

(defn- pubkey-line
  "The public key line `v` names: `v` itself when it is one, else the
   first line of the file at `v`."
  [v]
  (let [v (str/trim (str v))]
    (if (or (str/starts-with? v "ssh-") (str/starts-with? v (str signers/key-type " ")))
      v
      (some->> (slurp v) str/split-lines (map str/trim) (remove str/blank?) first))))

(defn settings
  "The checkpoint settings of the environment `env` (a function of a
   variable's name) for the store `store-opts`, or nil when checkpoints
   are off:

     KAJERO_CHECKPOINT_PUBKEY    the pinned public key, as its line or the
                                 path of a file holding it; checkpoints are
                                 trusted only under this key
     KAJERO_CHECKPOINT_KEY       the private key that signs checkpoints; the
                                 public key defaults to its own
     KAJERO_CHECKPOINT_DIR       where checkpoints live, by default beside
                                 the store
     KAJERO_CHECKPOINT_INTERVAL  seconds between checkpoints (600)
     KAJERO_CHECKPOINT_WRITES    writes that cause a checkpoint (64)
     KAJERO_CHECKPOINT_KEEP      how many checkpoints are kept (8)"
  [env store-opts]
  (let [pub (env "KAJERO_CHECKPOINT_PUBKEY")
        k (env "KAJERO_CHECKPOINT_KEY")
        n (fn [v d] (or (some->> (env v) (re-matches #"[1-9][0-9]{0,8}") parse-long) d))]
    (when (or pub k)
      {:dir (or (env "KAJERO_CHECKPOINT_DIR") (beside store-opts))
       :key k
       :pubkey (when pub (pubkey-line pub))
       :interval-ms (* 1000 (n "KAJERO_CHECKPOINT_INTERVAL" (quot (long (:interval-ms defaults)) 1000)))
       :writes (n "KAJERO_CHECKPOINT_WRITES" (:writes defaults))
       :keep (n "KAJERO_CHECKPOINT_KEEP" (:keep defaults))})))

(defn- granted-in-actors?
  "Whether a line of the actors file text `actors-text` names the key of
   `pubkey`, whatever its principal and namespaces. A pin of neither type
   counts as granted, so it fails closed."
  [pubkey actors-text]
  (case (key-type pubkey)
    "ssh-ed25519" (let [want (key-blob pubkey)]
                    (boolean (some #(= want (key-blob %)) (str/split-lines (str actors-text)))))
    "mldsa87-p384" (contains? (signers/named-keys actors-text) (fingerprint pubkey))
    true))

(defn- composite-key-file?
  "Whether the key file at `path` starts with the PEM label of a composite
   private key. It only picks the reader; the key read grants nothing
   until its public key passes the same checks as a pin."
  [path]
  (try
    (with-open [r (io/reader (io/file path))]
      (= (str "-----BEGIN" " PRIVATE KEY-----") (some-> (.readLine ^java.io.BufferedReader r) str/trim)))
    (catch Exception _ false)))

(defn- composite-pubkey
  "The public key line of the composite private key in the file at `path`."
  [path]
  (let [sk (composite/read-private-key scheme path)]
    (try (signers/public-key-line (composite/public-key scheme sk))
         (finally (Arrays/fill ^bytes sk (byte 0))))))

(defn- derive-pubkey
  "The public key line of the signing key at `path`, read as the type of
   the pin `pin`, or by the key file's own label without a pin."
  [path pin]
  (if (case (key-type pin)
        "mldsa87-p384" true
        "ssh-ed25519" false
        (composite-key-file? path))
    (composite-pubkey path)
    (sign/pubkey path)))

(defn prepare
  "The settings `cfg` checked against the actors file text `actors-text`:
   {:config cfg :warnings [...]}, :config nil when checkpoints can not be
   trusted at all and without :key when this process can not sign.

   The public key must be an ssh-ed25519 or an mldsa87-p384 key, judged
   in process without any fallback, and must not be granted by the
   actors file; :config carries its :key-type. A signing key whose public
   key is not the pinned one signs nothing."
  [cfg actors-text]
  (when cfg
    (let [derived (when-let [k (:key cfg)]
                    (try (derive-pubkey k (:pubkey cfg))
                         (catch Exception e {:error (ex-message e)})))
          pub (or (:pubkey cfg) (when (string? derived) derived))
          off (fn [w] {:config nil :warnings [w]})]
      (cond
        (map? derived) (if (:pubkey cfg)
                         {:config (dissoc cfg :key)
                          :warnings [(str "the checkpoint key can not be read, so no checkpoint is signed: " (:error derived))]}
                         (off (str "the checkpoint key can not be read: " (:error derived))))
        (nil? (key-type pub)) (off "the checkpoint key is neither an ssh-ed25519 nor an mldsa87-p384 key; checkpoints are off")
        (granted-in-actors? pub actors-text) (off "the actors file grants the checkpoint key to a record signer; checkpoints are off")
        (and derived (not= (key-id derived) (key-id pub)))
        {:config (assoc (dissoc cfg :key) :pubkey pub :key-type (key-type pub))
         :warnings ["the checkpoint key is not the pinned public key, so no checkpoint is signed"]}
        :else {:config (assoc cfg :pubkey pub :key-type (key-type pub)) :warnings []}))))

;; ------------------------------------------------------------ the format

(defn- header-bytes
  "The bytes of a checkpoint header that its signature covers: its
   canonical record bytes."
  ^bytes [header]
  (record/->bytes header))

(defn- allowed-signers
  "An allowed-signers file granting `pubkey` the checkpoint namespace as
   the checkpoint principal."
  [pubkey]
  (str principal " namespaces=\"" signature-namespace "\" " pubkey "\n"))

(defn check-header
  "nil when the header's own fields are consistent, else the reason."
  [{:keys [format root actors tree leaves missing missing-tree at]}]
  (cond
    (not= merkle/format-version format) (str "unknown format " (pr-str format))
    (not (and (merkle/valid-key? root) (merkle/valid-key? tree) (merkle/valid-key? missing-tree))) "malformed digests"
    (not (or (nil? actors) (merkle/valid-key? actors))) "malformed actors digest"
    (not (and (nat-int? leaves) (nat-int? missing))) "malformed counts"
    (not (string? at)) "malformed time"
    (not= root (merkle/root format actors tree)) "the root does not match format, actors and tree"))

(defn parse-body
  "[leaves missing-leaves] of the lines after the header, or nil when a
   line is malformed."
  [lines]
  (loop [[l & more] lines ls (transient []) ms (transient [])]
    (if (nil? l)
      [(persistent! ls) (persistent! ms)]
      (let [[tag & fields] (str/split l #" ")
            parsed (when (= 5 (count fields)) (parse-leaf fields))]
        (cond
          (str/blank? l) (recur more ls ms)
          (nil? parsed) nil
          (= "L" tag) (recur more (conj! ls parsed) ms)
          (= "M" tag) (recur more ls (conj! ms parsed))
          :else nil)))))

(defn- signature-verifies?
  "Whether the bytes of `sig-file` sign `hb` under the pinned key `pubkey`
   of type `t`."
  [t pubkey hb ^File sig-file]
  (let [sig (Files/readAllBytes (.toPath sig-file))]
    (true? (case t
             "ssh-ed25519" (sshsig/verify (allowed-signers pubkey) hb sig principal signature-namespace)
             "mldsa87-p384" (composite/verify scheme (signers/parse-public-key-line pubkey)
                                              signature-namespace hb sig)))))

(defn read-checkpoint
  "The checkpoint in `file` checked against the pinned key `pubkey`:
   {:valid? true :checkpoint {:header :leaves :missing-leaves :file}}, or
   {:valid? false :file :reason}. Only the signature of the pin's own type
   is read; a checkpoint that carries only the other type's signature is
   invalid with :other-key-type naming that type."
  [pubkey ^File file]
  (let [bad (fn [reason] {:valid? false :file (.getName file) :reason reason})
        t (key-type pubkey)
        other (first (remove #{t} (keys sidecars)))
        sig-file (io/file (str file (sidecars t)))]
    (try
      (let [[first-line & body] (str/split-lines (slurp file :encoding "UTF-8"))
            ;; read before its signature is checked, so as untrusted text
            header (bedn/read-string (str first-line))]
        (cond
          (not (map? header)) (bad "the header is not a map")
          (nil? t) (bad "the pinned checkpoint key is neither an ssh-ed25519 nor an mldsa87-p384 key")
          (and (not (.isFile sig-file)) (.isFile (io/file (str file (sidecars other)))))
          (assoc (bad (str "signed under an " other " key, not the pinned " t " key")) :other-key-type other)
          (not (.isFile sig-file)) (bad "no signature")
          (not (signature-verifies? t pubkey (header-bytes header) sig-file))
          (bad "the signature does not verify under the pinned checkpoint key")
          :else
          (if-let [reason (check-header header)]
            (bad reason)
            (if-let [[leaves missing] (parse-body body)]
              (cond
                (not= (:leaves header) (count leaves)) (bad "the leaf count does not match")
                (not= (:missing header) (count missing)) (bad "the missing count does not match")
                (not= (:tree header) (merkle/digest (merkle/build leaves))) (bad "the leaves do not match the tree digest")
                (not= (:missing-tree header) (merkle/digest (merkle/build missing))) (bad "the missing records do not match their digest")
                :else {:valid? true :checkpoint {:header header :leaves leaves :missing-leaves missing :file (.getName file)}})
              (bad "a malformed line")))))
      (catch Exception e (bad (str "unreadable: " (or (ex-message e) (.getName (class e)))))))))

(defn- checkpoint-files
  "The checkpoint files in `dir`, newest first."
  [dir]
  (->> (.listFiles (io/file dir))
       (filter #(and (.isFile ^File %) (str/ends-with? (.getName ^File %) suffix)))
       (sort-by #(.getName ^File %) #(compare %2 %1))))

(defn latest
  "{:latest checkpoint :warnings [{:file :reason}]}: the newest checkpoint
   in the configured directory that is valid under the pinned key, and a
   warning for every newer one that is not. :latest is nil when none is."
  [{:keys [dir pubkey]}]
  (loop [[f & more] (checkpoint-files dir) warnings []]
    (if (nil? f)
      {:latest nil :warnings warnings}
      (let [{:keys [valid? checkpoint] :as r} (read-checkpoint pubkey f)]
        (if valid?
          {:latest checkpoint :warnings warnings}
          (recur more (conj warnings (select-keys r [:file :reason :other-key-type]))))))))

;; --------------------------------------------------------- what it covers

(defn missing
  "The leaves of `checkpoint`, and the missing records it carried, whose
   record hash `tree` lacks: records that were there when it was signed,
   or were already missing then, and are gone now."
  [checkpoint tree]
  (->> (concat (:leaves checkpoint) (:missing-leaves checkpoint))
       (remove #(merkle/lookup tree (:hash %)))
       (reduce (fn [m l] (if (contains? m (:hash l)) m (assoc m (:hash l) l))) (sorted-map))
       vals
       vec))

(defn covered
  "How many leaves of `tree` the checkpoint holds with the same signature."
  [checkpoint tree]
  (count (filter #(when-let [l (merkle/lookup tree (:hash %))] (= (:sig l) (:sig %)))
                 (:leaves checkpoint))))

;; ----------------------------------------------------------------- signing

(def ^:private stamp (.withZone (DateTimeFormatter/ofPattern "yyyyMMdd'T'HHmmssSSS'Z'") ZoneOffset/UTC))

(defn- write-new!
  "Replaces `f` with `bytes` in one rename, rw-------, through the FileOps
   `ops`, so a reader sees the whole file or none."
  [ops ^File f ^bytes bytes]
  (bfs/atomic-write! f bytes {:private? true :ops ops}))

(defn- prune!
  "Deletes all but the newest `keep` checkpoints and their signatures."
  [dir keep]
  (doseq [^File f (drop keep (checkpoint-files dir))]
    (doseq [s (vals sidecars)] (.delete (io/file (str f s))))
    (.delete f)))

(defn- composite-sign
  "The composite signature over `hb` by the key in the file at `path`,
   checked under the key's own public key before it is returned."
  ^bytes [path ^bytes hb]
  (let [sk (composite/read-private-key scheme path)]
    (try
      (let [sig (composite/sign scheme sk signature-namespace hb)]
        (when-not (composite/verify scheme (composite/public-key scheme sk) signature-namespace hb sig)
          (throw (ex-info "the checkpoint signature does not verify under the key's own public key"
                          {:reason :checkpoint/self-check})))
        sig)
      (finally (Arrays/fill ^bytes sk (byte 0))))))

(defn sign!
  "Signs a checkpoint of `tree`, whose verdicts were judged under the
   actors file of digest `actors`, carrying `missing-leaves`, at the
   instant `at`, and writes it into the configured directory, keeping the
   newest :keep; :ops names the briko.fs/FileOps that write the files,
   briko.fs/real-ops when absent. A :key-type of mldsa87-p384 signs with
   the composite key, read anew for every checkpoint, and writes .csig;
   any other signs with the Ed25519 key and writes .sig. Returns the
   checkpoint as `latest` reads it."
  [{:keys [dir key keep ops] :as cfg} {:keys [tree actors missing-leaves ^Instant at]}]
  (let [leaves (vec (merkle/leaves tree))
        missing-tree (merkle/build missing-leaves)
        tree-digest (merkle/digest tree)
        header {:format merkle/format-version
                :root (merkle/root merkle/format-version actors tree-digest)
                :actors actors
                :tree tree-digest
                :leaves (count leaves)
                :missing (count missing-leaves)
                :missing-tree (merkle/digest missing-tree)
                :at (str at)}
        hb (header-bytes header)
        composite? (= signers/key-type (:key-type cfg))
        sig (if composite? (composite-sign key hb) (sign/sign-bytes key hb signature-namespace))
        body (str (String. hb StandardCharsets/UTF_8) "\n"
                  (str/join (map #(str (leaf-line "L" %) "\n") leaves))
                  (str/join (map #(str (leaf-line "M" %) "\n") (merkle/leaves missing-tree))))
        d (io/file dir)
        f (io/file d (str (.format ^DateTimeFormatter stamp at) "-" (subs (:root header) 7 23) suffix))]
    (.mkdirs d)
    (write-new! (or ops bfs/real-ops) (io/file (str f (if composite? ".csig" ".sig"))) sig)
    (write-new! (or ops bfs/real-ops) f (.getBytes body StandardCharsets/UTF_8))
    (prune! dir (long (or keep (:keep defaults))))
    {:header header :leaves leaves :missing-leaves (vec (merkle/leaves missing-tree)) :file (.getName f)}))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.verify
  "Whether a record's signature verifies, judged once per record and
   actors file and remembered.

   A record is in one of three states:

     :verified        its signature verifies as its actor against the
                      actors file read now
     :unsigned        it carries no signature
     :bad-signature   it carries one that does not verify: a key the actors
                      file does not give to that actor, a changed body, an
                      actor removed from the file, or no actors file at all

   A signature is an SSHSIG or a composite (see kajero.signature). A
   composite is made for one kind of record, so every judgement takes the
   kind, which the caller knows from where the record is kept.

   An SSHSIG is judged at the time the record names as its :at, so a
   key whose line ends with valid-before keeps vouching for the records
   dated inside its window and for no later one. A record signed so without
   a time a signature can be judged at is :bad-signature; the wall clock
   never stands in for it. A composite line has no window, so no time
   decides about a composite.

   A verdict is a pure function of the record, its kind, its signature and
   the text of the actors file - :at is among the hashed bytes - so it is
   cached under [kind, record hash, sha256 of the signature, sha256 of the
   actors file]. Every judgement looks at the
   actors file's status - its change time, which only the kernel sets,
   size, inode and modification time - and reads the file again when any
   of them moved; the text is kept in memory while its digest stays the
   same, and a changed digest starts an empty cache, so an actor removed
   from the file reads as :bad-signature on the next judgement, never from
   a remembered verdict.

   A record signed over the bytes clojure.main's thread printed (see
   kajero.record/legacy-bytes) verifies too, and its verdict says
   :form :legacy; every other verified record says :form :canonical. A
   composite covers the canonical bytes only, and its verdict names its
   type as :scheme.

   A composite check can fail without an answer, when its backend does.
   Such a record reads as :bad-signature with the reason under :unjudged;
   nothing is remembered, and the next judgement tries again."
  (:require [briko.ssh-sign :as sign]
            [briko.sshsig :as sshsig]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.log :as log]
            [kajero.record :as record]
            [kajero.signature :as signature])
  (:import (java.nio.file Files LinkOption NoSuchFileException Path)
           (java.nio.file.attribute BasicFileAttributes)
           (java.time Instant)
           (java.time.format DateTimeParseException)
           (java.util ArrayList Base64)
           (java.util.concurrent ConcurrentHashMap)
           (java.util.concurrent.atomic AtomicBoolean)
           (java.util.function Consumer Function)))

(defn check-signature
  "Whether `sig` is `actor`'s SSHSIG over `message` under the actors
   file whose text is `text` and whose path is `path`. Ed25519 is judged in
   process from the text; a key type briko.sshsig does not implement falls
   back to ssh-keygen over the file at `path`. An actor that is not a
   non-blank string is nobody's signature, whatever the file grants.
   `verify-time`, a sshsig/verify-time?, is the instant a line's validity
   window is judged at, the current time when it is nil or left out."
  ([reg message sig actor] (check-signature reg message sig actor nil))
  ([{:keys [text path]} ^bytes message ^bytes sig actor verify-time]
   (if-not (record/principal? actor)
     false
     (let [opts (when verify-time {:verify-time verify-time})
           verdict (sshsig/verify text message sig actor record/signature-namespace opts)]
       (if (sshsig/unsupported? verdict)
         (boolean (and path (true? (sign/verify-bytes path message sig actor record/signature-namespace opts))))
         (true? verdict))))))

(defn record-time
  "The Instant the record names as its :at, or nil when that is no text of
   an instant or none a signature can be judged at. Never throws."
  ^Instant [{:keys [at]}]
  (when (string? at)
    (when-let [t (try (Instant/parse at) (catch DateTimeParseException _ nil))]
      (when (sshsig/verify-time? t) t))))

(defn verifier
  "A verifier of signatures against the actors file at `actors`, which may
   be nil for a notebook without one. :check replaces check-signature and
   is called with all five of its arguments, and :check-composite replaces
   kajero.signature/check, for tests."
  ([actors] (verifier actors {}))
  ([actors {:keys [check check-composite] :or {check check-signature check-composite signature/check}}]
   {:path (some-> actors str)
    :check check
    :check-composite check-composite
    :registry (atom nil)}))

(defn file-status
  "What changes whenever the file at `p` is written or replaced: its
   change time where the platform has one, its size, inode and
   modification time; nil when there is no file."
  [^Path p]
  (try
    (let [attrs (Files/readAttributes p BasicFileAttributes ^"[Ljava.nio.file.LinkOption;" (make-array LinkOption 0))]
      [(try (Files/getAttribute p "unix:ctime" (make-array LinkOption 0))
            (catch UnsupportedOperationException _ nil)
            (catch IllegalArgumentException _ nil))
       (.size attrs) (.fileKey attrs) (.lastModifiedTime attrs)])
    (catch NoSuchFileException _ nil)))

(defn- read-actors
  "The actors file's bytes, or nil when there is none."
  ^bytes [^Path p]
  (try (Files/readAllBytes p)
       (catch NoSuchFileException _ nil)))

(defn- signer-lines
  "The lines of the actors file text `text` that name a key."
  [text]
  (keep sshsig/parse-signer-line (str/split-lines text)))

(defn- option
  "The value of the option `k` of a parsed line, or nil."
  [line k]
  (some (fn [[o v]] (when (= k o) v)) (:options line)))

(defn- windows
  "What the lines of the actors file say about validity: :windowed?,
   whether any has a bound, and :bounded, the lines with valid-before."
  [text]
  (let [lines (signer-lines text)]
    {:windowed? (boolean (some #(or (option % "valid-before") (option % "valid-after")) lines))
     :bounded (filterv #(option % "valid-before") lines)}))

(defn- load-registry
  [path ^Path p status previous]
  (when-let [b (read-actors p)]
    (let [digest (record/sha256 b)]
      (if (= digest (:digest previous))
        (assoc previous :status status)
        (let [text (String. b "UTF-8")]
          (merge {:path path :status status :digest digest :text text
                  :composite-grants (signature/read-grants text)
                  :verdicts (ConcurrentHashMap.)
                  :samples (ConcurrentHashMap.) :grants (ConcurrentHashMap.)
                  :lines-reported (AtomicBoolean. false)
                  :failure-reported (AtomicBoolean. false)}
                 (windows text)))))))

(defn- once!
  "Runs `f` the first time it is called with `flag`."
  [^AtomicBoolean flag f]
  (when (.compareAndSet flag false true) (f)))

(defn- report-lines!
  "Logs, once per text of the actors file, every composite line of it that
   grants nothing, with the reason. Returns `reg`."
  [{:keys [composite-grants lines-reported] :as reg}]
  (when (seq (:errors composite-grants))
    (once! lines-reported
           #(doseq [{:keys [line error]} (:errors composite-grants)]
              (log/message! "warning" (str "line " line " of the actors file grants nothing: " error)))))
  reg)

(defn registry
  "The actors file as it is now: {:path :text :digest :composite-grants
   :verdicts :samples :grants :windowed? :bounded}, where :composite-grants
   are its composite lines (kajero.signature/read-grants), :verdicts is the
   cache of judgements made under that text, :samples and :grants what
   `retired-signer` and `granted-at?` remember, :windowed? whether any line
   has a validity window and :bounded the parsed lines with valid-before.
   The text and the caches are kept while the file's digest stays the same;
   nil when the
   verifier has no readable actors file."
  [{:keys [path registry]}]
  (when path
    (let [p (.toPath (io/file path))
          status (file-status p)
          current @registry]
      (cond
        (nil? status) nil
        (and current (= status (:status current))) current
        :else (let [loaded (load-registry path p status current)]
                ;; Two first readers may both load the file; the one that
                ;; stores second keeps the first one's cache when the text
                ;; is the same, so no verdict is judged twice.
                (some-> (swap! registry (fn [cur]
                                          (if (and cur loaded (= (:digest cur) (:digest loaded)))
                                            (assoc cur :status status)
                                            loaded)))
                        report-lines!))))))

(defn- judge-composite
  "The verdict of the composite `parsed` on the record `rec` of `kind`:
   its actor's line must grant the named key for that kind. A check that
   throws leaves the record :unjudged."
  [{:keys [check-composite]} reg kind rec ^bytes canonical parsed]
  (let [granted (signature/grant (:composite-grants reg) kind (:actor rec) (:fingerprint parsed))]
    (try
      (if (and granted (check-composite granted kind canonical parsed))
        {:signature :verified :form :canonical :scheme (:type parsed)}
        {:signature :bad-signature})
      (catch Exception e
        {:signature :bad-signature :unjudged (or (ex-message e) (.getName (class e)))}))))

(defn- judge-sshsig
  "The verdict of the SSHSIG `sig` on the record `rec` at the record's own
   time."
  [{:keys [check]} reg rec ^bytes canonical ^bytes sig]
  (let [actor (:actor rec)
        at (record-time rec)]
    (cond
      (nil? at) {:signature :bad-signature}

      (and actor (check reg canonical sig actor at))
      {:signature :verified :form :canonical}

      (when-let [legacy (and actor (record/legacy-bytes rec canonical))]
        (check reg legacy sig actor at))
      {:signature :verified :form :legacy}

      :else {:signature :bad-signature})))

(defn- judge
  "The verdict of the signature `sig`, which kajero.signature/parse read as
   `parsed`, on the record `rec` of `kind`. A record that stays :unjudged
   is logged once per text of the actors file."
  [v reg kind rec canonical sig parsed]
  (let [judged (if (= :sshsig (:type parsed))
                 (judge-sshsig v reg rec canonical sig)
                 (judge-composite v reg kind rec canonical parsed))]
    (when-let [why (:unjudged judged)]
      (once! (:failure-reported reg)
             #(log/message! "error" "a composite signature could not be judged and reads as bad until it can -" why)))
    judged))

(defn verdict
  "{:signature :verified|:unsigned|:bad-signature} for the record of
   `kind`, whose signature travels as :sig, with :form :canonical or
   :legacy when it verified, :scheme when a composite did, and :unjudged
   when the check gave no answer. Judged once per record, kind, signature
   and actors file text, even when several threads ask at once. `hash` is
   the record's hash when the caller has it already; `reg` is the registry
   of the request, read once for all the records it judges."
  ([v kind rec] (verdict v (registry v) kind rec nil))
  ([v kind rec hash] (verdict v (registry v) kind rec hash))
  ([v reg kind rec hash]
   (let [^bytes sig (:sig rec)
         ;; read before the cache is, so a verdict seeded for bytes that
         ;; are no signature is never taken
         parsed (when (and sig reg) (signature/parse sig))]
     (cond
       (nil? sig) {:signature :unsigned}
       (nil? parsed) {:signature :bad-signature}
       :else
       (let [^ConcurrentHashMap cache (:verdicts reg)
             [canonical h] (if hash [nil hash] (record/bytes+hash rec))
             k [kind h (record/sha256 sig)]
             unjudged (volatile! nil)]
         (or (.get cache k)
             (.computeIfAbsent cache k
                               (reify Function
                                 (apply [_ _]
                                   (let [judged (judge v reg kind rec (or canonical (record/->bytes rec)) sig parsed)]
                                     ;; the map keeps nothing for a nil
                                     (if (:unjudged judged)
                                       (do (vreset! unjudged judged) nil)
                                       judged)))))
             @unjudged))))))

(defn admit
  "The verdict of `sig` on the record `rec` of `kind`, neither written yet,
   judged as `verdict` judges it once it is. Only a signature over the
   canonical bytes is :verified here, since no writer signs the legacy
   ones, and an SSHSIG must verify at the current time too, so a retired
   key signs nothing new whatever time the record names. A verified one is remembered; a refused one is not, as nothing
   will read it."
  [v kind rec ^bytes sig]
  (let [reg (registry v)
        parsed (when reg (signature/parse sig))]
    (if (nil? parsed)
      {:signature :bad-signature}
      (let [^ConcurrentHashMap cache (:verdicts reg)
            [canonical h] (record/bytes+hash rec)
            k [kind h (record/sha256 sig)]
            judged (or (.get cache k) (judge v reg kind rec canonical sig parsed))]
        (cond
          (:unjudged judged) judged

          ;; without a window in the file every time gives the same answer
          (and (= :sshsig (:type parsed)) (:windowed? reg)
               (not ((:check v) reg canonical sig (:actor rec) nil)))
          {:signature :bad-signature}

          (= :canonical (:form judged)) (do (.putIfAbsent cache k judged) judged)
          :else {:signature :bad-signature})))))

(def ^:private end-of-time
  "The latest instant a signature can be judged at."
  (Instant/parse "9999-12-31T23:59:59Z"))

(defn- fingerprint
  "The public key bytes `b` as ssh-keygen -l prints them."
  [^bytes b]
  (str "SHA256:" (.encodeToString (.withoutPadding (Base64/getEncoder))
                                  (.digest (java.security.MessageDigest/getInstance "SHA-256") b))))

(defn- names-actor?
  "Whether a parsed line may name `actor`. A pattern counts as naming
   everybody: ssh-keygen matches patterns, and the signature check decides."
  [actor line]
  (boolean (some #(or (= actor %) (re-find #"[*?]" %)) (:principals line))))

(defn valid-before
  "The valid-before texts of the actors file's lines that bound the key
   with the fingerprint `k` for `actor`, in file order."
  [reg actor k]
  (into [] (comp (filter #(and (names-actor? actor %) (= k (fingerprint (:blob %)))))
                 (map #(option % "valid-before")))
        (:bounded reg)))

(defn granted-at?
  "Whether the actors file of `reg` grants the key of `signer`, as
   `retired-signer` returned it, to its actor at `instant`. A signature of
   that key which verified at its record's time is judged again at
   `instant`, so the answer is the one a record dated then would get;
   remembered per actor, key and instant."
  [{:keys [check]} reg {[message sig] :sample :keys [actor key]} ^Instant instant]
  (let [^ConcurrentHashMap grants (:grants reg)
        k [actor key instant]
        held (.get grants k)]
    (if (some? held)
      held
      (.computeIfAbsent grants k
                        (reify Function
                          (apply [_ _] (boolean (check reg message sig actor instant))))))))

(defn retired-signer
  "The signer {:actor :key :at :sample} of the record `rec` when its verdict under
   `reg` is `verdict`, its signature verifies and its key is retired: a
   line with valid-before names the actor, and the signature would not
   verify at the end of time, so no other line grants the key without an
   end. :key is the fingerprint of the key inside the signature, :at the
   record's time and :sample the message and signature `granted-at?` judges
   again, one pair shared by every record of the key. nil for every other
   record, and for a composite, whose key no line retires."
  [v reg rec verdict]
  (let [actor (:actor rec)]
    (when (and (= :verified (:signature verdict)) (nil? (:scheme verdict))
               (some #(names-actor? actor %) (:bounded reg)))
      (when-let [{:keys [public-key]} (some-> (sshsig/unarmor (String. ^bytes (:sig rec) "UTF-8")) sshsig/parse)]
        (let [k (fingerprint public-key)
              sample (.computeIfAbsent ^ConcurrentHashMap (:samples reg) [actor k]
                                       (reify Function
                                         (apply [_ _]
                                           [(if (= :legacy (:form verdict)) (record/legacy-bytes rec) (record/->bytes rec))
                                            (:sig rec)])))
              signer {:actor actor :key k :at (record-time rec) :sample sample}]
          (when-not (granted-at? v reg signer end-of-time)
            signer))))))

(defn verified?
  "Whether the signature of the record of `kind` verifies now."
  [v kind rec]
  (= :verified (:signature (verdict v kind rec))))

(defn judge-all
  "[hash verdict] of every record of `records`, [[kind record] ...], in
   their order, judged under the registry `reg` on the common fork-join
   pool. `hash-of` gives a record's hash, record/hash-of unless the caller
   remembers hashes."
  [v reg records hash-of]
  (let [recs (vec records)
        out (object-array (count recs))]
    (.forEach (.parallel (java.util.stream.IntStream/range 0 (count recs)))
              (reify java.util.function.IntConsumer
                (accept [_ i]
                  (let [[kind rec] (nth recs i)
                        h ((or hash-of record/hash-of) rec)]
                    (aset out i [h (verdict v reg kind rec h)])))))
    (vec out)))

(defn warm!
  "Judges every record of `records`, [[kind record] ...], under one
   reading of the actors file, on the common fork-join pool, so later judgements are cache hits.
   `hash-of` gives a record's hash, record/hash-of unless the caller
   remembers hashes. Returns the number judged."
  ([v records] (warm! v records nil))
  ([v records hash-of]
   (let [reg (registry v)
         recs (ArrayList. ^java.util.Collection (vec records))]
     (.forEach (.parallelStream recs)
               (reify Consumer
                 (accept [_ [kind rec]] (verdict v reg kind rec (when hash-of (hash-of rec))))))
     (.size recs))))

(defn verdict->str
  "A verdict as one word: verified:canonical or verified:legacy for an
   SSHSIG, verified:mldsa87-p384 for a composite, unsigned or
   bad-signature."
  [{:keys [signature form scheme]}]
  (if (= :verified signature)
    (str "verified:" (name (or scheme form)))
    (name signature)))

(defn str->verdict
  "The verdict verdict->str wrote as `s`, or nil for any other word."
  [s]
  (case s
    "verified:canonical" {:signature :verified :form :canonical}
    "verified:legacy" {:signature :verified :form :legacy}
    "verified:mldsa87-p384" {:signature :verified :form :canonical :scheme :mldsa87-p384}
    "unsigned" {:signature :unsigned}
    "bad-signature" {:signature :bad-signature}
    nil))

(defn seed!
  "Remembers verdicts judged earlier under the actors file whose digest is
   `actors`, from `leaves` of {:hash :sig :verdict :kind} with :sig the
   sha256 of the signature, so judging those records again is a cache hit.
   Nothing is remembered unless `reg` is the registry of that same actors
   file, nor while that file has a validity window: a leaf does not say at
   which time its verdict was judged, and under a window the time decides.
   A verdict already judged in this process is kept.

   Only verified leaves are taken. A kajero that does not know a type of
   signature calls it bad, and taking that over would keep a good record
   bad for as long as the actors file stays the same. Returns the number
   taken."
  [reg actors leaves]
  (if-not (and reg actors (= actors (:digest reg)) (not (:windowed? reg)))
    0
    (let [^ConcurrentHashMap cache (:verdicts reg)]
      (reduce (fn [n {:keys [hash sig verdict kind]}]
                (let [v (str->verdict verdict)]
                  (if (and sig (= :verified (:signature v)))
                    (do (.putIfAbsent cache [kind hash sig] v) (inc n))
                    n)))
              0
              leaves))))

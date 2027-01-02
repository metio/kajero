;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.core
  "A notebook: entries written and revised by actors, observed to hold or
   fail, linked to each other, and found again by selector.

   Every write is a record with its author, its time and its evidence,
   hashed over its canonical bytes and, when the actor has a key, signed. A
   notebook whose signing is :required refuses unsigned writes; one whose
   signing is :optional takes them and marks them unsigned. A signature is
   checked against the actors file before anything is written."
  (:require [clojure.string :as str]
            [kajero.checkpoint :as checkpoint]
            [kajero.cite :as cite]
            [kajero.cutover :as cutover]
            [kajero.data :as data]
            [kajero.log :as log]
            [kajero.data-query :as dq]
            [kajero.derived :as derived]
            [kajero.evidence :as evidence]
            [kajero.evidence.config :as evidence-config]
            [kajero.index :as index]
            [kajero.merkle :as merkle]
            [kajero.migrate :as migrate]
            [kajero.provenance :as provenance]
            [kajero.rank :as rank]
            [kajero.recheck :as recheck]
            [kajero.record :as record]
            [kajero.revisions :as revs]
            [kajero.scans :as scans]
            [kajero.secrets :as secrets]
            [kajero.select :as select]
            [kajero.signature :as signature]
            [kajero.standing :as standing]
            [kajero.store :as store]
            [kajero.tik :as tik]
            [kajero.usage :as usage]
            [kajero.verify :as verify])
  (:import (java.time Duration Instant)
           (java.util.concurrent Executors ScheduledExecutorService ThreadFactory TimeUnit)))

(def ^:dynamic *now*
  "The clock of a write or a read; tests bind it."
  nil)

(defn- now ^Instant [] (or *now* (Instant/now)))

(declare warm-up!)

(def link-types select/link-types)

(defn- warm-on-append
  "What a notebook computes for a record it has just written: every value
   a search derives from a revision, and the revision's signature verdict,
   so the first search after a write finds them computed. `after`, when
   given, runs last with the kind and the record."
  [verifier after]
  (fn [kind rec hash values]
    (when (= :revision kind)
      (some-> values derived/realise!)
      (verify/verdict verifier kind rec hash))
    (when after (after kind rec))))

(defn- leaves-fn
  "The Merkle leaves of records, for the index - see kajero.index/indexed:
   every record judged under one reading of the actors file, in parallel,
   so a verdict a checkpoint seeded is a cache hit and only the others are
   checked. Throws when a signature could not be judged: a leaf states a
   verdict, and none was reached, so the tree stays incomplete and no
   checkpoint is signed until a rebuild judges every record. The leaf of a
   record signed with a retired key carries its signer
   (kajero.verify/retired-signer) as the metadata :kajero.cutover/signer,
   which no digest covers."
  [verifier]
  (fn [records]
    (let [reg (verify/registry verifier)
          judged (verify/judge-all verifier reg records)]
      (when-let [why (some (comp :unjudged second) judged)]
        (throw (ex-info (str "a signature could not be judged: " why) {:reason :kajero/signature-unjudged})))
      {:actors (:digest reg)
       :leaves (mapv (fn [[kind rec] [h v]]
                       (let [leaf (checkpoint/leaf kind rec h v)]
                         (if-let [signer (and reg (verify/retired-signer verifier reg rec v))]
                           (with-meta leaf {:kajero.cutover/signer signer})
                           leaf)))
                     records judged)})))

(defn- log!
  [& xs]
  (apply log/message! "warning" xs))

(defn- prepare-checkpoints
  "The checkpoint state of a notebook whose settings are `cfg` - see
   kajero.checkpoint/settings - before anything is read from its
   checkpoints: the key checked against the actors file, and the warm-up
   still to run - see warm-up!. A notebook whose checkpoints can not be
   trusted at all has nothing to warm up."
  [cfg verifier]
  (let [{:keys [config warnings]} (checkpoint/prepare cfg (:text (verify/registry verifier)))]
    (run! log! warnings)
    (atom {:config config :latest nil :warnings (vec warnings) :seeded 0 :writes 0 :candidates []
           :phase (if config :warming :ready)})))

(defn- load-checkpoint!
  "Reads the latest valid checkpoint and seeds its verdicts into the
   verifier's cache when it was judged under the actors file as it is now."
  [ck verifier]
  (let [reg (verify/registry verifier)
        loaded (checkpoint/latest (:config @ck))
        latest (:latest loaded)
        actors (get-in latest [:header :actors])
        seeded (if latest (verify/seed! reg actors (:leaves latest)) 0)
        {other true own false} (group-by #(some? (:other-key-type %)) (:warnings loaded))
        warnings (cond-> (mapv #(str "checkpoint " (:file %) " ignored: " (:reason %)) own)
                   (seq other)
                   (conj (str (count other) (if (= 1 (count other)) " checkpoint is" " checkpoints are") " signed under an " (:other-key-type (first other))
                              " key while the pinned checkpoint key is " (get-in @ck [:config :key-type])
                              (if (= 1 (count other)) "; it is ignored" "; they are ignored")
                              (when-not latest
                                (str ", every record is judged again, and the next checkpoint is signed"
                                     " under the pinned key"))))
                   (and latest (not= actors (:digest reg)))
                   (conj (str "the actors file changed since checkpoint " (:file latest)
                              ", so every signature is judged again")))]
    (run! log! warnings)
    (swap! ck (fn [c] (-> c
                          (assoc :latest latest :seeded seeded :ignored (vec (:warnings loaded)))
                          (update :warnings #(into (vec %) (remove (set %)) warnings)))))))

(defmacro ^:private scanning
  "body under a permit of the notebook's scan budget - see kajero.scans."
  [nb & body]
  `(scans/with-permit (:scans ~nb) (fn [] ~@body)))

(defn with-scan
  "(f) under one permit of the scan budget of `nb`, which every
   whole-notebook scan f makes through this namespace shares, so a caller
   holds one permit across several of them. Refuses as :kajero/busy when
   none is free - see kajero.scans."
  [nb f]
  (scans/with-permit (:scans nb) f))

(defn notebook
  "{:path \"notes.db\"} for SQLite or {:dir \"notes/\"} for flat files, with
   :signing :optional|:required, :actors \"allowed_signers\", and :tik-root, the
   tik store whose tickets evidence may cite as tik:<id>. :tik-status replaces
   the lookup of a ticket, :check the check of an SSHSIG and
   :check-composite that of a composite, for tests.
   :tik-verify is :background (the default: a read shows a cited ticket
   pending until a background thread has verified it) or :sync (a read
   waits for the verdicts, for a one-shot command) - see
   kajero.tik/store-lookup.

   :evidence-config names the resolvers that check the other kinds of
   evidence - Git commits, digest-pinned URLs, GitHub pull requests and
   issues - as a map or the path of an EDN file (see
   kajero.evidence.config); :tik-verify :sync makes them
   check in the calling thread too. :resolvers replaces the resolvers it
   builds, for tests.

   The store sits behind an in-memory index - see kajero.index - whose
   :refresh-ms says how old it may get before a read picks up what other
   processes wrote; :index? false reads the store directly.

   :checkpoint, the settings of kajero.checkpoint/settings, makes the index
   keep a Merkle tree over every record and its verdict. The latest valid
   checkpoint's verdicts are taken for the records it covers unchanged, so
   warming up judges only the records added or changed since; the records
   it held that are gone are reported by `missing-records`. Only
   keep-checkpointing! signs new checkpoints. The notebook warms up - see
   warm-up! - before it is returned, unless :warm-up is :background, which
   leaves it to verify-in-background!, so a server answers at once.

   :anchors, the settings of kajero.anchor/settings, names the retained
   anchors `backdating` compares the records of retired keys with.

   Searches and reads made through search! and open! are counted beside
   the notebook - see kajero.usage: in the database's usage tables, or in
   <dir>.usage.edn next to a flat-file notebook. The counts are held in
   memory until flush! or close! writes them.

   :rechecks, the prepared re-check configuration (see
   kajero.recheck.config), makes a write whose labels name a re-check
   that would not run come back with a warning saying why.
   :rechecks-scheduled? says that the process runs the scheduler of those
   re-checks, which kajero_rechecks reports.

   :scans, a kajero.scans budget the process shares among its notebooks,
   makes every whole-notebook scan take one of its permits, refusing as
   :kajero/busy when none is free; without it a scan takes none."
  [{:keys [signing actors tik-root tik-status tik-verify dir refresh-ms index? check check-composite checkpoint warm-up anchors
           evidence-config resolvers rechecks rechecks-scheduled? scans]
    :or {signing :optional index? true tik-verify :background} :as opts}]
  (let [resolvers (or resolvers (evidence-config/resolvers (evidence-config/config evidence-config)
                                                           {:verify tik-verify}))
        s (store/open opts)
        verifier (verify/verifier actors (cond-> {}
                                           check (assoc :check check)
                                           check-composite (assoc :check-composite check-composite)))
        ck (when (and checkpoint index?) (prepare-checkpoints checkpoint verifier))
        trees? (boolean (and ck (:config @ck)))
        after (when trees?
                (fn [_ _]
                  (let [{:keys [writes on-threshold config]} (swap! ck update :writes inc)]
                    (when (and on-threshold (>= (long writes) (long (:writes config))))
                      (on-threshold)))))
        st (if index?
             (index/indexed s (cond-> {:refresh-ms refresh-ms :on-append (warm-on-append verifier after)}
                                trees? (assoc :leaves (leaves-fn verifier))))
             s)
        nb {:store st
            :signing signing :actors actors
            :verifier verifier
            :checkpoints ck
            :anchors anchors
            :backdating (atom nil)
            :citations (atom nil)
            :usage (usage/recorder (if dir (usage/file-log (usage/beside dir)) (usage/sqlite-log (:conn s))))
            :tik-status (or tik-status (when tik-root (tik/cached (tik/store-lookup tik-root {:verify tik-verify}))))
            :resolvers (vec resolvers)
            :rechecks rechecks
            :rechecks-scheduled? (boolean (and rechecks rechecks-scheduled?))
            :scans scans}]
    (when-not (= :background warm-up) (warm-up! nb))
    nb))

(defn flush!
  "Writes the usage counts held in memory - see kajero.usage."
  [nb]
  (usage/flush! (:usage nb)))

(declare stop-checkpointing!)

(defn close!
  "Stops the notebook's periodic flush and checkpoints, if they run,
   writes the counts still held in memory and signs a last checkpoint when
   the notebook signs them."
  [nb]
  (stop-checkpointing! nb)
  (usage/close! (:usage nb)))

(defn keep-flushing!
  "Writes the usage counts every usage/flush-interval-ms, and once more
   when the JVM shuts down. For a long-running server."
  [nb]
  (usage/start-flushing! (:usage nb))
  (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable (fn [] (close! nb))))
  nb)

(defn- tik-resolver
  "The resolver of tik citations, over the notebook's tik lookup."
  [{:keys [tik-status]}]
  (tik/resolver tik-status))

(defn- check-evidence!
  "Runs every resolver's admission check over a write's evidence: tik
   refuses a citation of a ticket the bound store does not hold (a
   notebook bound to no store takes citations unchecked); the other kinds
   are advisory and admit everything."
  [nb evidence]
  (evidence/admit-all! (cons (tik-resolver nb) (:resolvers nb)) evidence))

(defn tickets
  "The tickets an entry's records cite, with their title and current stages
   when the notebook is bound to a tik store."
  [nb records]
  (evidence/results (tik-resolver nb) (mapcat :evidence records)))

(defn evidence-checks
  "What the notebook's resolvers other than tik's say about the evidence
   of an entry's records - see kajero.evidence: one result per cited
   reference, kind by kind in the order the resolvers are configured."
  [{:keys [resolvers]} records]
  (let [items (vec (mapcat :evidence records))]
    (into [] (mapcat #(evidence/results % items)) resolvers)))

(defn- refuse!
  [reason message data]
  (throw (ex-info message (assoc data :reason reason))))

(defn- evidence-list
  "Evidence as a vector of strings. One string is one item: a client that
   sends a bare string instead of a list means one piece of evidence, and
   taking it apart into characters would store nonsense."
  [evidence]
  (cond
    (nil? evidence) []
    (string? evidence) [evidence]
    (and (sequential? evidence) (every? string? evidence)) (vec evidence)
    :else (refuse! :kajero/bad-evidence "evidence is a list of strings" {:evidence evidence})))

(defn- check-seal
  "`sig`, the signature the record `rec` of `kind` is about to be written
   with, whoever made it, once it verifies as every reader will judge it;
   nil for an unsigned write the notebook accepts."
  [{:keys [signing verifier]} kind rec sig]
  (if (nil? sig)
    (when (= :required signing)
      (refuse! :kajero/unsigned "this notebook requires signed writes" {:actor (:actor rec)}))
    (let [{:keys [signature unjudged]} (verify/admit verifier kind rec sig)]
      (cond
        unjudged
        (refuse! :kajero/signature-unjudged (str "the signature could not be judged, so nothing was written: " unjudged)
                 {:actor (:actor rec)})

        (not= :verified signature)
        (refuse! :kajero/bad-signature
                 (format "the signature does not verify as %s against the actors file" (:actor rec))
                 {:actor (:actor rec)})

        :else sig))))

(defn- seal
  "The signature a write carries, after checking it - see check-seal. `signer`
   is the path of an OpenSSH key, or a function of the kind and the
   record's canonical bytes that returns the signature, as
   kajero.signature/composite-signer makes one; nil signs nothing."
  [nb kind rec signer]
  (check-seal nb kind rec
              (cond
                (nil? signer) nil
                (fn? signer) (signer kind (record/->bytes rec))
                :else (do (signature/refuse-composite-key! signer "the signing key")
                          (record/sign signer rec)))))

(defn- check-actor!
  [actor]
  (when (str/blank? actor) (refuse! :kajero/no-actor "every write names its actor" {})))

(defn- attributed
  "`rec` with :for, the person a write of the pages was made for, when
   `for` names one. The record stays signed by its :actor, the pages'
   actor, which attests that the logged-in person asked for the write."
  [rec for-actor]
  (if (nil? for-actor)
    rec
    (do (when-not (and (string? for-actor) (not (str/blank? for-actor)))
          (refuse! :kajero/bad-for "a write made for a person names that person's actor" {}))
        (assoc rec :for for-actor))))

;; ------------------------------------------------------------------ reads

(def ^:private min-prefix
  "The shortest id prefix taken as an id; prose and tik quote eight."
  4)

(defn resolve-among
  "The id in `ids` that `id` names: the id itself, or the one id it is a
   prefix of, at least four characters long. nil when nothing fits;
   ex-info {:reason :kajero/ambiguous-id :candidates [...]} when more than
   one does."
  [ids id]
  (let [id (some-> id str/trim)]
    (cond
      (str/blank? id) nil
      (some #{id} ids) id
      (< (count id) min-prefix) nil
      :else (let [fits (vec (sort (filter #(str/starts-with? % id) ids)))]
              (case (count fits)
                0 nil
                1 (first fits)
                (refuse! :kajero/ambiguous-id
                         (str "the id " id " fits " (count fits) " entries: " (str/join ", " fits))
                         {:id id :candidates fits}))))))

(declare entry-ids)

(defn resolve-id
  "The entry id `id` names in the notebook - see resolve-among - or `id`
   unchanged when it names none, so the caller's own refusal reports it."
  [nb id]
  (or (resolve-among (entry-ids nb) id) id))

(defn- revisions-of [nb entry] (store/revisions (:store nb) entry))
(defn- observations-of [nb entry] (store/observations (:store nb) entry))
(defn- links-of [nb entry] (store/links (:store nb) entry))

(declare live?)

(defn- superseders
  "The entries whose supersedes links among `links` target `id` and whose
   current revision is not retired, distinct and sorted by id. A retired
   entry withdraws what it said, its links included, so its supersedes
   link replaces nothing until the entry is restored."
  [nb id links]
  (into [] (comp (filter #(and (= "supersedes" (:type %)) (= id (:target %))))
                 (map :source) (distinct) (filter #(live? nb %)))
        (sort-by :source links)))

(defn current
  "The entry's current revision, or nil: its one head, or of the heads of
   a forked entry the one every copy shows first - see kajero.revisions."
  [nb entry]
  (store/head (:store nb) entry))

(defn heads
  "{hash revision} of the entry's heads; more than one when it is forked."
  [nb entry]
  (store/heads (:store nb) entry))

(defn- values-of
  "The values derived from the revision `rev` of `entry` - see
   kajero.derived/values: those the store keeps while `rev` is a head, else
   fresh ones that only the caller holds, so a reader still holding a
   revision superseded a moment ago gets its own values."
  [nb entry rev]
  (or (store/head-values (:store nb) entry rev) (derived/values rev)))

(defn- current-hash
  "The hash of the entry's current revision, or nil without one."
  [nb entry]
  (when-let [rev (current nb entry)]
    @(:hash (values-of nb entry rev))))

(defn- entry-ids [nb] (store/entries (:store nb)))

(defn reference-resolver
  "A function from the id or id prefix of a [[...]] reference to the one
   entry of `nb` it names, nil when it names none or several. It reads
   nothing but this notebook, so an id of another notebook resolves to
   nil exactly as an id nobody wrote."
  [nb]
  (cite/resolver (entry-ids nb)))

(defn- registry
  "The actors file as one request reads it, for every verdict the request
   judges - see kajero.verify/registry."
  [nb]
  (verify/registry (:verifier nb)))

(defn- signature
  "Whether the signature of the record of `kind` verifies against the
   actors file `reg`: {:signature :verified|:unsigned|:bad-signature}, see
   kajero.verify.
   `hash` is the record's hash when the caller has it already."
  [nb reg kind rec hash]
  (verify/verdict (:verifier nb) reg kind rec hash))

(defn verify-current!
  "Judges the signature of every entry's current revision, which every
   search reads, so later searches find the verdicts cached. The records
   are judged in parallel. Returns the number judged. The web and MCP
   servers run it on a background thread at start; a read that comes first
   judges what it needs itself."
  [nb]
  (let [s (:store nb)]
    (verify/warm! (:verifier nb)
                  (keep #(when-let [head (store/head s %)]
                           [:revision head (some-> (store/head-values s % head) :hash deref)])
                        (store/entries s)))))

(defn verify-in-background!
  "Runs warm-up! and then verify-current! on a daemon thread, so a server
   answers while the checkpoint is read, the tree is built and the
   verdicts are judged, and the thread never keeps the JVM alive. A failure
   is logged; reads judge what they need themselves either way."
  ^Thread [nb]
  (doto (Thread. ^Runnable (fn []
                             (try (warm-up! nb)
                                  (verify-current! nb)
                                  (catch Exception e
                                    (log/message! "error" "verifying signatures in the background failed:"
                                                  (or (ex-message e) (.getName (class e)))))))
                 "kajero-verify")
    (.setDaemon true)
    (.start)))

;; ------------------------------------------------------------- checkpoints

(defn- warm?
  "Whether the notebook's checkpoint comparison has run and its tree is
   complete."
  [ck s]
  (and (= :ready (:phase @ck)) (or (nil? (:config @ck)) (boolean (:ready? (index/tree s))))))

(defn missing-records
  "The records the latest checkpoint held, or carried as missing, that the
   store does not hold now, as Merkle leaves {:hash :sig :verdict :kind
   :entries}; empty without checkpoints, and nil while the notebook warms
   up, since nothing is known about them before the comparison has run."
  [nb]
  (if-let [ck (:checkpoints nb)]
    (when (warm? ck (:store nb))
      (let [t (:merkle (index/tree (:store nb)))]
        (filterv #(nil? (merkle/lookup t (:hash %))) (:candidates @ck))))
    []))

(defn- missing-entry-ids
  [nb]
  (into #{} (mapcat :entries) (missing-records nb)))

(defn- settle-checkpoints!
  "Compares the latest checkpoint with the records of the complete tree:
   the records it held that are gone now are the candidates
   `missing-records` reports while they stay gone."
  [ck s]
  (let [{:keys [latest]} @ck
        t (:merkle (index/tree s))
        gone (if latest (checkpoint/missing latest t) [])]
    (swap! ck assoc :candidates gone)
    (when latest
      (log! (str "checkpoint " (:file latest) " covers " (checkpoint/covered latest t) " of "
                 (merkle/size t) " records")))
    (when (seq gone)
      (log! (str (count gone) " records of the latest checkpoint are missing from the store")))))

(defn warm-up!
  "Reads the latest valid checkpoint, seeds its verdicts, completes the
   index's Merkle tree and compares the two, then marks the checkpoints
   ready and asks keep-checkpointing!, when it runs, for a checkpoint.
   Until then `missing-records` is nil and no checkpoint is signed. A
   failure is recorded as the warm-up's :error and thrown; signing tries
   the warm-up again. Does nothing for a notebook without checkpoints or
   one already warm. Returns the notebook."
  [nb]
  (when-let [ck (:checkpoints nb)]
    (when (and (:config @ck) (not= :ready (:phase @ck)))
      (locking ck
        (when-not (= :ready (:phase @ck))
          (swap! ck #(assoc % :phase :warming :started (or (:started %) (System/nanoTime)) :error nil))
          (try
            (load-checkpoint! ck (:verifier nb))
            (index/build-tree! (:store nb))
            (settle-checkpoints! ck (:store nb))
            (swap! ck assoc :phase :ready :finished (System/nanoTime))
            (catch Exception e
              (swap! ck assoc :phase :failed :error (or (ex-message e) (.getName (class e))))
              (log! "warming up the checkpoints failed -" (:error @ck))
              (throw e)))))
      (when-let [request (:on-threshold @ck)] (request))))
  nb)

(defn- tree-actors
  "The digest of the actors file every leaf of the index's tree was judged
   under, or ::mixed when they were judged under several or a leaf could
   not be computed. An empty tree takes `current`."
  [{:keys [actors stale?]} current]
  (cond
    stale? ::mixed
    (empty? actors) current
    (= 1 (count actors)) (first actors)
    :else ::mixed))

(def missing-shown
  "The most missing records a status lists one by one."
  100)

(defn- refuse-backdating
  "The backdating answer that nothing is known, and why."
  [reason]
  {:state :unknown :reason reason})

(defn- compare-with-anchors
  "The backdating answer over the tree `t`, whose leaves were judged under
   the registry `reg`, and what kajero.cutover/read-anchors answered. The
   entries of every unanchored record are under :entries."
  [verifier reg t {:keys [anchors reason]}]
  (if reason
    (refuse-backdating reason)
    (let [ks (cutover/report anchors (merkle/leaves t) #(:kajero.cutover/signer (meta %))
                             #(verify/granted-at? verifier reg %1 %2))
          records (into [] (mapcat :unanchored) ks)
          unknown (some :reason ks)
          ;; a count of nothing next to :unknown would read as a clean answer
          counted (fn [m n] (if (and (zero? (long n)) (= :unknown (:state m))) (dissoc m :unanchored) (assoc m :unanchored n)))]
      (-> {:state (if unknown :unknown :checked)
           :unanchored-records (vec (take missing-shown records))
           :keys (mapv #(-> %
                            (assoc :valid-before (verify/valid-before reg (:actor %) (:key %)))
                            (counted (count (:unanchored %))))
                       ks)
           :entries (into #{} (mapcat :entries) records)}
          (cond-> unknown (assoc :reason unknown))
          (counted (count records))))))

(defn- judged-backdating
  "`backdating` with the entries of every unanchored record under :entries,
   and :warming? while the notebook warms up. The tree is read once and
   judged by its own :ready?, since a warm-up that ends in between would
   vouch for a tree read before it. Whatever fails on the way to the
   answer, such as reading an anchor or running ssh-keygen, leaves it
   unknown."
  [{:keys [checkpoints store verifier anchors] cache :backdating :as nb}]
  (let [reg (registry nb)]
    (when (seq (:bounded reg))
      (if-not (and checkpoints (:config @checkpoints))
        (refuse-backdating "checkpoints are off, so the records are not compared with an anchor")
        (let [{:keys [merkle] :as t} (index/tree store)]
          (cond
            (not (and (:ready? t) (warm? checkpoints store)))
            (assoc (refuse-backdating "the notebook is warming up") :warming? true)

            (not= (:digest reg) (tree-actors t (:digest reg)))
            (refuse-backdating "the records are not all judged under the actors file as it is now")

            :else
            (try
              (locking cache
                (let [files (cutover/state-key anchors (:digest reg))
                      k [files (merkle/digest merkle)]
                      held @cache]
                  (if (= k (:key held))
                    (:answer held)
                    (let [read (if (= files (first (:key held)))
                                 (:read held)
                                 (cutover/read-anchors anchors (:text reg)))
                          answer (compare-with-anchors verifier reg merkle read)]
                      (reset! cache {:key k :read read :answer answer})
                      answer))))
              (catch Exception e
                (let [why (or (ex-message e) (.getName (class e)))]
                  (log! "comparing the records with the anchors failed -" why)
                  (refuse-backdating (str "comparing the records with the anchors failed: " why)))))))))))

(defn backdating
  "The verified records of retired keys that the store took in after the
   key was retired - see kajero.cutover: nil when no line of the actors
   file has valid-before, else

     {:state :checked|:unknown :reason why :unanchored n
      :unanchored-records [{:hash :kind :entries :actor :at} ...]
      :keys [{:actor :key :valid-before :records :state :reason :anchor
              :checkpoint-at :unanchored} ...]}

   :state is :unknown, with the :reason, when any retired key has a record
   whose cutover anchor is not known; what the other keys show stays
   listed, and :unanchored is left out rather than zero. At most
   `missing-shown` records are listed. The records a key signed between
   its :valid-before and :checkpoint-at would not be found. The anchors are
   read again only when they, their signatures, the witnesses or the actors
   file change. An unanchored record is a suspicion: its signature
   verifies."
  [nb]
  (some-> (judged-backdating nb) (dissoc :entries :warming?)))

(defn- unanchored-entries
  "The ids of the entries with an unanchored record - see `backdating`.
   Refuses while that is not known."
  [nb]
  (let [{:keys [state reason entries warming?]} (judged-backdating nb)]
    (cond
      (not= :unknown state) (or entries #{})
      warming?
      (refuse! :kajero/warming-up
               (str "unanchored is pending: the notebook is still judging its records; "
                    "ask again once kajero_checkpoint reports the warm-up ready")
               {})
      :else (refuse! :kajero/cutover-unknown (str "unanchored is not known: " reason) {}))))

(defn- warm-up-status
  [{:keys [phase started finished error]}]
  (cond-> {:state phase}
    (and started finished) (assoc :seconds (/ (quot (- (long finished) (long started)) 1000000) 1000.0))
    error (assoc :error error)))

(defn- checkpoint-standing
  "checkpoint-status without :backdating."
  [nb]
  (if-let [ck (:checkpoints nb)]
    (let [{:keys [config latest warnings writes seeded] :as c} @ck
          reg (registry nb)
          gone (missing-records nb)
          t (index/tree (:store nb))
          d (tree-actors t (:digest reg))
          h (:header latest)]
      (cond-> {:enabled? (some? config)
               :signing? (boolean (:key config))
               :warnings warnings}
        config (assoc :dir (:dir config)
                      :key-type (:key-type config)
                      :ignored (vec (:ignored c))
                      :warm-up (warm-up-status c)
                      :seeded seeded
                      :writes-since writes)
        (and config (nil? gone)) (assoc :missing :pending)
        (and config gone) (assoc :records (merkle/size (:merkle t))
                                 :root (when (and (not= ::mixed d) (= d (:digest reg)))
                                         (merkle/root merkle/format-version d (merkle/digest (:merkle t))))
                                 :covered (if latest (checkpoint/covered latest (:merkle t)) 0)
                                 :missing (count gone)
                                 :missing-records (vec (take missing-shown gone)))
        latest (assoc :latest {:file (:file latest) :root (:root h) :at (:at h)
                               :age-seconds (max 0 (.getSeconds (Duration/between (Instant/parse (:at h)) (now))))
                               :leaves (:leaves h) :missing (:missing h)
                               :actors-match? (= (:actors h) (:digest reg))})))
    {:enabled? false}))

(defn checkpoint-status
  "Where the notebook's checkpoints stand: whether they are on and this
   process signs them, the type of the pinned key, where the warm-up -
   see warm-up! - stands, the root of the records as they are now, the latest valid checkpoint with its
   root, time and age, how many records it covers unchanged, the records
   it held that are missing now (the first `missing-shown` of them
   listed), the writes since it was signed, the checkpoints newer than it
   that were ignored because they are not valid under the pinned key
   ({:file :reason} under :ignored), and every warning about the
   checkpoint key or a checkpoint that was ignored. While the notebook
   warms up, :missing is :pending and nothing is said about the root, the
   records covered or the missing records. :backdating is what `backdating`
   answers, left out when no key has an end."
  [nb]
  (let [b (backdating nb)]
    (cond-> (checkpoint-standing nb)
      b (assoc :backdating b))))

(defn sign-checkpoint!
  "Signs a checkpoint of the records the index holds now, unless the
   latest one already has the same root and the same missing records.
   An actors file that changed since the leaves were judged makes the
   index judge every record again first. Nothing is signed while the
   notebook warms up, so no checkpoint covers part of the records; a
   warm-up that failed is tried again first. Returns the checkpoint signed
   or kept, or nil when this notebook signs none or is not warm yet."
  [nb]
  (when-let [ck (:checkpoints nb)]
    (when (and (get-in @ck [:config :key])
               (or (= :ready (:phase @ck))
                   (and (= :failed (:phase @ck)) (= :ready (:phase @(:checkpoints (warm-up! nb)))))))
      (locking ck
        (let [reg (registry nb)
              st (:store nb)
              ;; writers count without this lock; read before the tree, so
              ;; every write counted here is in it and a write that lands
              ;; while the checkpoint is signed stays counted
              w0 (long (:writes @ck))
              t0 (index/tree st)
              t (if (= (:digest reg) (tree-actors t0 (:digest reg))) t0 (index/rebuild-tree! st))
              d (tree-actors t (:digest reg))]
          (when (and (not= ::mixed d) (:ready? t))
            (let [gone (missing-records nb)
                  {:keys [latest config]} @ck
                  h (:header latest)
                  root (merkle/root merkle/format-version d (merkle/digest (:merkle t)))]
              (if (and latest (= root (:root h)) (= (merkle/digest (merkle/build gone)) (:missing-tree h)))
                (do (swap! ck update :writes - w0) latest)
                (let [c (checkpoint/sign! config {:tree (:merkle t) :actors d :missing-leaves gone :at (now)})]
                  (swap! ck #(-> % (assoc :latest c :candidates gone) (update :writes - w0)))
                  c)))))))))

(defn- daemon-factory
  ^ThreadFactory [thread-name]
  (reify ThreadFactory
    (newThread [_ r] (doto (Thread. ^Runnable r ^String thread-name) (.setDaemon true)))))

(defn- sign-quietly!
  [nb when-text]
  (try (sign-checkpoint! nb)
       ;; any Throwable would end the schedule of keep-checkpointing!
       #_{:splint/disable [lint/catch-throwable]}
       (catch Throwable e
         (log! (str "signing a checkpoint " when-text " failed -") (or (ex-message e) (.getName (class e)))))))

(defn keep-checkpointing!
  "Signs a checkpoint once the notebook is warm, then every :interval-ms,
   after every :writes writes and once more when the JVM shuts down or the
   notebook is closed, on a daemon thread of its own. A notebook that signs no checkpoints is
   returned unchanged. For a long-running server."
  [nb]
  (when-let [ck (:checkpoints nb)]
    (when-let [{:keys [interval-ms]} (when (get-in @ck [:config :key]) (:config @ck))]
      (let [^ScheduledExecutorService exec (Executors/newSingleThreadScheduledExecutor (daemon-factory "kajero-checkpoint"))
            queued (atom false)
            ;; a Throwable would end the schedule, and sign-quietly! logs its own
            task (fn [] (reset! queued false) (sign-quietly! nb "on schedule"))
            hook (Thread. ^Runnable (fn [] (sign-quietly! nb "at shutdown")) "kajero-checkpoint-shutdown")]
        (swap! ck assoc
               :on-threshold (fn [] (when (compare-and-set! queued false true) (.execute exec ^Runnable task)))
               :running {:exec exec :hook hook})
        ;; The first checkpoint waits for the warm-up, which asks for one
        ;; itself when it ends after this point.
        (when (= :ready (:phase @ck)) ((:on-threshold @ck)))
        (.scheduleWithFixedDelay exec ^Runnable task (long interval-ms) (long interval-ms) TimeUnit/MILLISECONDS)
        (.addShutdownHook (Runtime/getRuntime) hook))))
  nb)

(defn- stop-checkpointing!
  "Stops what keep-checkpointing! started and signs a last checkpoint."
  [nb]
  (when-let [ck (:checkpoints nb)]
    (when-let [{:keys [^ScheduledExecutorService exec hook]} (:running @ck)]
      (swap! ck dissoc :running :on-threshold)
      (.shutdownNow exec)
      (try (.removeShutdownHook (Runtime/getRuntime) hook)
           ;; the JVM is shutting down already, and the hook signs
           (catch IllegalStateException _ nil))
      (sign-quietly! nb "on close"))))

(defn- corrections
  "Every observation a later one corrected, oldest first:
   {:observation :outcome :revision :actor :at} of the corrected one with
   :corrected-by, :correction (the later outcome, or withdrawn) and the
   :evidence the correction gave. `hashed` is the entry's observations as
   kajero.store/hashed-observations answers them."
  [hashed]
  (let [by-hash (into {} hashed)]
    (->> hashed
         (filter (comp :corrects second))
         (keep (fn [[h c]]
                 (when-let [o (by-hash (:corrects c))]
                   {:observation (:corrects c) :outcome (:outcome o) :revision (:revision o)
                    :actor (:actor o) :at (:at o)
                    :corrected-by h :correction (:outcome c)
                    :corrector (:actor c) :corrected-at (:at c) :evidence (:evidence c)})))
         (sort-by :at)
         vec)))

(defn- counted
  "The observations that count toward a standing: not withdrawn, and not
   corrected by a later observation. `hashed` is the entry's observations
   as kajero.store/hashed-observations answers them."
  [hashed]
  (let [corrected (into #{} (keep (comp :corrects second)) hashed)]
    (for [[h o] hashed
          :when (not (or (= "withdrawn" (:outcome o)) (corrected h)))]
      o)))

(defn- missed
  "The searches that did not find the revision although it held the answer:
   {:selector :actor :at} of each missed observation among `observations`,
   oldest first."
  [observations]
  (->> observations
       (filter #(= "missed" (:outcome %)))
       (map #(select-keys % [:selector :actor :at]))
       (sort-by :at)
       vec))

(defn- facts
  "What a read may need about the entry `id`, each value computed on first
   use and then kept for the rest of the read: `rev` is its current
   revision, `reg` the actors file of the request, `at` the instant the
   standing is derived for, `counts` the usage counts when the read needs
   them, and `hash-of-current` gives the hash of an entry's current
   revision, as `current-hash` does."
  [nb reg at counts hash-of-current id rev]
  (let [values (delay (values-of nb id rev))
        h (delay @(:hash @values))
        links (delay (links-of nb id))
        hashed-observations (delay (store/hashed-observations (:store nb) id))
        all-observations (delay (mapv second @hashed-observations))
        of-current (delay (let [rh @h] (filter #(= rh (:revision %)) (counted @hashed-observations))))
        authorship (delay (store/authorship (:store nb) id))
        state (delay (:signature (signature nb reg :revision rev @h)))
        hs (delay (heads nb id))]
    {:nb nb :id id :rev rev :counts counts
     :hash h :values values
     :links links :hashed-observations hashed-observations :of-current of-current
     :authorship authorship :state state
     :heads hs
     :forked? (delay (revs/forked? @hs))
     :standing (delay (cond-> (standing/derive-standing rev @of-current at)
                        (revs/forked? @hs) (assoc :forked? true)))
     :missed (delay (missed @of-current))
     :superseded? (delay (boolean (seq (superseders nb id @links))))
     :outdated-schema? (delay (boolean (when-let [{schema-entry :entry pinned :revision} (:schema rev)]
                                         (not= pinned (hash-of-current schema-entry)))))
     :actors (delay (into (:actors @authorship) (map :actor) @all-observations))
     :ticket-ids (delay (into (set (tik/ticket-ids (:evidence @authorship)))
                              (mapcat (comp tik/ticket-ids :evidence)) @all-observations))}))

(defn- view
  [nb reg id]
  (let [rev (current nb id)
        f (facts nb reg (now) nil #(current-hash nb %) id rev)
        state @(:state f)
        links @(:links f)]
    {:entry id
     :revision @(:hash f)
     :title (:title rev)
     :body (:body rev)
     :labels (:labels rev)
     :actor (:actor rev)
     :for (:for rev)
     :at (:at rev)
     :evidence (:evidence rev)
     :data (:data rev)
     :schema (:schema rev)
     :signed? (= :verified state)
     :signature state
     :standing @(:standing f)
     :missed @(:missed f)
     :links (mapv #(cond-> (select-keys % [:source :type :target])
                     (and (not= id (:source %)) (not (live? nb (:source %)))) (assoc :source-retired? true))
                  links)
     :superseded? @(:superseded? f)
     :forked? @(:forked? f)
     :heads (revs/head-hashes @(:heads f))
     :retired (:retired rev)
     :outdated-schema? @(:outdated-schema? f)
     :corrections (corrections @(:hashed-observations f))
     :actors @(:actors f)
     :ticket-ids @(:ticket-ids f)}))

(declare schema-users)

(defn- page-entry
  "The entry `id` as a page draws it: entry without the tickets, which
   only the entry's own page and kajero_get show; nil when there is none."
  [nb reg id]
  (when-let [rev (current nb id)]
    (-> (view nb reg id)
        (dissoc :actors :ticket-ids)
        (cond-> (nil? (:for rev)) (dissoc :for))
        (as-> e (if (seq (:corrections e)) e (dissoc e :corrections)))
        (as-> e (if (seq (:missed e)) e (dissoc e :missed)))
        (as-> e (if (:forked? e) e (dissoc e :forked? :heads)))
        (cond-> (nil? (:retired rev)) (dissoc :retired))
        (cond-> (= "schema" (get-in rev [:labels "kind"]))
          (assoc :used-by (schema-users nb id))))))

(defn entry
  "The entry with its current revision, standing, links and the tickets its
   records cite, or nil."
  [nb id]
  (when-let [e (page-entry nb (registry nb) id)]
    (let [records (cons {:evidence (:evidence (store/authorship (:store nb) id))}
                        (observations-of nb id))
          checks (evidence-checks nb records)]
      (cond-> (assoc e :tickets (tickets nb records))
        (seq checks) (assoc :evidence-checks checks)))))

(defn entries
  "The entries of `ids` as entry reads them, without the tickets their
   records cite: what a page of several entries draws. Every verdict is
   judged under one reading of the actors file. Ids without an entry are
   left out."
  [nb ids]
  (let [reg (registry nb)]
    (into [] (keep #(page-entry nb reg %)) ids)))

(def ^:private row-fields
  "How each key of a search row - see kajero.select/compile - is computed
   from the facts of one entry."
  {:labels #(:labels (:rev %))
   :links (fn [{:keys [id links]}]
            (into #{} (map (fn [{:keys [source type target]}] [type (if (= id source) target source)])) @links))
   :data #(:data (:rev %))
   :schema-revision #(get-in (:rev %) [:schema :revision])
   :outdated-schema? #(deref (:outdated-schema? %))
   :actors #(deref (:actors %))
   :tickets #(deref (:ticket-ids %))
   :paths #(deref (:paths @(:values %)))
   :text #(deref (:text @(:values %)))
   :disputed? #(:disputed? @(:standing %))
   :stale? #(:stale? @(:standing %))
   :missed? #(boolean (seq @(:missed %)))
   :unsigned? #(= :unsigned @(:state %))
   :bad-signature? #(= :bad-signature @(:state %))
   :unverified? #(not= :verified @(:state %))
   :superseded? #(deref (:superseded? %))
   :forked? #(deref (:forked? %))
   :retired? #(some? (:retired (:rev %)))
   ;; search replaces this with one comparison for all entries
   :missing-records? (fn [{:keys [nb id]}] (contains? (missing-entry-ids nb) id))
   :unanchored? (fn [{:keys [nb id]}] (contains? (unanchored-entries nb) id))
   :usage (fn [{:keys [counts id]}] (when counts (usage/of-entry counts id)))})

(deftype ^:private Row [facts fields ^java.util.HashMap memo]
  clojure.lang.ILookup
  (valAt [this k] (.valAt this k nil))
  (valAt [_ k _]
    (if (.containsKey memo k)
      (.get memo k)
      (let [compute (or (get fields k)
                        (throw (ex-info (str "a selector read the row key " k " it did not declare")
                                        {:reason :kajero/undeclared-row-key :key k})))
            v (compute facts)]
        (.put memo k v)
        v))))

(defn- row
  "The search row of the entry facts `f`, offering only the keys of
   `fields` and computing each the first time the selector reads it."
  [fields f]
  (->Row f fields (java.util.HashMap.)))

(defn- live?
  "Whether the entry is not retired. Reads that list entries - search,
   labels, similar - skip retired ones unless asked for them."
  [nb id]
  (nil? (:retired (current nb id))))

(defn first-line
  "The first line of `body` as (first (clojure.string/split-lines body))
   gives it, without splitting the rest of the body: nil when the body is
   nothing but line breaks, \"\" for a nil or empty body."
  [body]
  (let [^String b (or body "")
        i (.indexOf b "\n")]
    (if (neg? i)
      b
      (let [line (subs b 0 (if (and (pos? i) (= \return (.charAt b (dec i)))) (dec i) i))]
        (when-not (and (= "" line) (re-matches #"(?:\r?\n)+" b))
          line)))))

(defn- citation-input
  "What kajero.cite/incoming reads about the entry `id`."
  [nb id]
  (let [rev (current nb id)
        links (links-of nb id)]
    {:entry id :body (:body rev) :links links :retired (:retired rev)
     :superseded? (boolean (seq (superseders nb id links)))}))

(defn- citations
  "How many entries cite each entry - see kajero.cite - computed once per
   generation of the store and kept until a record changes it. The
   generation is read before the records, so what is kept is never older
   than the generation it is kept for. A store without generations counts
   afresh every time."
  [nb]
  (let [g (store/generation (:store nb))
        memo (:citations nb)
        [kept-g kept] (some-> memo deref)]
    (if (and g (= g kept-g))
      kept
      (let [c (cite/incoming (map #(citation-input nb %) (entry-ids nb)))]
        (when (and g memo) (reset! memo [g c]))
        c))))

(defn- summary
  "The search summary of one returned entry."
  [f terms compiled data-terms scored]
  (let [{:keys [id rev]} f
        v (cond-> {:entry id :revision @(:hash f) :title (:title rev) :labels (:labels rev) :at (:at rev)
                   :standing @(:standing f) :signature @(:state f)}
            (seq terms) (assoc :score (:score scored) :citations (:citations scored) :rank (:rank scored)
                               :matches (rank/matches-compiled (:text scored) compiled)))]
    (-> (select-keys v [:entry :revision :title :labels :at :standing :signature :score :citations :rank :matches])
        (cond-> (:retired rev) (assoc :retired (:retired rev))
                data-terms (assoc :rows (dq/matching (:data rev) data-terms)))
        (assoc :summary (first-line (:body rev))))))

(defn- page-key
  "Where a ranked entry stands among the results of a search: its rank,
   the time of its current revision and its id."
  [{:keys [facts at] :as scored}]
  {:rank (:rank scored 0) :at at :entry (:id facts)})

(defn- order
  "The order of search results by their page-key: the highest rank first,
   equal ranks most recently changed first, and equal times by entry id,
   so that every result has one place and a page can start after any of
   them."
  [x y]
  (let [by-rank (compare (:rank y) (:rank x))]
    (if (zero? by-rank)
      (let [by-at (compare (:at y) (:at x))]
        (if (zero? by-at) (compare (:entry x) (:entry y)) by-at))
      by-rank)))

(defn- page-of
  "The page of the ordered `items` that starts after the item whose key
   is `after` (with the first item without one) and holds at most `limit`
   items (all with a nil limit). `key-of` gives the key of an item and
   `cmp` compares two keys in the order of `items`. Answers {:page items
   :next key}, :next being the key of the last item of the page when more
   items follow, so that it is the `after` of the next page. A page starts
   after a key, never at an offset, so an item added or removed between
   two pages neither repeats an item already answered nor skips one of
   the next page."
  [cmp key-of items {:keys [limit after]}]
  (let [from (if (some? after) (drop-while #(not (neg? (cmp after (key-of %)))) items) items)
        [page more] (if limit (split-at limit from) [from nil])
        page (vec page)]
    {:page page :next (when (and (seq page) (seq more)) (key-of (peek page)))}))

(declare search-page)

(defn search
  "Summaries of the entries the selector picks. With text terms, each
   summary carries its term :score - see kajero.rank - the number of
   entries in the notebook that cite it as :citations - see kajero.cite -
   and their sum as :rank, the term score plus (cite/boost citations); the
   highest rank comes first, and each summary says per term where it
   matched with the text around it. Equal ranks and selectors without text
   go most recently changed first. With data:
   terms, each summary carries as :rows the elements of its data they pick
   together - see kajero.data-query. Retired entries are left out unless the selector names `retired`.
   A missing-records term refuses with :kajero/warming-up while the
   notebook warms up, since no comparison with the checkpoint has run. An
   unanchored term refuses the same way then, and with
   :kajero/cutover-unknown while `backdating` answers :unknown.
   A never-returned or returned-unopened term reads the usage counts, and
   refuses with :kajero/usage-unreadable when they can not be read. A
   search counts nothing; search! does.

   Only the row keys the selector reads are computed for an entry, and the
   standing, signature and matches only for the entries returned; :limit
   returns the first that many. Every signature a term judges, and every
   signature a summary shows, is judged under the actors file read once
   for the search. search-page answers the same results a page at a time."
  ([nb selector] (search nb selector nil))
  ([nb selector {:keys [limit]}]
   (:entries (search-page nb selector {:limit limit}))))

(defn search-page
  "One page of the summaries search gives for `selector`: at most `limit`
   of them (all with a nil limit), starting after the result whose
   page-key is `after`, or with the first without one. Answers
   {:entries summaries :next key}, :next being the page-key of the last
   summary when more results follow, so that it is the `after` of the
   next page. A page starts after a key, never at an offset, so an entry
   written or retired between two pages neither repeats a result already
   returned nor skips one of the next page. An entry whose rank or time
   changes between two pages can move across the key; a reader that needs
   one consistent answer reads the pages again.

   Every match is ranked, since the order needs them all, but only the
   summaries of the page are built."
  [nb selector {:keys [limit after]}]
  (scanning nb
            (let [retired? (select/names? selector "retired")
                  pred (select/compile selector)
                  fields (select-keys row-fields (cond-> (select/reads pred) (not retired?) (conj :retired?)))
                  missing (when (contains? fields :missing-records?)
                            (or (some-> (missing-records nb) (->> (into #{} (mapcat :entries))))
                                (refuse! :kajero/warming-up
                                         (str "missing-records is pending: the notebook is still comparing its records "
                                              "with the latest checkpoint; ask again once kajero_checkpoint reports the warm-up ready")
                                         {})))
                  unanchored (when (contains? fields :unanchored?) (unanchored-entries nb))
                  fields (cond-> fields
                           missing (assoc :missing-records? (fn [{:keys [id]}] (contains? missing id)))
                           unanchored (assoc :unanchored? (fn [{:keys [id]}] (contains? unanchored id))))
                  counts (when (select/reads-usage? selector) (usage/counts (:usage nb)))
                  terms (select/text-terms selector)
                  compiled (when (seq terms) (rank/compile-terms terms))
                  data-terms (not-empty (select/data-terms selector))
                  reg (registry nb)
                  at (now)
                  ;; many entries share one schema
                  hash-of-current (memoize #(current-hash nb %))
                  matched (into []
                                (keep (fn [id]
                                        (let [f (facts nb reg at counts hash-of-current id (current nb id))
                                              r (row fields f)]
                                          (when (and (or retired? (not (:retired? r))) (pred r))
                                            f))))
                                (entry-ids nb))
                  cited (when (seq terms) (citations nb))
                  scored (mapv (fn [{:keys [id rev values] :as f}]
                                 (if (seq terms)
                                   (let [text @(:text @values)
                                         score (rank/score-compiled text compiled)
                                         n (get cited id 0)]
                                     {:facts f :at (:at rev) :text text :score score :citations n
                                      :rank (+ score (cite/boost n))})
                                   {:facts f :at (:at rev)}))
                               matched)
                  {:keys [page next]} (page-of order page-key (sort-by page-key order scored) {:limit limit :after after})]
              {:entries (mapv #(summary (:facts %) terms compiled data-terms %) page)
               :next next})))

(defn recent
  "The `n` most recently changed entries that are not retired, summarised
   as a search without terms summarises them."
  [nb n]
  (search nb "" {:limit n}))

(defn check-bare-selector!
  "`selector` when it can pick entries of a bare store, which keeps no
   usage counts and no checkpoint: it compiles - see kajero.select - and
   names no never-returned, returned-unopened, missing-records or
   unanchored term, anywhere, which is refused with :kajero/bad-selector."
  [selector]
  (select/compile selector)
  (let [alternatives (mapcat #(str/split % #"\|") (str/split (str/trim (str selector)) #"\s+"))]
    (when (or (select/reads-usage? selector) (some #{"missing-records" "unanchored"} alternatives))
      (refuse! :kajero/bad-selector
               (str "a selector over a bare store can not read usage counts or checkpoints: "
                    "never-returned, returned-unopened, missing-records and unanchored name nothing there")
               {:selector selector})))
  selector)

(defn selected-entries
  "The ids of the entries of the bare store `s` that `selector` picks, as
   search picks them in a notebook over `s` whose signatures are judged
   against the actors file `actors`: retired entries only when the
   selector names `retired`. The selector must pass check-bare-selector!."
  [s actors selector]
  (check-bare-selector! selector)
  (let [nb {:store s
            :verifier (verify/verifier actors)
            :actors actors
            :citations (atom nil)}]
    (into #{} (map :entry) (search nb selector))))

(defn search!
  "The search, counting that it returned its entries, for `session` when
   there is one - see kajero.usage. A selector naming no term, or reading
   the counts itself, counts nothing; every other term counts, `missed`
   included. The counts are no input to the rank, which search computes
   from terms and citations alone, so the counting never changes the
   result, and a count that can not be written is logged and dropped."
  [nb session selector]
  (let [results (search nb selector)]
    (when (select/retrieval? selector)
      (usage/searched! (:usage nb) session (mapv :entry results) (now)))
    results))

(defn search-page!
  "The page search-page gives, counting as search! counts that it returned
   the entries of that page."
  [nb session selector opts]
  (let [page (search-page nb selector opts)]
    (when (select/retrieval? selector)
      (usage/searched! (:usage nb) session (mapv :entry (:entries page)) (now)))
    page))

(defn open!
  "The entry, as `entry` reads it, counting that it was read and whether a
   search of the same `session` returned it before. Nothing is counted for
   an entry that does not exist."
  [nb session id]
  (let [e (entry nb id)]
    (when e (usage/opened! (:usage nb) session id (now)))
    e))

(defn start-session!
  "A new session for the counts of search! and open!, by its id."
  [nb]
  (usage/start-session! (:usage nb) (now)))

(defn live-session
  "`id` when it names a session start-session! began and that is not
   over, else nil."
  [nb id]
  (usage/live-session (:usage nb) id (now)))

(defn usage-since
  "The day the counting began, or nil when nothing was counted yet."
  [nb]
  (:since (usage/counts (:usage nb))))

(defn- instant-or-nil
  ^Instant [at]
  (try (Instant/parse (str at)) (catch Exception _ nil)))

(defn recheck-candidates
  "Every entry that is not retired whose current revision names a
   re-check (see kajero.recheck/named), as kajero.recheck/due takes it:
   {:entry :revision :labels :signature :observed}, :signature the
   verdict on the current revision and :observed the instant of the
   latest observation `actor` recorded on that revision whose signature
   verifies, nil for none. An unsigned observation naming `actor` counts
   for nothing, so nobody can hold a re-check off by forging one."
  [nb actor]
  (scanning nb
            (let [reg (registry nb)]
              (into []
                    (keep (fn [id]
                            (let [rev (current nb id)]
                              (when (and rev (nil? (:retired rev)) (recheck/named (:labels rev)))
                                (let [h @(:hash (values-of nb id rev))
                                      observed (->> (store/hashed-observations (:store nb) id)
                                                    (filter (fn [[_ o]] (and (= h (:revision o)) (= actor (:actor o)))))
                                                    (filter (fn [[oh o]] (= :verified (:signature (signature nb reg :observation o oh)))))
                                                    (keep (fn [[_ o]] (instant-or-nil (:at o))))
                                                    (reduce (fn [^Instant a ^Instant b] (if (or (nil? a) (.isAfter b a)) b a)) nil))]
                                  {:entry id
                                   :revision h
                                   :labels (:labels rev)
                                   :signature (:signature (signature nb reg :revision rev h))
                                   :observed observed})))))
                    (sort (entry-ids nb))))))

(defn history-page
  "One page of the records history gives for the entry `id`: at most
   `limit` of them (all with a nil limit), starting after the record whose
   key [at hash] is `after`, or with the oldest without one. Answers
   {:records records :next key} as page-of does. Records are ordered by
   their time and, at equal times, by their hash, so that every record has
   one place; only the signatures of the page are judged."
  [nb id opts]
  (let [reg (registry nb)
        rows (concat (for [r (revisions-of nb id)] [:revision r nil])
                     (let [obs (observations-of nb id)
                           corrector (into {} (keep #(when (:corrects %) [(:corrects %) (record/hash-of %)])) obs)]
                       (for [o obs
                             :let [h (record/hash-of o)]]
                         [:observation o (when (corrector h) {:corrected-by (corrector h)})]))
                     (for [l (links-of nb id)] [:link l nil]))
        keyed (sort-by :key (map (fn [[kind r extra]]
                                   (let [h (record/hash-of r)]
                                     {:key [(:at r) h] :kind kind :record r :hash h :extra extra}))
                                 rows))
        {:keys [page next]} (page-of compare :key keyed opts)]
    {:records (mapv (fn [{:keys [kind record hash extra]}]
                      (let [{state :signature} (signature nb reg kind record hash)]
                        (-> record
                            (dissoc :sig)
                            (assoc :kind kind :hash hash
                                   :signed? (= :verified state) :signature state)
                            (merge extra))))
                    page)
     :next next}))

(defn history
  "Every revision, observation and link of the entry, oldest first and at
   equal times by hash. An observation a later one corrected carries
   :corrected-by."
  [nb id]
  (:records (history-page nb id nil)))

(defn- resolve-citation
  "[status entry-id] for the entry part of a citation: the full id when it
   names an entry, or the one entry a prefix fits. A prefix fitting
   several entries is ambiguous and is never guessed."
  [nb entry-ref]
  (if (provenance/full-id? entry-ref)
    (if (current nb entry-ref) [:found entry-ref] [:unknown-entry nil])
    (try
      (if-let [id (resolve-among (entry-ids nb) entry-ref)]
        [:found id]
        [:unknown-entry nil])
      (catch clojure.lang.ExceptionInfo e
        (if (= :kajero/ambiguous-id (:reason (ex-data e)))
          [:ambiguous-entry nil]
          (throw e))))))

(defn- check-citation
  "What the notebook says now about the citation `c` - see
   kajero.provenance. Only metadata: no title, body, label or data."
  [nb reg at c]
  (let [{:keys [entry-ref revision malformed]} (provenance/parse c)
        asked (cond-> {:citation (when (and (string? c) (<= (count c) provenance/max-citation-chars)) c)}
                revision (assoc :revision revision))]
    (if malformed
      (assoc asked :status :malformed :message malformed)
      (let [[found id] (resolve-citation nb entry-ref)]
        (case found
          :unknown-entry (assoc asked :status :unknown-entry :message "no entry has this id")
          :ambiguous-entry (assoc asked :status :ambiguous-entry
                                  :message (str "the prefix " entry-ref " fits several entries; cite the full id"))
          (let [hashed (mapv (juxt record/hash-of identity) (revisions-of nb id))
                hs (heads nb id)
                cur (revs/current hs)
                cur-hash @(:hash (values-of nb id cur))
                entry-facts {:entry id
                             :current-revision cur-hash
                             :retired? (boolean (:retired cur))
                             :superseded-by-entries (superseders nb id (links-of nb id))}
                rec (some (fn [[h r]] (when (= revision h) r)) hashed)]
            (if-not rec
              (merge asked entry-facts {:status :unknown-revision
                                        :message "the entry has no revision with this hash"})
              (let [{state :signature} (signature nb reg :revision rec revision)
                    of-rev (filter #(= revision (:revision %)) (counted (store/hashed-observations (:store nb) id)))]
                (merge asked entry-facts
                       (when (revs/forked? hs) {:forked? true :heads (revs/head-hashes hs)})
                       {:status (if (contains? hs revision) :current :superseded)
                        :superseded-by (provenance/successors (map (fn [[h r]] (assoc r :hash h)) hashed) :hash revision)
                        :actor (:actor rec)
                        :at (:at rec)
                        :signature state
                        :signed? (= :verified state)
                        :standing (standing/derive-standing rec of-rev at)}
                       (when (:retired cur) {:retired (:retired cur)}))))))))))

(defn verify-citations
  "Checks a list of citations `<entry>@<revision>` against the notebook as
   it is now - see kajero.provenance for the grammar and what each answer
   holds. Each citation is judged on its own, in the order given, so a
   malformed or unknown one leaves the others answered; a list that is
   not a list of strings, is empty, or holds more than
   provenance/max-citations is refused whole. Every signature is judged
   under one reading of the actors file, and every standing is derived
   for the same instant, which the answer names as :checked-at."
  [nb citations]
  (when-not (sequential? citations)
    (refuse! :kajero/bad-citations "citations is a list of strings <entry>@<revision>" {}))
  (when (empty? citations)
    (refuse! :kajero/no-citations "verifying needs at least one citation" {}))
  (when (< provenance/max-citations (count citations))
    (refuse! :kajero/too-many-citations
             (format "a check takes at most %d citations, got %d" provenance/max-citations (count citations))
             {:count (count citations)}))
  (when-not (every? string? citations)
    (refuse! :kajero/bad-citations "citations is a list of strings <entry>@<revision>" {}))
  (let [reg (registry nb)
        at (now)]
    (provenance/summarize (str at) (mapv #(check-citation nb reg at %) citations))))

(defn labels
  "Every label of a current revision of an entry that is not retired, as
   {key {value count}}."
  [nb]
  (scanning nb
            (reduce (fn [acc id]
                      (reduce-kv (fn [acc k v] (update-in acc [k v] (fnil inc 0))) acc (:labels (current nb id))))
                    (sorted-map)
                    (filter #(live? nb %) (entry-ids nb)))))

(defn labels-page
  "One page of labels: at most `limit` label pairs (all with a nil limit)
   in the order of key and value, starting after the pair [key value]
   `after`, or with the first without one. Answers {:labels {key {value
   count}} :next [key value]} as page-of does."
  [nb opts]
  (let [pairs (sort-by first (for [[k values] (labels nb) [v n] values] [[k v] n]))
        {:keys [page next]} (page-of compare first pairs opts)]
    {:labels (reduce (fn [acc [[k v] n]] (assoc-in acc [k v] n)) (sorted-map) page)
     :next next}))

(def warned-labels
  "The most labels in use a warning about a new label names; the warning
   says how many more there are, and kajero_labels pages through them all."
  20)

(defn- in-use-list
  "`items` as a warning lists them: the first warned-labels of them, then
   how many more there are."
  [items]
  (let [[shown more] (split-at warned-labels items)]
    (cond-> (str/join ", " shown)
      (seq more) (str " and " (count more) " more"))))

;; ----------------------------------------------------------------- writes

(defn- label-warnings
  "A warning for each label nobody used before, naming what is in use,
   and why a re-check the labels name would not run. Re-check parameters
   are values for one entry, so a new one is no news."
  [nb new-labels]
  (let [in-use (labels nb)
        news (when (seq in-use)
               (vec (for [[k v] (sort new-labels)
                          :when (not (recheck/param-label? k))
                          :when (not (get-in in-use [k v]))]
                      (if-let [values (get in-use k)]
                        (format "new label %s=%s; in use: %s" k v
                                (in-use-list (map (fn [[v n]] (format "%s=%s (%d)" k v n)) values)))
                        (format "new label key %s; keys in use: %s" k (in-use-list (keys in-use)))))))
        advice (recheck/advice (:rechecks nb) new-labels)]
    (if (seq advice) (into (or news []) advice) news)))

(defn- similar
  "Entries that look like the same knowledge: the same title, or the same
   labels. A retired entry is not offered."
  [nb {:keys [title labels]}]
  (->> (filter #(live? nb %) (entry-ids nb))
       (keep #(let [rev (current nb %)]
                (when (or (= (str/lower-case title) (str/lower-case (:title rev)))
                          (= labels (:labels rev)))
                  {:entry % :title (:title rev)})))
       vec))

(defn- successor
  "The entry not retired that supersedes `id`, the one with the smallest id
   when there are several, or nil."
  [nb id]
  (first (superseders nb id (links-of nb id))))

(defn- deprecation
  "Why the schema entry should no longer be used, or nil: a deprecated label
   on its current revision, or an entry superseding it."
  [nb schema-id schema-rev]
  (let [label (get-in schema-rev [:labels "deprecated"])
        next-id (successor nb schema-id)]
    (when (or label next-id)
      (str "schema " schema-id " is deprecated"
           (when (and label (not= "true" label)) (str " (" label ")"))
           (when next-id (str "; use " next-id))))))

(defn- schema-entry!
  "The current revision of the schema entry `id`, refusing anything else."
  [nb id]
  (let [rev (or (current nb id) (refuse! :kajero/no-schema (str "no schema entry " id) {:schema id}))]
    (when-not (= "schema" (get-in rev [:labels "kind"]))
      (refuse! :kajero/no-schema (str id " is not labelled kind=schema") {:schema id}))
    rev))

(defn- check-data!
  "{:ref :warnings} for a revision: :ref is {:entry :revision} of the schema
   entry its schema= label names, after checking the data against it. A
   kind=schema entry's own data must be a malli schema, a kind=migration
   entry's a migration between two schema entries, and a kind=coverage
   entry's fit kajero.data/coverage-schema. No revision may move onto
   a deprecated schema; one that stays on the deprecated schema it already
   uses passes with a warning, so old entries stay correctable until they
   are migrated. `previous` is the schema the entry used before, nil for a
   new entry."
  [nb {:keys [labels] :as rec} previous]
  (case (get labels "kind")
    "schema" (data/schema (:data rec))
    "migration" (if-let [errors (migrate/explain (:data rec))]
                  (refuse! :kajero/bad-migration (str "the data is not a migration: " (pr-str errors))
                           {:errors errors})
                  (do (schema-entry! nb (get-in rec [:data :from]))
                      (schema-entry! nb (get-in rec [:data :to]))))
    "coverage" (when-let [errors (data/explain data/coverage-schema (:data rec))]
                 (refuse! :kajero/bad-coverage
                          (str "a kind=coverage entry's data names the question, population, method and "
                               "the day it was asked (YYYY-MM-DD): " (pr-str errors))
                          {:errors errors}))
    nil)
  (when-let [schema-id (get labels "schema")]
    (let [schema-rev (schema-entry! nb schema-id)
          deprecated (deprecation nb schema-id schema-rev)]
      (when (and deprecated (not= previous schema-id))
        (refuse! :kajero/deprecated-schema deprecated {:schema schema-id :successor (successor nb schema-id)}))
      (when-let [errors (data/explain (:data schema-rev) (:data rec))]
        (refuse! :kajero/bad-data (str "the data does not fit schema " schema-id ": " (pr-str errors))
                 {:schema schema-id :errors errors}))
      {:ref {:entry schema-id :revision (record/hash-of schema-rev)}
       :warnings (when deprecated [deprecated])})))

(defn- check-content!
  [{:keys [title labels]}]
  (when (str/blank? title) (refuse! :kajero/no-title "an entry needs a title" {}))
  (when (empty? labels) (refuse! :kajero/no-labels "an entry needs at least one label" {})))

(defn- new-fields
  "The fields of revision `rec` whose value differs from revision `cur`,
   with its evidence, by the names a refusal reports them. What a revision
   carries over unchanged was judged when it was written, so a revision of
   an entry written before a rule existed is refused only for what it
   adds."
  [cur rec]
  (into {"evidence" (:evidence rec)}
        (for [[k field] [[:title "title"] [:body "body"] [:labels "labels"] [:data "data"]]
              :when (not= (get cur k) (get rec k))]
          [field (get rec k)])))

(defn- insert-revision!
  [nb rec key]
  (store/append! (:store nb) :revision rec (seal nb :revision rec key)))

(defn- builds-on!
  "What a new revision of entry `id` builds on, given the writer's `base`
   and `bases`: {:cur rev :base hash :bases [hash ...]} with :bases only
   when it joins the heads of a fork. A forked entry takes only a revision
   naming every head as its bases (ADR 0002); any other entry takes one
   naming its current revision, as :base or as the one element of
   :bases. Everything else is refused, naming the heads.

   An index answers heads from what it read at its last refresh, so bases
   that differ from its heads may name a revision another process
   appended since; the index catches up once before a refusal is decided,
   and the heads a refusal names are the store's."
  [nb id base bases]
  (let [named (set (if (seq bases) bases (when base [base])))
        hs (let [hs (heads nb id)]
             (if (= named (set (keys hs)))
               hs
               (do (index/catch-up! (:store nb)) (heads nb id))))
        _ (when (empty? hs) (refuse! :kajero/no-entry (str "no entry " id) {:entry id}))
        cur (revs/current hs)
        cur-hash (record/hash-of cur)]
    (cond
      (= named (set (keys hs)))
      (cond-> {:cur cur :base cur-hash :seq (inc (long (reduce max 0 (map #(long (or (:seq %) 0)) (vals hs)))))}
        (revs/forked? hs) (assoc :bases (revs/head-hashes hs)))

      (revs/forked? hs)
      (refuse! :kajero/forked
               (str "entry " id " is forked: " (count hs) " revisions build on the same history without seeing"
                    " each other; a revision must name all of them as its bases")
               {:entry id :heads (revs/head-hashes hs)})

      :else
      (refuse! :kajero/stale-base "the base is not the current revision" {:entry id :current cur-hash}))))

(defn- stale-on-landing!
  "Reports a revision the store refused as stale, because another writer
   landed one on the same heads between the check and the append."
  [nb id e]
  (if (= :kajero/stale-base (:reason (ex-data e)))
    (let [hs (heads nb id)]
      (refuse! :kajero/stale-base (ex-message e)
               (cond-> {:entry id :current (some-> (revs/current hs) record/hash-of)}
                 (revs/forked? hs) (assoc :heads (revs/head-hashes hs)))))
    (throw e)))

(defn write!
  "Writes a new entry. Returns its id and first revision, the warnings for
   labels nobody used before, and the entries that look similar."
  [nb {:keys [title body labels evidence actor key] for-actor :for :as opts}]
  (check-actor! actor)
  (secrets/check! {"title" title "body" body "labels" labels "data" (:data opts) "evidence" (evidence-list evidence)})
  (check-content! {:title title :labels labels})
  (check-evidence! nb (evidence-list evidence))
  (let [id (str (random-uuid))
        base-rec (cond-> (attributed {:entry id :seq 1 :base nil :title title :body (or body "") :labels labels
                                      :evidence (evidence-list evidence) :actor actor :at (str (now))}
                                     for-actor)
                   (some? (:data opts)) (assoc :data (:data opts)))
        {schema-ref :ref} (check-data! nb base-rec nil)
        rec (cond-> base-rec schema-ref (assoc :schema schema-ref))
        ;; one permit for both checks, taken before anything is written
        [warnings similar] (scanning nb [(label-warnings nb labels) (similar nb rec)])]
    {:entry id
     :revision (insert-revision! nb rec key)
     :warnings warnings
     :similar similar}))

(defn- bad-patch!
  "Refuses the patch operation at index. The message shows its kind and
   path when they are readable as such, never its value, which may hold
   what no log should."
  [index kind path why]
  (refuse! :kajero/bad-patch
           (str "data patch operation " index
                (when (keyword? kind)
                  (str " (" kind (when (vector? path) (str " " (pr-str path))) ")"))
                ": " why)
           {}))

(defn- place
  "The words for the place in the data a concrete path leads to."
  [at]
  (if (seq at) (str "at " (pr-str at)) "at the root"))

(defn- parse-op
  "The patch operation op, the one at index, as {:index :kind :path :value},
   its shape checked without a look at the data."
  [index op]
  (let [[kind path value] (when (vector? op) op)
        refuse #(bad-patch! index kind path %)]
    (when-not (#{:assoc :dissoc :append} kind)
      (refuse "an operation is a vector starting with :assoc, :dissoc or :append"))
    (when-not (= (count op) (if (= :dissoc kind) 2 3))
      (refuse (if (= :dissoc kind) ":dissoc takes a path and nothing else" (str kind " takes a path and a value"))))
    (when-not (vector? path)
      (refuse "a path is a vector"))
    (when-not (or (seq path) (= :append kind))
      (refuse (str kind " takes a non-empty path")))
    {:index index :kind kind :path path :value value}))

(defn- row-at
  "The index of the one map in the vector xs that has every pair of row.
   A map without one of the keys is no match, also when row pairs that key
   with nil."
  [xs row refuse]
  (when (empty? row)
    (refuse "an empty map names no row"))
  (let [matches? (fn [x] (and (map? x) (every? (fn [[k v]] (and (contains? x k) (= v (get x k)))) row)))
        found (keep-indexed (fn [i x] (when (matches? x) i)) xs)]
    (case (count found)
      0 (refuse (str "no row matches " (pr-str row)))
      1 (first found)
      (refuse (str (count found) " rows match " (pr-str row) "; name more of the row's values")))))

(defn- concrete-key
  "The key or index the path element k stands for in here, the data at the
   concrete path at. The index just past a vector's end is a place only for
   the last element of an operation that sets."
  [{:keys [kind]} here at k last? refuse]
  (cond
    (map? here) k
    (vector? here) (cond
                     (map? k) (row-at here k refuse)
                     (not (int? k)) (refuse (str "a vector takes an index or a map naming one row, not " (pr-str k)))
                     (or (< -1 k (count here))
                         (and last? (not= :dissoc kind) (= k (count here)))) k
                     :else (refuse (str "index " k " is outside the vector of " (count here))))
    ;; an entry without data starts as a map, so what only a vector takes
    ;; is no key here
    (and (nil? here) (empty? at) last? (not (integer? k)) (not (map? k))) k
    (and (nil? here) (empty? at)) (refuse "the entry has no data to go into")
    :else (refuse "the data is neither a map nor a vector")))

(defn- locate
  "Where the path of an operation leads in the data d: :at, the path with
   every row map replaced by its index, :there?, whether something is
   there, and :found, what it is. Every element before the last must lead
   to something."
  [{:keys [index kind path] :as op} d]
  (loop [at [] here d [k & more] path]
    (let [refuse #(bad-patch! index kind path (str % " " (place at)))
          k (concrete-key op here at k (empty? more) refuse)
          at' (conj at k)
          there? (and (some? here) (contains? here k))]
      (cond
        (empty? more) {:at at' :there? there? :found (get here k)}
        there? (recur at' (get here k) more)
        :else (refuse (str "there is no " (pr-str k)))))))

(defn- append-to
  "The vector xs with value added, a new one when xs is nil."
  [{:keys [index kind path value]} xs at]
  (when-not (or (nil? xs) (vector? xs))
    (bad-patch! index kind path (str "there is no vector to append to " (place at))))
  (conj (or xs []) value))

(defn- without
  "The data d without what is at the concrete path at."
  [d at]
  (let [k (peek at)
        parent (pop at)
        remove-key #(if (vector? %) (into (subvec % 0 k) (subvec % (inc k))) (dissoc % k))]
    (if (seq parent) (update-in d parent remove-key) (remove-key d))))

(defn- apply-op
  "The data d after one operation as parse-op returns it."
  [d {:keys [index kind path value] :as op}]
  (if (empty? path)
    (append-to op d [])
    (let [{:keys [at there? found]} (locate op d)]
      (case kind
        :assoc (assoc-in d at value)
        :append (assoc-in d at (append-to op found at))
        :dissoc (if there?
                  (without d at)
                  (bad-patch! index kind path (str "there is nothing to remove " (place at))))))))

(defn patch-data
  "Data `d` after the operations of `patch`, a vector of them, in order:
   [:assoc path value] sets, [:dissoc path] removes and [:append path value]
   adds to the vector at path, starting one where nothing is. A path is a
   vector of keys and indexes; where the data holds a vector, a map in the
   path names the one row that has all its pairs. The empty path, which only
   :append takes, is the data itself. An operation that does not fit the
   data is refused as :kajero/bad-patch."
  [d patch]
  (when-not (vector? patch)
    (refuse! :kajero/bad-patch "a data patch is a vector of operations" {}))
  ;; every operation is parsed before the first one applies, so a malformed
  ;; one is named whatever the data holds
  (reduce apply-op d (vec (map-indexed parse-op patch))))

(defn edit-body
  "Body `b` after `edits`, a vector of {:old text :new text} each replacing
   the one place `old` occurs, in order, and then the text `append` added at
   the end. Anything else is refused as :kajero/bad-edit."
  [b edits append]
  (when-not (vector? edits)
    (refuse! :kajero/bad-edit "body edits are a vector of {:old text :new text}" {}))
  (when-not (every? #(and (map? %) (string? (:old %)) (seq (:old %)) (string? (:new %))) edits)
    (refuse! :kajero/bad-edit "a body edit takes the text to replace, which is not empty, and the new text, both strings" {}))
  (when-not (string? append)
    (refuse! :kajero/bad-edit "the text to append to the body is a string" {}))
  (str (reduce (fn [b {:keys [old new]}]
                 (let [i (str/index-of b old)]
                   (cond
                     (nil? i) (refuse! :kajero/bad-edit "a body edit's old text does not occur in the body" {:old old})
                     (str/index-of b old (inc i)) (refuse! :kajero/bad-edit "a body edit's old text occurs more than once; include more of the text around it" {:old old})
                     :else (str (subs b 0 i) new (subs b (+ i (count old)))))))
               (or b "") edits)
       append))

(defn revise!
  "Writes a new revision of an entry on top of `base`, which must be its
   current revision, so two writers can not overwrite each other unseen.
   A forked entry takes a revision only with `bases` naming every one of
   its heads, which makes that revision its single head again; what the
   revision leaves out is taken from the head `current` shows.

   Instead of whole :data and :body a revision may carry a change to the
   current ones: :data-patch, operations for patch-data, and :body-edits
   and :body-append for edit-body. Each refuses its whole counterpart, so
   one revision says one thing about each field. A partial change counts as
   given when its key is there, so an explicit nil is refused as a misfit."
  [nb id {:keys [base bases title body labels evidence actor key data-patch] for-actor :for :as opts}]
  (check-actor! actor)
  (when (and (contains? opts :data) (contains? opts :data-patch))
    (refuse! :kajero/bad-patch "a revision takes either whole data or a data patch, not both" {:entry id}))
  (when (and (some? body) (or (contains? opts :body-edits) (contains? opts :body-append)))
    (refuse! :kajero/bad-edit "a revision takes either a whole body or body edits, not both" {:entry id}))
  (check-evidence! nb (evidence-list evidence))
  (let [{cur :cur cur-hash :base next-seq :seq joined :bases} (builds-on! nb id base bases)
        data (cond (contains? opts :data) (:data opts)
                   (contains? opts :data-patch) (patch-data (:data cur) data-patch)
                   :else (:data cur))
        body (if (or (contains? opts :body-edits) (contains? opts :body-append))
               (edit-body (:body cur) (get opts :body-edits []) (get opts :body-append ""))
               (or body (:body cur)))
        base-rec (cond-> (attributed {:entry id :seq next-seq :base cur-hash
                                      :title (or title (:title cur)) :body body
                                      :labels (or labels (:labels cur))
                                      :evidence (evidence-list evidence) :actor actor :at (str (now))}
                                     for-actor)
                   joined (assoc :bases joined)
                   (some? data) (assoc :data data)
                   ;; a revision keeps the entry retired; only restore! lifts it
                   (:retired cur) (assoc :retired (:retired cur)))
        _ (secrets/check! (new-fields cur base-rec))
        _ (check-content! base-rec)
        {schema-ref :ref schema-warnings :warnings} (check-data! nb base-rec (get-in cur [:labels "schema"]))
        rec (cond-> base-rec schema-ref (assoc :schema schema-ref))
        ;; before the insert, so a busy refusal writes nothing
        label-news (when labels (scanning nb (label-warnings nb labels)))]
    {:entry id
     ;; another writer may land a revision on the same heads between the
     ;; check above and this append; the store refuses the second one
     :revision (try (insert-revision! nb rec key)
                    (catch clojure.lang.ExceptionInfo e (stale-on-landing! nb id e)))
     :warnings (not-empty (concat schema-warnings label-news))}))

(defn- retirement!
  "Writes a revision of entry `id` on top of `base` with the current
   content unchanged and the retirement set to `retired`, nil to lift it."
  [nb id {:keys [base bases evidence actor key] for-actor :for} retired]
  (check-actor! actor)
  (secrets/check! {"reason" (:reason retired) "evidence" (evidence-list evidence)})
  (check-evidence! nb (evidence-list evidence))
  (let [{cur :cur cur-hash :base next-seq :seq joined :bases} (builds-on! nb id base bases)
        rec (cond-> (-> cur
                        (dissoc :sig :retired :bases :for)
                        (attributed for-actor)
                        (assoc :seq next-seq :base cur-hash
                               :evidence (evidence-list evidence) :actor actor :at (str (now))))
              joined (assoc :bases joined)
              retired (assoc :retired retired))]
    {:entry id
     :revision (try (insert-revision! nb rec key)
                    (catch clojure.lang.ExceptionInfo e (stale-on-landing! nb id e)))}))

(defn- link-warnings
  "What retiring the entry `id` lifts: one warning per type of the
   supersedes and contradicts links it is the source of, naming their
   targets, and which supersedes targets no longer read superseded because
   no other entry that is not retired supersedes them."
  [nb id]
  (let [by-type (->> (links-of nb id)
                     (filter #(and (= id (:source %)) (not= id (:target %))
                                   (#{"supersedes" "contradicts"} (:type %))))
                     (group-by :type))]
    (vec (for [t ["supersedes" "contradicts"]
               :let [targets (sort (distinct (map :target (get by-type t))))]
               :when (seq targets)]
           (let [lifted (when (= t "supersedes")
                          (filter #(empty? (superseders nb % (links-of nb %))) targets))]
             (str "entry " id " is the source of " t " links to " (str/join ", " targets)
                  "; while it is retired they count for nothing"
                  (when (seq lifted)
                    (str "; no longer superseded: " (str/join ", " lifted)))))))))

(defn retire!
  "Retires an entry: a new revision on top of `base`, its content
   unchanged, carrying the reason. Search, labels and the similar-entry
   check leave a retired entry out until it is restored; reading it by id
   and its history still work, and nothing is deleted. The supersedes and
   contradicts links the entry is the source of count for nothing while it
   is retired; the result names their targets under :warnings."
  [nb id {:keys [reason] :as opts}]
  (when (str/blank? reason)
    (refuse! :kajero/no-reason "retiring an entry needs a reason" {:entry id}))
  (when (some-> (current nb id) :retired)
    (refuse! :kajero/retired (str "entry " id " is already retired") {:entry id}))
  (let [result (retirement! nb id opts {:reason reason})
        warnings (link-warnings nb id)]
    (cond-> result (seq warnings) (assoc :warnings warnings))))

(defn restore!
  "Restores a retired entry: a new revision on top of `base`, its content
   unchanged and the retirement lifted."
  [nb id opts]
  (when (and (current nb id) (not (:retired (current nb id))))
    (refuse! :kajero/not-retired (str "entry " id " is not retired") {:entry id}))
  (retirement! nb id opts nil))

(defn- corrected!
  "The observation of entry `id` whose hash is `h`, refusing one the entry
   does not have or that a later observation already corrected."
  [nb id h]
  (let [obs (observations-of nb id)
        o (or (some #(when (= h (record/hash-of %)) %) obs)
              (refuse! :kajero/no-observation (format "entry %s has no observation %s" id h)
                       {:entry id :observation h}))]
    (when-let [c (some #(when (= h (:corrects %)) %) obs)]
      (refuse! :kajero/already-corrected
               (format "observation %s is already corrected by %s; correct that one instead" h (record/hash-of c))
               {:entry id :observation h :corrected-by (record/hash-of c)}))
    o))

(defn observe!
  "Records that `actor` checked a revision (the current one by default) and
   found it `held` or `failed`. A failed observation needs evidence.

   The outcome `missed` records that the revision held the answer but a
   search did not find it: its :selector is the selector that was run. It
   judges the entry's words and leaves the standing alone; the `missed`
   selector term picks entries whose current revision has one.

   With :corrects naming an earlier observation of the entry, the new one
   replaces its verdict: the earlier one stays in the history, marked
   corrected, and stops counting toward the standing. The outcome
   `withdrawn` takes a verdict back without giving a new one. A correction
   needs evidence saying what was wrong."
  [nb id {:keys [revision outcome evidence actor key corrects selector] for-actor :for}]
  (check-actor! actor)
  (secrets/check! {"evidence" (evidence-list evidence) "selector" (when (string? selector) selector)})
  (when-not (or (#{"held" "failed" "missed"} outcome) (and corrects (= "withdrawn" outcome)))
    (refuse! :kajero/bad-outcome "an observation is held, failed or missed, or withdrawn when it corrects another"
             {:outcome outcome}))
  (if (= "missed" outcome)
    (do (when (str/blank? selector)
          (refuse! :kajero/no-selector "a missed observation needs the selector that did not find the entry" {}))
        (select/compile selector))
    (when (some? selector)
      (refuse! :kajero/bad-selector "only a missed observation carries a selector" {:outcome outcome})))
  (when (and (or (= "failed" outcome) corrects) (empty? (evidence-list evidence)))
    (refuse! :kajero/no-evidence (if corrects "a correction needs evidence" "a failed observation needs evidence") {}))
  (check-evidence! nb (evidence-list evidence))
  (let [revs (into {} (map (juxt record/hash-of identity)) (revisions-of nb id))
        cur (current nb id)
        earlier (when corrects (corrected! nb id corrects))
        target (or revision (if (= "withdrawn" outcome) (:revision earlier) (some-> cur record/hash-of)))]
    (when-not (contains? revs target)
      (refuse! :kajero/no-revision (format "entry %s has no revision %s" id target) {:entry id}))
    (let [rec (cond-> (attributed {:entry id :revision target :outcome outcome :evidence (evidence-list evidence)
                                   :actor actor :at (str (now))}
                                  for-actor)
                corrects (assoc :corrects corrects)
                (= "missed" outcome) (assoc :selector selector))
          hash (store/append! (:store nb) :observation rec (seal nb :observation rec key))]
      {:observation hash :standing (:standing (entry nb id))})))

(def max-observations
  "How many observations one observe-many! call takes."
  500)

(defn observe-many!
  "Records several observations by `actor` at once, each a map of the
   arguments observe! takes plus its :entry, which may be a short id. Each
   is judged on its own, so a refused one leaves the others recorded: the
   result holds, in order, {:entry :observation :standing} for one that was
   recorded and {:entry :refused :message} for one that was not.

   A book that confirmed a dozen entries records them in one call; one
   call per entry is what keeps standing empty."
  [nb {:keys [observations actor key]}]
  (check-actor! actor)
  (when (empty? observations)
    (refuse! :kajero/no-observations "observe-many needs at least one observation" {}))
  (when (< max-observations (count observations))
    (refuse! :kajero/too-many-observations
             (format "observe-many takes at most %d observations, got %d" max-observations (count observations))
             {:count (count observations)}))
  (let [refusal (fn [entry e]
                  (merge {:entry entry :refused (some-> (:reason (ex-data e)) name) :message (ex-message e)}
                         (select-keys (ex-data e) [:field :rule :findings])))
        ;; Every id is resolved before the first observation is written, so a
        ;; prefix that fits several entries is refused as its own item and
        ;; no write depends on how far the list got.
        resolved (mapv (fn [{:keys [entry]}]
                         (try {:id (resolve-id nb (str entry))}
                              (catch clojure.lang.ExceptionInfo e
                                {:refusal (refusal (str entry) e)})))
                       observations)]
    (mapv (fn [o {:keys [id] :as r}]
            (if (contains? r :refusal)
              (:refusal r)
              (try
                (assoc (observe! nb id (merge (select-keys o [:outcome :revision :evidence :corrects :selector])
                                              {:actor actor :key key}))
                       :entry id)
                (catch clojure.lang.ExceptionInfo e
                  (refusal id e)))))
          observations resolved)))

(defn link!
  "Links two entries: `supersedes`, `see-also` or `contradicts`."
  [nb {:keys [source type target actor key]}]
  (check-actor! actor)
  (when-not (link-types type)
    (refuse! :kajero/bad-link (str "a link is one of " (str/join ", " (sort link-types))) {:type type}))
  (doseq [e [source target]]
    (when-not (current nb e) (refuse! :kajero/no-entry (str "no entry " e) {:entry e})))
  (let [rec {:source source :type type :target target :actor actor :at (str (now))}]
    {:link (store/append! (:store nb) :link rec (seal nb :link rec key))}))

;; ------------------------------------------------------------------ pages

(defn save-page!
  "Saves a page: a named selector, with an optional title, intro, order and
   grouping label key. Saving a name again writes a new version; the newest
   one is the page."
  [nb {:keys [name title intro selector group-by actor key] for-actor :for}]
  (check-actor! actor)
  (when-not (re-matches #"[a-z0-9][a-z0-9-]*" (str name))
    (refuse! :kajero/bad-page-name "a page name is lower-case letters, digits and dashes" {:name name}))
  (secrets/check! {"title" title "intro" intro "selector" selector "group-by" group-by})
  (select/compile selector)
  (let [rec (attributed {:name name :title (or (not-empty title) name) :intro (or intro "") :selector (or selector "")
                         :group-by (not-empty group-by) :actor actor :at (str (now))}
                        for-actor)
        hash (store/append! (:store nb) :page rec (seal nb :page rec key))]
    {:page name :version hash}))

(defn pages
  "The newest version of every page, by name."
  [nb]
  (->> (store/page-versions (:store nb))
       (group-by :name)
       (map (fn [[_ versions]] (last (sort-by :at versions))))
       (sort-by :name)
       vec))

(defn page
  [nb name]
  (some #(when (= name (:name %)) %) (pages nb)))

;; ------------------------------------------------------------- schemas

(defn schema-users
  "The entries whose current revision uses the schema entry `id`, each with
   the schema revision it was checked against and whether that is the
   schema's current one."
  [nb id]
  (scanning nb
            (let [now-rev (some-> (current nb id) record/hash-of)]
              (vec (for [e (entry-ids nb)
                         :let [rev (current nb e)]
                         :when (= id (get-in rev [:labels "schema"]))]
                     {:entry e :title (:title rev) :schema-revision (get-in rev [:schema :revision])
                      :current? (= now-rev (get-in rev [:schema :revision]))})))))

(def failures-named
  "The most entries a refused migration names in its message, with the
   reason each does not convert; the message says how many more failed."
  20)

(defn- dry-run-page
  "What a dry run reports: every row of `plan` counted in :total and,
   when it does not convert, in :failed, but only the rows of the page
   that starts after the entry id `after` and holds at most `limit` rows
   (all with a nil limit) kept, with :next the id of the last of them when
   more rows follow. Rows outside the page are converted to be counted and
   then dropped, so the converted data of one page at most is held."
  [plan {:keys [limit after]}]
  (reduce (fn [acc {:keys [entry] :as row}]
            (cond-> (update acc :total inc)
              (:error row) (update :failed inc)
              (and (or (nil? after) (pos? (compare entry after)))
                   (or (nil? limit) (< (count (:entries acc)) limit)))
              (update :entries conj row)
              ;; rows come in the order of their ids, so a row that finds
              ;; the page full follows it
              (and (some? limit) (= limit (count (:entries acc))))
              (assoc :more? true)))
          {:entries [] :total 0 :failed 0 :more? false}
          plan))

(defn migrate!
  "Moves every entry whose current revision uses the migration's :from
   schema onto its :to schema: a new revision per entry, with the data the
   steps produce, labelled schema=<to>, citing the migration revision as
   evidence and checked against the new schema like any other write. A
   deprecated :to schema is refused.

   Every entry is converted and checked before the first write; when one
   fails, nothing is written and the refusal lists them all. With
   :dry-run? it only reports what would happen. A write can still fail
   afterwards, most often because somebody revised the entry meanwhile;
   that entry is reported as stale or refused, keeps its schema, and the
   others are written, so running the migration again converts what is
   left.

   A dry run reports the entries in the order of their ids, a page at a
   time with :limit and :after as dry-run-page takes them, with how many
   entries the migration covers (:total), how many of them do not convert
   (:failed) and, when more follow, the :next id to continue after."
  [nb migration-id {:keys [actor key dry-run? limit after]}]
  (check-actor! actor)
  ;; one permit for the plan and every revise! of the real run
  (scanning nb
            (let [mig (or (current nb migration-id)
                          (refuse! :kajero/no-entry (str "no entry " migration-id) {:entry migration-id}))
                  _ (when-not (= "migration" (get-in mig [:labels "kind"]))
                      (refuse! :kajero/no-migration (str migration-id " is not labelled kind=migration") {:entry migration-id}))
                  {:keys [from to] :as spec} (:data mig)
                  _ (when-let [why (deprecation nb to (schema-entry! nb to))]
                      (refuse! :kajero/deprecated-schema (str "the migration targets a deprecated schema: " why) {:schema to}))
                  evidence [(str "kajero:migration " migration-id "@" (record/hash-of mig))]
                  plan (for [e (sort (entry-ids nb))
                             :let [rev (current nb e)]
                             :when (= from (get-in rev [:labels "schema"]))]
                         (try
                           (let [new-data (migrate/run spec (:data rev))
                                 labels (assoc (:labels rev) "schema" to)]
                             (when (not= new-data (:data rev)) (secrets/check! {"data" new-data}))
                             (check-data! nb {:labels labels :data new-data} from)
                             {:entry e :base (record/hash-of rev) :data new-data :labels labels})
                           (catch Exception ex
                             {:entry e :error (ex-message ex)})))
                  failed (when-not dry-run? (filterv :error plan))]
              (cond
                dry-run? (let [{:keys [entries total failed more?]} (dry-run-page plan {:limit limit :after after})]
                           (cond-> {:migration migration-id :entries (mapv #(dissoc % :labels :base) entries)
                                    :total total :failed failed}
                             more? (assoc :next (:entry (peek entries)))))

                (seq failed)
                (refuse! :kajero/migration-failed
                         (str (count failed) " of " (count plan) " entries do not convert: "
                              (pr-str (mapv #(select-keys % [:entry :error]) (take failures-named failed)))
                              (when (< failures-named (count failed))
                                (str " and " (- (count failed) failures-named) " more")))
                         {:failed failed})

                :else
                {:migration migration-id
                 :entries (mapv (fn [{:keys [entry base data labels]}]
                                  (try
                                    (let [{:keys [revision]} (revise! nb entry {:base base :data data :labels labels
                                                                                :evidence evidence :actor actor :key key})]
                                      {:entry entry :status :migrated :revision revision})
                                    (catch Exception ex
                                      {:entry entry :status (if (= :kajero/stale-base (:reason (ex-data ex))) :stale :refused)
                                       :error (ex-message ex)})))
                                plan)}))))

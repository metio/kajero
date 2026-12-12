;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.tik
  "tik tickets as evidence. An evidence item of the form tik:<ticket id> cites
   a ticket of the tik store the notebook is bound to; the citation is checked
   when it is written, and pages show the ticket's title and the stages it
   derives now, read in process through tik.api at the time of reading, or up
   to `display-ttl-ms` before it.

   A stage is shown only when it can be trusted: the ticket's events verify
   (tik's own verification ladder, every event signed by a key the store
   grants) and its pinned process definition is the one it derives under.
   Otherwise the ticket is shown with its title and the reasons under
   :problems, and without :current, so a page never presents a stage as if
   it held.

   Verification reads the store's whole trust base and can take seconds,
   so a read never waits for it: a ticket without a fresh verdict is shown
   as :verification :pending, with its title and without :current, while
   one background thread verifies the pending tickets in batches through
   tik.api/verify-tickets. :verification is :verified once the verdict
   holds, and :failed when it does not, with the reason under :problems."
  (:require [briko.digest :as digest]
            [briko.lru :as lru]
            [clojure.java.io :as io]
            [kajero.evidence :as ev]
            [tik.api :as api]
            ;; tik.api resolves the SQLite driver of a tik.db store at run
            ;; time; requiring it here loads it when the native image is
            ;; built, where a run-time load would find nothing
            [tik.store.sqlite-jdbc])
  (:import (clojure.lang ExceptionInfo)))

(def ^:private uuid-pattern #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

(def ^:private ref-pattern (re-pattern (str "^tik:(" uuid-pattern ")$")))

(defn- cited-id
  "The ticket id the evidence string `item` cites, or nil."
  [item]
  (second (re-matches ref-pattern item)))

(defn ticket-ids
  "The ticket ids an evidence list cites, in order."
  [evidence]
  (into [] (comp (keep #(cited-id (str %))) (distinct)) evidence))

(defprotocol Lookup
  (for-display [lookup id]
    "The ticket `id` to show beside an entry, or nil when there is none.")
  (for-write [lookup id]
    "The ticket `id` when it exists, for checking a citation before it is
     written, or nil when it does not.")
  (prefetch! [lookup ids]
    "Prepares the verdicts of `ids` before they are shown one by one: a
     lookup that verifies in the calling thread verifies them together,
     one that verifies in the background queues them together."))

(extend-protocol Lookup
  clojure.lang.IFn
  (for-display [f id] (f id))
  (for-write [f id] (f id))
  (prefetch! [_ _] nil))

(defn- api-type
  "The tik.api refusal type of `e`, or nil when `e` is no tik.api refusal."
  [e]
  (when (instance? ExceptionInfo e)
    (let [t (:type (ex-data e))]
      (when (and (keyword? t) (= "tik.api" (namespace t))) t))))

(def unavailable
  "The problem named when the tik store itself cannot be read: the
   configured root is no store, holds both backends, or needs a driver the
   runtime lacks."
  "tik-unavailable")

(def ^:private trusted-signatures #{:verified :delegated})

(defn verified?
  "Whether a result of tik.api/verify-ticket lets kajero present the
   ticket's stage: every check of the ladder passed, and every event
   carries a signature the store grants. tik counts an unsigned event as a
   note, not a failure; a stage derived from an event nobody vouches for is
   not shown as holding."
  [{:keys [ok? events]}]
  (boolean (and ok? (seq events) (every? (comp trusted-signatures :signature) events))))

(def ^:private config-files
  "The files beside tickets/ whose contents decide whether a signature
   counts. A verdict is remembered only while they stay the same."
  ["actors" "pq-signers" "signatures.edn" "oidc.edn" "roles.edn" "delegation.edn"])

(defn- config-digest
  [root]
  (mapv (fn [n]
          (let [f (io/file root n)]
            (when (.isFile f) (digest/sha256-hex-file f))))
        config-files))

(def verify-ttl-ms
  "How long a verification verdict is reused for a ticket whose events and
   trust files have not changed. Identity bindings and delegations live in
   other tickets, so a change there is seen at the latest after this long."
  600000)

(def batch-bound
  "The most tickets one tik.api/verify-tickets call verifies."
  256)

(def queue-bound
  "The most tickets waiting for the background verifier. A ticket that
   finds the queue full stays pending and is queued again when it is read
   again."
  4096)

(defn- refusal-problem
  "The problem shown for a tik.api refusal type."
  [t]
  (case t
    (:tik.api/not-a-store :tik.api/ambiguous-store :tik.api/backend-unavailable) unavailable
    (name t)))

(defn- daemon-executor
  "One worker thread, which ends after a minute without work, so an idle
   lookup holds no thread and a forgotten one never keeps the JVM alive."
  ^java.util.concurrent.ThreadPoolExecutor []
  (let [n (java.util.concurrent.atomic.AtomicLong.)
        factory (reify java.util.concurrent.ThreadFactory
                  (newThread [_ r]
                    (doto (Thread. ^Runnable r (str "kajero-tik-verify-" (.incrementAndGet n)))
                      (.setDaemon true))))]
    (doto (java.util.concurrent.ThreadPoolExecutor.
           1 1 60 java.util.concurrent.TimeUnit/SECONDS
           (java.util.concurrent.LinkedBlockingQueue.) factory)
      (.allowCoreThreadTimeOut true))))

(defn store-lookup
  "The lookup of the tik store at `tik-root` (the directory holding
   tickets/ or tik.db), read in process through tik.api.

   Only a full ticket id is looked up; tik.api would resolve a prefix, but
   a citation names one ticket for good, and a prefix can come to name
   several. The store is opened once, on first use; a store that cannot be
   opened is tried again on the next lookup, so a mistyped root shows as
   `unavailable` until it is fixed instead of failing the notebook.

   - for-write answers {:ticket id} when the store holds the ticket, nil
     when it does not, and throws :kajero/tik-unavailable when the store
     cannot be read. It needs only the ticket's existence and never
     verifies.
   - for-display answers {:ticket :title :process :verification} and
     :current for a ticket whose stage can be trusted (see the namespace
     docstring), the same without :current and with :problems for one
     whose stage cannot, and nil for a ticket the store does not hold.
     :verification is :verified, :failed, or :pending while no fresh
     verdict exists. A problem is \"definition-mismatch\", \"unverified\",
     `unavailable`, or the name of the tik.api refusal (too-large,
     unreadable, definition-missing, malformed-roles, underivable). An
     exception that is no tik.api refusal is a bug in tik; for display it
     shows as \"tik-error\", so one ticket cannot fail every page citing it.

   A verdict is remembered per ticket, keyed by the ids of the events it
   judged and the digests of the trust files, for `verify-ttl-ms` at most,
   because identity bindings and delegations live in other tickets. With
   :verify :background (the default) a ticket without a fresh verdict is
   queued, de-duplicated and bounded by `queue-bound`, for one worker
   thread that verifies up to `batch-bound` tickets per
   tik.api/verify-tickets call; with :verify :sync, for a one-shot command
   that has no later read, for-display and prefetch! verify in the calling
   thread. `verify-batch` replaces tik.api/verify-tickets (store, ids ->
   results), and `clock` the briko.clock Clock the verdicts expire on (see
   briko.lru/cache), for tests.

   There is no timeout: a lookup runs no process, and every read is bounded
   by tik.api's limits (1 MiB per event, 20000 events, 64 MiB per ticket,
   4 MiB per configuration or definition file), refused before reading."
  [tik-root & [{:keys [clock bound verify-ttl verify verify-batch]
                :or {bound 1024 verify-ttl verify-ttl-ms verify :background
                     verify-batch api/verify-tickets}}]]
  (let [handle (atom nil)
        store! (fn []
                 (or @handle
                     (let [h (api/open-store (str tik-root))]
                       (reset! handle h)
                       h)))
        verdicts (lru/cache bound (cond-> {:ttl-ms verify-ttl} clock (assoc :clock clock)))
        events-key (fn [store id] (set (map :event/id (api/ticket store id))))
        fresh (fn [store id]
                (when-let [[{:keys [events config] :as v}] (lru/lookup verdicts id)]
                  (when (and (= config (config-digest tik-root)) (= events (events-key store id)))
                    v)))
        verify-now! (fn [ids]
                      (when (seq ids)
                        (let [store (store!)
                              config (config-digest tik-root)
                              ;; read before verifying, so an event appended
                              ;; meanwhile makes the refusal stale instead of
                              ;; becoming the key of a verdict that never judged it
                              judged (into {} (map (fn [id] [id (try (events-key store id) (catch Exception _ nil))])) ids)
                              results (try (verify-batch store (vec ids))
                                           (catch ExceptionInfo e
                                             (let [p (if-let [t (api-type e)] (refusal-problem t) "tik-error")]
                                               (mapv (fn [id] {:ref id :refused {:problem p}}) ids)))
                                           (catch Exception _
                                             (mapv (fn [id] {:ref id :refused {:problem "tik-error"}}) ids)))]
                          (doseq [[id r] (map vector ids results)]
                            (lru/put! verdicts id
                                      (if-let [{:keys [type problem]} (:refused r)]
                                        ;; keyed like a verdict, so a refusal is not
                                        ;; asked again until the ticket changes
                                        {:events (get judged id)
                                         :config config :ok false
                                         :problem (or problem (refusal-problem type))}
                                        {:events (set (map :event (:events r))) :config config
                                         :ok (verified? r)}))))))
        queue (atom {:ids [] :queued #{} :running? false})
        executor (delay (daemon-executor))
        drain (fn drain []
                (let [[{waiting :ids}] (swap-vals! queue update :ids #(vec (drop batch-bound %)))
                      batch (vec (take batch-bound waiting))]
                  ;; an Error too, or the queue would stay :running? and
                  ;; never start the worker again
                  (try (verify-now! batch)
                       #_{:splint/disable [lint/catch-throwable]}
                       (catch Throwable _ nil))
                  ;; a ticket stays queued while it is verified, so a read
                  ;; meanwhile does not queue it twice; the worker stops only
                  ;; when nothing arrived meanwhile, so none is left waiting
                  (when (:running? (swap! queue (fn [q] (-> q
                                                            (update :queued #(reduce disj % batch))
                                                            (assoc :running? (boolean (seq (:ids q))))))))
                    (recur))))
        enqueue! (fn [ids]
                   (let [[before after] (swap-vals! queue
                                                    (fn [q]
                                                      (let [new (->> ids
                                                                     (remove (:queued q))
                                                                     distinct
                                                                     (take (max 0 (- queue-bound (count (:queued q))))))]
                                                        (-> q
                                                            (update :ids into new)
                                                            (update :queued into new)
                                                            (assoc :running? (or (:running? q) (boolean (seq new))))))))]
                     (when (and (:running? after) (not (:running? before)))
                       (.execute ^java.util.concurrent.Executor @executor ^Runnable drain))))
        ;; a ticket that cannot be read is left to for-display, which
        ;; derives it first and shows the refusal
        unverified (fn [store ids] (into [] (comp (distinct)
                                                  (remove #(try (fresh store %) (catch Exception _ true))))
                                         ids))]
    (reify Lookup
      (for-write [_ id]
        (try
          (when-not (re-matches uuid-pattern (str id))
            (throw (ex-info "a tik citation names a full ticket id" {:type :tik.api/unknown-ticket})))
          {:ticket (str (api/resolve-id (store!) id))}
          (catch ExceptionInfo e
            (case (api-type e)
              :tik.api/unknown-ticket nil
              (:tik.api/not-a-store :tik.api/ambiguous-store :tik.api/backend-unavailable)
              (throw (ex-info (str "the tik store cannot be read: " (ex-message e))
                              {:reason :kajero/tik-unavailable :ticket id} e))
              (throw e)))))
      (prefetch! [_ ids]
        (try
          (let [store (store!)
                ids (filterv #(re-matches uuid-pattern (str %)) ids)
                todo (unverified store ids)]
            (if (= :sync verify) (verify-now! todo) (enqueue! todo)))
          ;; for-display names what went wrong, ticket by ticket
          (catch Exception _ nil)))
      (for-display [_ id]
        (try
          (when-not (re-matches uuid-pattern (str id))
            (throw (ex-info "a tik citation names a full ticket id" {:type :tik.api/unknown-ticket})))
          (let [store (store!)
                d (api/derive store id {:allow-unpinned-definition true})
                {:keys [pinned derived-under]} (:definition d)
                v (or (fresh store id)
                      (if (= :sync verify)
                        (do (verify-now! [id]) (fresh store id))
                        (do (enqueue! [id]) nil)))
                problems (cond-> []
                           (not= pinned derived-under) (conj "definition-mismatch")
                           (and v (:problem v)) (conj (:problem v))
                           (and v (not (:problem v)) (not (:ok v))) (conj "unverified"))]
            (cond-> {:ticket id
                     :title (:title d)
                     :process (some-> (get-in d [:rules :process]) name)
                     :verification (cond (nil? v) :pending (:ok v) :verified :else :failed)}
              (and v (:ok v) (empty? problems)) (assoc :current (mapv name (:current d)))
              (seq problems) (assoc :problems problems)))
          (catch ExceptionInfo e
            (case (api-type e)
              nil {:ticket id :problems ["tik-error"]}
              :tik.api/unknown-ticket nil
              (:tik.api/not-a-store :tik.api/ambiguous-store :tik.api/backend-unavailable)
              {:ticket id :problems [unavailable]}
              {:ticket id :problems [(name (api-type e))]}))
          (catch Exception _
            {:ticket id :problems ["tik-error"]}))))))

(def display-ttl-ms
  "How long a ticket read for display is shown before it is read again. An
   entry page shows every ticket its records cite, and each is derived and,
   unless remembered, verified."
  60000)

(def cache-bound
  "The most tickets remembered."
  1024)

(defn- found?
  "Whether a ticket answered for display shows that the store holds it."
  [t]
  (boolean (and t (not-any? #{unavailable} (:problems t)))))

(defn cached
  "The lookup `inner` - a Lookup, or a function from a ticket id to the
   ticket or nil - remembering its answers for display for `ttl-ms`, at
   most `bound` of them. A citation is checked for a write against a
   remembered answer only when that answer found the ticket; a ticket
   remembered as missing, or a store remembered as unreadable, is asked
   again, so a ticket made a moment ago is never refused from memory. A
   ticket a write found is remembered for writes without expiry: a tik
   store only grows. `clock` is the briko.clock Clock the answers expire
   on (see briko.lru/cache), for tests."
  [inner & [{:keys [ttl-ms bound clock] :or {ttl-ms display-ttl-ms bound cache-bound}}]]
  (let [c (lru/cache bound (cond-> {:ttl-ms ttl-ms} clock (assoc :clock clock)))
        written (lru/cache bound)
        remembered (fn [id] (lru/lookup c id))
        ask! (fn [id]
               (let [t (for-display inner id)]
                 ;; a pending ticket is asked again on the next read, which
                 ;; finds the verdict as soon as the worker has it
                 (if (= :pending (:verification t)) t (lru/put! c id t))))]
    (reify Lookup
      (prefetch! [_ ids]
        (prefetch! inner (remove remembered ids)))
      (for-display [_ id]
        (if-let [[t] (remembered id)] t (ask! id)))
      (for-write [_ id]
        (let [t (first (remembered id))]
          (cond
            (found? t) t
            (lru/lookup written id) (first (lru/lookup written id))
            :else (let [t (for-write inner id)]
                    (when t (lru/put! written id t))
                    t)))))))

(defn resolver
  "tik tickets as a kind of evidence (see kajero.evidence): an item
   tik:<full ticket id> cites the ticket. `lookup` is the Lookup of the
   bound store, or nil for a notebook bound to none.

   With a lookup, a write citing a ticket the store does not hold is
   refused with :kajero/no-ticket, and a ticket is shown as `for-display`
   answers it. Without one, a write takes every citation unchecked and a
   ticket is shown as {:ticket id} alone."
  [lookup]
  (reify ev/Resolver
    (kind [_] "tik")
    (cites [_ item] (cited-id item))
    (admit! [_ id]
      (when (and lookup (not (for-write lookup id)))
        (throw (ex-info (str "the tik store holds no ticket " id) {:reason :kajero/no-ticket :ticket id}))))
    (prefetch! [_ ids]
      (when lookup (prefetch! lookup ids)))
    (resolve-ref [_ id]
      (or (when lookup (for-display lookup id)) {:ticket id}))))

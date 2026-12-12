;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence
  "Evidence that kajero checks. An evidence item is a string; a resolver
   recognises the items of one kind - tik tickets, Git commits,
   digest-pinned URLs, GitHub pull requests and issues - and says what
   they cite and whether that holds. An item no configured resolver
   recognises stays opaque text, shown as it was written and checked by
   nobody.

   A resolver is one small value with five operations (`Resolver`), so a
   kind of evidence is added by writing one and listing it in the
   notebook's resolvers, without touching the others:

   - `kind` names it (\"tik\", \"git\", \"url\", \"github\");
   - `cites` reads one evidence item into the reference it cites, or nil
     when the item is not of this kind. It is pure and fast: it runs on
     every read and write;
   - `admit!` runs before a write and may refuse it by throwing. Only tik
     refuses (a citation of a ticket the store does not hold); every other
     check is advisory, because a write must not wait on a network or a
     clone, and evidence that cannot be checked is still evidence;
   - `prefetch!` hands every reference of one read to the resolver at
     once, so it can queue them together;
   - `resolve-ref` answers the reference at once, never waiting for slow
     work.

   `checked` builds the resolver of a kind whose check is slow - a git
   subprocess, an HTTP fetch - from a `cites` function and a `check`
   function. A read never waits for a check: a reference without a fresh
   result comes back as :verification :pending while one background thread
   checks the queued references one at a time; the next read finds the
   result. Results are remembered for a time-to-live, at most `bound` of
   them, so a page read by many readers costs one check.

   A result is advisory. :verification is :verified (the check confirmed
   what the item claims), :failed (the check contradicts it), :unverifiable
   (the check could not be made: the clone or the server could not be
   read, the host is refused) or :pending, and :reason says why in words
   that name no local path."
  (:require [briko.lru :as lru]))

(defprotocol Resolver
  (kind [r]
    "The kind of evidence the resolver reads, a string such as \"git\".")
  (cites [r item]
    "The reference the evidence string `item` cites, or nil when it is not
     of this kind.")
  (admit! [r ref]
    "Checks `ref` before a write that cites it; throws an ex-info with a
     :reason to refuse the write. Returns nothing of use.")
  (prefetch! [r refs]
    "Prepares the results of `refs` before they are resolved one by one.")
  (resolve-ref [r ref]
    "The result of `ref` to show beside an entry, at once."))

(defn refs
  "The references resolver `r` reads in the evidence list `evidence`, in
   order of first citation, each once."
  [r evidence]
  (into [] (comp (keep #(cites r (str %))) (distinct)) evidence))

(defn admit-all!
  "Runs `admit!` of every resolver over the references it reads in
   `evidence`, in the order of the resolvers and then of the evidence, so
   the first refusal is the one a write sees."
  [resolvers evidence]
  (doseq [r resolvers
          ref (refs r evidence)]
    (admit! r ref)))

(defn results
  "The results resolver `r` gives for every reference it reads in
   `evidence`, in order of first citation."
  [r evidence]
  (let [rs (refs r evidence)]
    (prefetch! r rs)
    (mapv #(resolve-ref r %) rs)))

(def default-bound
  "The most results a checked resolver remembers."
  1024)

(def queue-bound
  "The most references waiting for the background checker of one
   resolver. A reference that finds the queue full stays pending and is
   queued again when it is read again."
  4096)

(defn- daemon-executor
  "One worker thread, which ends after a minute without work, so an idle
   resolver holds no thread and a forgotten one never keeps the JVM alive."
  ^java.util.concurrent.ThreadPoolExecutor [thread-name]
  (let [n (java.util.concurrent.atomic.AtomicLong.)
        factory (reify java.util.concurrent.ThreadFactory
                  (newThread [_ r]
                    (doto (Thread. ^Runnable r (str thread-name "-" (.incrementAndGet n)))
                      (.setDaemon true))))]
    (doto (java.util.concurrent.ThreadPoolExecutor.
           1 1 60 java.util.concurrent.TimeUnit/SECONDS
           (java.util.concurrent.LinkedBlockingQueue.) factory)
      (.allowCoreThreadTimeOut true))))

(defn checked
  "The resolver of kind `kind` whose references `cites` reads (an evidence
   string to a map holding at least :evidence, the item itself, or nil) and
   `check` checks (a reference to a result map holding :verification and
   :reason, and any details of the kind). `key` maps a reference to what
   its result is remembered under, so two items citing the same thing in
   different spellings share one check; identity by default.

   Options:
   - :ttl-ms, how long a result is reused (required);
   - :bound, the most results remembered: `default-bound`;
   - :verify, :background (the default: a reference without a fresh result
     is :pending and queued for one daemon thread) or :sync (the check runs
     in the calling thread, for a one-shot command with no later read);
   - :clock, the briko.clock Clock results expire on, for tests;
   - :ttl-of, a function of a result to how long that result is reused
     in milliseconds, a positive int, or nil for :ttl-ms, for a kind
     whose results age at different rates (a merged pull request stays
     merged; a refusal under a rate limit should end with the limit).

   A check that throws gives :unverifiable with the reason \"internal
   error\", so one reference cannot fail every read citing it. A result
   never carries more than `check` returned, :evidence and :kind."
  [{kind-name :kind read-ref :cites key-of :key :keys [check ttl-ms ttl-of bound verify clock]
    :or {key-of identity bound default-bound verify :background}}]
  (let [results (lru/cache bound (cond-> {:ttl-ms ttl-ms} clock (assoc :clock clock)))
        shown (fn [ref r] (merge r {:evidence (:evidence ref) :kind kind-name}))
        check! (fn [ref]
                 (let [r (try (check ref)
                              #_{:splint/disable [lint/catch-throwable]}
                              (catch Throwable _
                                {:verification :unverifiable :reason "internal error"}))]
                   (lru/put! results (key-of ref) r
                             (when-let [t (when ttl-of (ttl-of r))] {:ttl-ms t}))))
        queue (atom {:refs [] :queued #{} :running? false})
        executor (delay (daemon-executor (str "kajero-evidence-" kind-name)))
        drain (fn drain []
                (let [[{waiting :refs}] (swap-vals! queue update :refs #(vec (rest %)))
                      ref (first waiting)]
                  (when ref
                    ;; an Error too, or the queue would stay :running? and
                    ;; never start the worker again
                    (try (check! ref)
                         #_{:splint/disable [lint/catch-throwable]}
                         (catch Throwable _ nil)))
                  ;; a reference stays queued while it is checked, so a read
                  ;; meanwhile does not queue it twice; the worker stops only
                  ;; when nothing arrived meanwhile, so none is left waiting
                  (when (:running? (swap! queue (fn [q] (-> q
                                                            (update :queued disj (some-> ref key-of))
                                                            (assoc :running? (boolean (seq (:refs q))))))))
                    (recur))))
        enqueue! (fn [rs]
                   (let [[before after]
                         (swap-vals! queue
                                     (fn [q]
                                       (let [new (->> rs
                                                      (remove #(contains? (:queued q) (key-of %)))
                                                      (reduce (fn [acc r] (if (some #(= (key-of r) (key-of %)) acc) acc (conj acc r))) [])
                                                      (take (max 0 (- queue-bound (count (:queued q))))))]
                                         (-> q
                                             (update :refs into new)
                                             (update :queued into (map key-of) new)
                                             (assoc :running? (or (:running? q) (boolean (seq new))))))))]
                     (when (and (:running? after) (not (:running? before)))
                       (.execute ^java.util.concurrent.Executor @executor ^Runnable drain))))
        fresh (fn [ref] (first (lru/lookup results (key-of ref))))]
    (reify Resolver
      (kind [_] kind-name)
      (cites [_ item] (read-ref item))
      (admit! [_ _] nil)
      (prefetch! [_ rs]
        (if (= :sync verify)
          (doseq [r rs :when (not (fresh r))] (check! r))
          (enqueue! (remove fresh rs))))
      (resolve-ref [_ ref]
        (shown ref (or (fresh ref)
                       (if (= :sync verify)
                         (check! ref)
                         (do (enqueue! [ref]) {:verification :pending}))))))))

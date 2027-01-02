;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.index
  "An in-memory index in front of any store, answering the reads a search
   makes for every entry from memory.

   Records are written once and never change, so a record read once stays
   right. The index holds, per entry, its heads, the actors and evidence
   of all its revisions, and its observations with their hashes; every
   link, by source and by target; and every page version. Of earlier
   revisions only their hashes, the bases they name, their actors and
   their evidence are held, which is what the heads and the authorship of
   an entry are derived from (kajero.revisions); the history of one entry
   is read from the store when asked for.

   Beside each head the index holds the values derived from it
   (kajero.derived/values). They come with the head and go with it, in the
   same swap, so nothing derived from a superseded revision is held and
   dropping a revision from the index drops all of it.

   Writes go through to the store, which alone decides whether they land:
   a revision that does not build on the entry's heads is refused there,
   under its lock, whatever the index believed. A write that landed is added
   to the index at once, so a writer always reads its own writes.

   Records other processes append - the command line, a git pull, a sync -
   are picked up from the store's change feed. A read starts a refresh when
   the last one is older than the refresh interval and no other thread is
   refreshing; meanwhile, reads answer from the records already held. A
   refused stale write refreshes before it is reported, so the current
   revision it names is the store's.

   Given a function that turns records into Merkle leaves, the index also
   keeps a kajero.merkle tree over every record it has read, earlier
   revisions included. Computing a leaf judges a signature, so loading the
   index computes none: the tree starts out building, and every record the
   index takes in while it builds is queued in the same swap that adds the
   record. build-tree! computes the leaves of the queue until it is empty
   and marks the tree ready in the swap that finds it empty, so no record
   the index holds is ever left out of a ready tree. Once the tree is ready,
   a new record's leaf is added in the same swap that adds the record and
   raises the generation. The leaves are computed before the swap, so a
   swap that retries never judges a signature twice; a record whose leaf
   was not computed because the tree was still building when the writer
   looked has its leaf computed and added right after its swap.

   A leaf replaces the leaf of the same hash, except that a copy read
   without its signature never replaces the signed one, as the index keeps
   the signed copy of a record. The same bytes may also be kept under
   several kinds, where a composite signature verifies under one of them
   at most; the tree then holds the leaf that merge-leaves ranks first.
   Adding a record twice therefore changes nothing, and the order the
   leaves arrive in does not change the tree."
  (:require [clojure.string :as str]
            [kajero.derived :as derived]
            [kajero.log :as log]
            [kajero.merkle :as merkle]
            [kajero.record :as record]
            [kajero.revisions :as revs]
            [kajero.store :as store])
  (:import (java.util.concurrent.locks ReentrantLock)))

(def default-refresh-ms
  "How old the index may get before a read refreshes it. Listing a store of
   1300 entries for changes takes 20-30 ms, so a refresh at most once a
   second keeps that out of almost every request."
  1000)

(def ^:private empty-state
  {:entries {} :links {} :link-hashes #{} :pages [] :page-hashes #{} :cursor nil :refreshed nil
   :generation 0})

(def ^:private empty-entry
  {:head nil :heads {} :values {} :known #{} :named #{}
   :authorship {:actors #{} :evidence []} :evidence-by-seq (sorted-map)
   :observations [] :hashed-observations [] :observation-hashes {}})

(defn- signed-copy?
  "Whether `rec` is `held` read again with the signature `held` lacked."
  [held rec]
  (and (nil? (:sig held)) (some? (:sig rec))))

(defn- replace-signed
  "`records` with the one whose hash is `h` replaced by `rec` when `rec`
   carries the signature it lacked. Only records held without one are
   hashed."
  [records h rec]
  (mapv #(if (and (signed-copy? % rec) (= h (record/hash-of %))) rec %) records))

(defn- add-heads
  "The entry state `e` with the revision `rec`, whose hash is `h`, among
   its heads unless a revision it holds names it, and with every revision
   `rec` names taken out of them. :values holds the derived values of
   exactly the heads; a signed copy of a head keeps them, as it has the
   same content. The result does not depend on the order revisions arrive
   in, and adding one twice changes nothing but a signature it lacked."
  [e h rec]
  (if (contains? (:known e) h)
    (if (and (contains? (:heads e) h) (signed-copy? (get-in e [:heads h]) rec)) (assoc-in e [:heads h] rec) e)
    (let [bases (revs/bases-of rec)
          named (into (:named e) bases)
          head? (not (contains? named h))]
      (assoc e
             :known (conj (:known e) h)
             :named named
             :heads (cond-> (apply dissoc (:heads e) bases) head? (assoc h rec))
             :values (cond-> (apply dissoc (:values e) bases) head? (assoc h (derived/values rec h)))))))

(defn- add-revision
  [state rec h]
  (update-in state [:entries (:entry rec)]
             (fn [e]
               (let [e (add-heads (or e empty-entry) h rec)
                     by-seq (assoc (:evidence-by-seq e) [(long (or (:seq rec) 0)) h] (:evidence rec))]
                 (-> e
                     (assoc :head (revs/current (:heads e)))
                     (update-in [:authorship :actors] conj (:actor rec))
                     (assoc :evidence-by-seq by-seq)
                     (assoc-in [:authorship :evidence] (store/ordered-evidence (vals by-seq))))))))

(defn- add-observation
  [state rec h]
  (update-in state [:entries (:entry rec)]
             (fn [e]
               (let [{:keys [observations observation-hashes] :as e} (or e empty-entry)
                     held (get observation-hashes h)
                     i (or held (count observations))]
                 (if (or (nil? held) (signed-copy? (nth observations i) rec))
                   (-> e
                       (assoc-in [:observations i] rec)
                       (assoc-in [:hashed-observations i] [h rec])
                       (assoc-in [:observation-hashes h] i))
                   e)))))

(defn- add-link
  [state rec h]
  (if (contains? (:link-hashes state) h)
    (reduce (fn [s id] (update-in s [:links id] replace-signed h rec))
            state
            (distinct [(:source rec) (:target rec)]))
    (reduce (fn [s id] (update-in s [:links id] (fnil conj []) rec))
            (update state :link-hashes (fnil conj #{}) h)
            (distinct [(:source rec) (:target rec)]))))

(defn- add-page
  [state rec h]
  (if (contains? (:page-hashes state) h)
    (update state :pages replace-signed h rec)
    (-> state (update :pages (fnil conj []) rec) (update :page-hashes (fnil conj #{}) h))))

(defn add-record
  "`state` with the record `rec` of `kind` in it, whose hash is computed
   unless the caller gives it. Adding a record the state already holds
   changes nothing."
  [state [kind rec hash]]
  (let [h (or hash (record/hash-of rec))]
    (case kind
      :revision (add-revision state rec h)
      :observation (add-observation state rec h)
      :link (add-link state rec h)
      :page (add-page state rec h))))

(def ^:private kind-rank {:revision 0 :observation 1 :link 2 :page 3})

(defn- leaf-rank
  "Where a leaf stands among leaves of one hash and different kinds, the
   lowest first: signed before unsigned, then verified before bad, then by
   kind."
  [{:keys [sig verdict kind]}]
  [(if sig 0 1) (if (str/starts-with? (str verdict) "verified:") 0 1) (kind-rank kind)])

(defn- winner
  "The leaf the tree keeps of `held`, which may be nil, and `leaf`, which
   has the same hash. Of one kind the later one, except a leaf without a
   signature after a signed one (see signed-copy?)."
  [held leaf]
  (cond
    (nil? held) leaf
    (= (:kind held) (:kind leaf)) (if (and (:sig held) (nil? (:sig leaf))) held leaf)
    :else (if (neg? (compare (leaf-rank leaf) (leaf-rank held))) leaf held)))

(defn- merge-leaves
  "`tree` with `leaves` in it, holding of every record hash the leaf that
   `winner` keeps, whichever was read last."
  [tree leaves]
  (reduce (fn [t leaf] (merkle/add t (winner (merkle/lookup t (:hash leaf)) leaf))) tree leaves))

(defn- add-leaves
  "`state` with the leaves `computed` - {:actors digest :leaves [...]}, see
   `indexed` - in its tree, remembering the actors file they were judged
   under."
  [state computed]
  (cond-> state
    computed (update :tree (fn [{:keys [merkle actors] :as t}]
                             (assoc t
                                    :merkle (merge-leaves (or merkle merkle/empty-tree) (:leaves computed))
                                    :actors (conj (or actors #{}) (:actors computed)))))))

(defn- leaves-of
  "The leaves of `records`, each [kind record] or [kind record hash],
   computed by the index's leaf function, or nil when it keeps no tree or
   there are none."
  [{:keys [leaves]} records]
  (when (and leaves (seq records))
    (leaves records)))

(defn- tree-ready? [s] (boolean (get-in s [:tree :ready?])))

(defn- leaves-when-ready
  "The leaves of `records` when the index keeps a ready tree, else nil:
   while the tree builds, records are queued instead. ::failed when the
   leaf function threw."
  [{:keys [state] :as idx} records]
  (when (tree-ready? @state)
    (try (leaves-of idx records)
         (catch Exception e
           (log/message! "warning" "the Merkle leaves of new records not computed -" (ex-message e))
           ::failed))))

(defn- into-tree
  "`s` with `records` in its tree: queued while the tree builds, their
   leaves `computed` added once it is ready. A ready tree without computed
   leaves is left as it is, and the caller adds them after its swap."
  [s records computed]
  (cond
    (or (nil? (:tree s)) (empty? records)) s
    (not (tree-ready? s)) (update-in s [:tree :pending] into records)
    (= ::failed computed) (assoc-in s [:tree :stale?] true)
    computed (add-leaves s computed)
    :else s))

(defn- add-late-leaves!
  "Adds the leaves of `records` to a tree that became ready between the
   writer's look at it and its swap, so they were neither computed nor
   queued. `after` is the state that swap left."
  [{:keys [state] :as idx} records computed after]
  (when (and (:tree after) (seq records) (nil? computed) (tree-ready? after))
    (let [late (try (leaves-of idx records)
                    (catch Exception e
                      (log/message! "warning" "the Merkle leaves of new records not computed -" (ex-message e))
                      ::failed))]
      (swap! state #(if (= ::failed late) (assoc-in % [:tree :stale?] true) (add-leaves % late))))))

(defn- refresh-held!
  "Reads the store's changes into the index; the caller holds the lock.
   Every record is hashed once, before the swap, and its hash travels with
   it."
  [{:keys [inner state] :as idx}]
  (let [{:keys [cursor records]} (store/changes inner (:cursor @state))
        records (mapv (fn [[kind rec]] [kind rec (record/hash-of rec)]) records)
        computed (leaves-when-ready idx records)
        [_ after] (swap-vals! state (fn [s] (-> (reduce add-record s records)
                                                (into-tree records computed)
                                                (cond-> (seq records) (update :generation inc))
                                                (assoc :cursor cursor :refreshed (System/nanoTime)))))]
    (add-late-leaves! idx records computed after)
    nil))

(defn refresh!
  "Reads what was appended to the store since the last refresh, waiting
   for a refresh another thread is running."
  [{:keys [^ReentrantLock lock] :as idx}]
  (.lock lock)
  (try (refresh-held! idx)
       (finally (.unlock lock))))

(defn- fresh!
  "Refreshes when the index is older than its interval and no other thread
   is refreshing it already."
  [{:keys [state ^ReentrantLock lock refresh-ms] :as idx}]
  (let [refreshed (:refreshed @state)]
    (when (and (or (nil? refreshed) (< (* 1000000 (long refresh-ms)) (- (System/nanoTime) (long refreshed))))
               (.tryLock lock))
      (try (refresh-held! idx)
           (finally (.unlock lock))))))

(defn- held
  [idx]
  (fresh! idx)
  @(:state idx))

(defrecord Indexed [inner state lock refresh-ms on-append leaves ^ReentrantLock tree-lock]
  store/Store
  (revisions [_ entry] (store/revisions inner entry))
  (observations [this entry] (get-in (held this) [:entries entry :observations] []))
  (links [this entry] (get-in (held this) [:links entry] []))
  (entries [this] (into [] (keep (fn [[id e]] (when (:head e) id))) (:entries (held this))))
  (page-versions [this] (:pages (held this)))
  (append! [this kind rec sig]
    (let [h (try (store/append! inner kind rec sig)
                 (catch clojure.lang.ExceptionInfo e
                   (when (= :kajero/stale-base (:reason (ex-data e)))
                     (refresh! this))
                   (throw e)))]
      (let [held (assoc rec :sig sig)
            records [[kind held h]]
            computed (leaves-when-ready this records)
            [_ after] (swap-vals! state #(-> %
                                             (add-record (first records))
                                             (into-tree records computed)
                                             (update :generation inc)))]
        (add-late-leaves! this records computed after)
        (when on-append
          ;; the record has landed, so a failure here must not report the
          ;; write as failed; what it would have computed is computed on read
          (try (on-append kind held h (when (= :revision kind)
                                        (get-in after [:entries (:entry held) :values h])))
               (catch Exception e
                 (log/message! "warning" "values of a written record not computed -" (ex-message e))))))
      h))
  store/Generation
  (generation [this] (:generation (held this)))
  store/Summary
  (head [this entry]
    (or (get-in (held this) [:entries entry :head])
        ;; An entry the index does not know may have been written by another
        ;; process since the last refresh. Asking the store about the one
        ;; entry is cheap, and only a hit pays for a refresh.
        (when (store/head inner entry)
          (refresh! this)
          (get-in @state [:entries entry :head]))))
  (heads [this entry]
    (if (store/head this entry)
      (get-in @state [:entries entry :heads])
      {}))
  (authorship [this entry]
    (get-in (held this) [:entries entry :authorship] {:actors #{} :evidence #{}}))
  store/Derived
  (head-values [_ entry rev]
    ;; without a refresh, which could supersede the head the caller holds
    (let [{:keys [heads values]} (get-in @state [:entries entry])]
      (some (fn [[h head]] (when (identical? head rev) (get values h))) heads)))
  (hashed-observations [this entry]
    (get-in (held this) [:entries entry :hashed-observations] [])))

(defn indexed
  "The store `inner` behind an index, loaded with every record it holds.
   :refresh-ms is how old the index may get before a read refreshes it;
   :on-append runs after each write through the index landed, with the
   kind, the record as the index holds it, its hash, and the values the
   index keeps with it when it is a head, else nil.

   :leaves, a function of records, each [kind record] or [kind record
   hash], returning {:actors digest :leaves [leaf ...]} - one kajero.merkle
   leaf per record, judged under the actors file of that digest - makes
   the index keep a Merkle tree over every record; without it the index
   keeps none. The tree is building until build-tree! has run: loading
   queues the records instead of judging them."
  [inner & [{:keys [refresh-ms on-append leaves]}]]
  (doto (->Indexed inner
                   (atom (cond-> empty-state
                           leaves (assoc :tree {:merkle merkle/empty-tree :actors #{} :ready? false :pending []})))
                   (ReentrantLock.) (long (or refresh-ms default-refresh-ms)) on-append leaves (ReentrantLock.))
    refresh!))

(defn tree
  "{:merkle tree :actors #{digest} :stale? bool :ready? bool} of the index:
   the Merkle tree over every record it read, the digests of the actors
   files its verdicts were judged under, whether a leaf failed to be
   computed, and whether the tree is complete. A tree that is not :ready?
   lacks the records still queued, so nothing may be judged from it but
   that it is building; :failed names why the last build failed. nil when
   the index keeps no tree or `s` is no index."
  [s]
  (when (instance? Indexed s)
    (dissoc (:tree (held s)) :pending)))

(defn- drain!
  "Adds the leaves of every queued record to `acc` until the queue is
   empty, and in the swap that finds it empty makes `acc` the index's
   ready tree."
  [{:keys [state] :as idx} acc]
  (loop [acc acc]
    (let [[before] (swap-vals! state
                               (fn [s]
                                 (if (empty? (get-in s [:tree :pending]))
                                   (-> s
                                       (assoc :tree (assoc acc :ready? true :pending []))
                                       (update :generation inc))
                                   (assoc-in s [:tree :pending] []))))
          queued (get-in before [:tree :pending])]
      (if (empty? queued)
        acc
        (let [{:keys [actors leaves]} (leaves-of idx queued)]
          (recur (-> acc
                     (update :merkle merge-leaves leaves)
                     (update :actors conj actors))))))))

(defn build-tree!
  "Completes the index's tree: computes the leaves of every record queued
   while it was building, and marks it ready. With :reread? the tree is
   built again from every record of the store, each judged now under the
   actors file as it is now - for an actors file that changed, which
   changes verdicts; the tree reads as building meanwhile. One build runs
   at a time. A build that throws leaves the tree building, with :failed
   naming why, and the next build starts over from the store. Returns the
   tree as `tree` answers it, or nil when the index keeps none."
  [{:keys [inner state ^ReentrantLock tree-lock] :as idx} & [{:keys [reread?]}]]
  (when (:leaves idx)
    (.lock tree-lock)
    (try
      (let [reread? (or reread? (some? (get-in @state [:tree :failed])))
            _ (when reread?
                (swap! state update :tree assoc :ready? false :pending []))
            start (if reread?
                    (let [computed (leaves-of idx (:records (store/changes inner nil)))]
                      {:merkle (merge-leaves merkle/empty-tree (:leaves computed))
                       :actors (if computed #{(:actors computed)} #{})})
                    {:merkle merkle/empty-tree :actors #{}})]
        (drain! idx start)
        (tree idx))
      (catch Exception e
        (swap! state update :tree assoc :failed (or (ex-message e) (.getName (class e))))
        (throw e))
      (finally (.unlock tree-lock)))))

(defn rebuild-tree!
  "Builds the tree again from every record of the store - see
   build-tree! with :reread?."
  [idx]
  (build-tree! idx {:reread? true}))

(defn inner
  "The store behind `s`, or `s` itself when it has no index."
  [s]
  (if (instance? Indexed s) (:inner s) s))

(defn catch-up!
  "Refreshes `s` now when it is an index, waiting for a refresh another
   thread is running; does nothing for a store without one, which always
   answers from its records."
  [s]
  (when (instance? Indexed s) (refresh! s)))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.derived-test
  "What a notebook derives from a revision is held while the revision is a
   head of its entry, is computed once meanwhile, and leaves memory with
   the revision."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.checkpoint :as checkpoint]
            [kajero.core :as k]
            [kajero.derived :as derived]
            [kajero.index :as index]
            [kajero.record :as record]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp])
  (:import (java.lang.ref WeakReference)))

(use-fixtures :each temp/each)

(defn- location
  "Where a notebook of `backend` lives, as notebook options."
  [backend]
  (if (= :files backend)
    {:dir (str (temp/temp-dir) "/notes")}
    {:path (str (temp/temp-dir) "/notes.db")}))

;; ------------------------------------------------------------- lifetime

(defn- weakly
  "[hash weak-reference ...] of the revision `rec` and of its body, which
   no other revision of these tests shares."
  [h rec]
  [h (WeakReference. rec) (WeakReference. (:body rec))])

(defn- reachable
  "The hashes of `refs` whose revision or body is still reachable."
  [refs]
  (into #{} (keep (fn [[h & rs]] (when (some #(some? (.get ^WeakReference %)) rs) h))) refs))

(defn- reachable-after-gc
  "The reachable hashes of `refs` once they are `expected`, or after ten
   seconds of collecting."
  [refs expected]
  (let [deadline (+ (System/nanoTime) 10000000000)]
    (loop []
      (System/gc)
      (let [live (reachable refs)]
        (if (or (= expected live) (< deadline (System/nanoTime)))
          live
          (do (Thread/sleep 20) (recur)))))))

(defn- current-ref
  [nb id]
  (let [rec (k/current nb id)]
    (weakly (record/hash-of rec) rec)))

(defn- search-everything
  "Searches that read every derived value of every entry."
  [nb]
  (k/search nb "~body")
  (k/search nb "path=templates/a.yaml"))

(defn- write-history!
  "Writes four entries of three revisions each; returns their ids."
  [nb key]
  (vec (for [i (range 4)]
         (let [{:keys [entry revision]} (k/write! nb {:title (str "entry " i) :body (str "body " i ".0 templates/a.yaml")
                                                      :labels {"kind" "fact"} :actor "claude" :key key})]
           (reduce (fn [base n]
                     (:revision (k/revise! nb entry {:base base :body (str "body " i "." n) :actor "claude" :key key})))
                   revision [1 2])
           entry))))

(deftest no-superseded-revision-stays-reachable
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (when-let [ck (keys/key-file)]
      (doseq [backend [:files :sqlite] signed? [false true] tree? [false true]]
        (testing (str (name backend) (when signed? ", signed") (when tree? ", with a tree"))
          (let [key (when signed? key)
                where (cond-> (assoc (location backend) :actors actors)
                        tree? (assoc :checkpoint (merge checkpoint/defaults
                                                        {:dir (str (temp/temp-dir) "/checkpoints") :key ck
                                                         :pubkey (str/trim (slurp (str ck ".pub")))})))
                ids (let [writer (k/notebook where)
                          ids (write-history! writer key)]
                      (k/close! writer)
                      ids)
                hashed (atom [])
                hash-of record/hash-of
                nb (with-redefs [record/hash-of (fn [rec]
                                                  (let [h (hash-of rec)]
                                                    (when (:body rec) (swap! hashed conj (weakly h rec)))
                                                    h))]
                     (k/notebook where))
                heads (into #{} (map #(record/hash-of (k/current nb %))) ids)]
            (search-everything nb)
            (is (= 12 (count (into #{} (map first) @hashed))) "every revision was hashed while the notebook loaded")
            (is (= heads (reachable-after-gc @hashed heads)) "after loading")
            (let [id (first ids)
                  revise! (fn [text]
                            (k/revise! nb id {:base (:revision (k/entry nb id)) :body (str "body " text)
                                              :actor "claude" :key key})
                            (search-everything nb)
                            (current-ref nb id))
                  loaded (record/hash-of (k/current nb id))
                  written (revise! "written")
                  again (revise! "written again")
                  expected (-> heads (disj loaded) (conj (first again)))]
              (is (= expected (reachable-after-gc (conj @hashed written again) expected))
                  "after writing through the open notebook"))
            (k/close! nb)))))))

;; -------------------------------------------------------- compute once

(defn- counting
  "Calls `f` with every function that computes a hash or a derived value
   counted; returns the counts by name."
  [f]
  (let [counts (atom {:hash 0 :text 0 :paths 0})
        counted (fn [k g] (fn [& args] (swap! counts update k inc) (apply g args)))]
    (with-redefs [record/hash-of (counted :hash record/hash-of)
                  record/bytes+hash (counted :hash record/bytes+hash)
                  derived/search-text (counted :text derived/search-text)
                  derived/cited-paths (counted :paths derived/cited-paths)]
      (f))
    @counts))

(defn- write-mixed!
  "Writes a schema, an entry using it, and an entry with a corrected
   observation; returns how many entries that makes."
  [nb]
  (let [write! #(k/write! nb (merge {:labels {"kind" "fact"} :actor "claude"} %))
        schema (:entry (write! {:title "hosts" :labels {"kind" "schema"} :data [:vector [:map [:host :string]]]}))
        observed (write! {:title "observed" :body "text in templates/a.yaml"})
        {:keys [observation]} (k/observe! nb (:entry observed) {:outcome "failed" :evidence ["x"] :actor "claude"})]
    (write! {:title "user" :body "text" :labels {"kind" "fact" "schema" schema} :data [{:host "a"}]})
    (k/observe! nb (:entry observed) {:outcome "held" :evidence ["y"] :corrects observation :actor "claude"})
    3))

(def ^:private selectors
  ["" "~text" "path=templates/a.yaml" "disputed" "not stale" "outdated-schema" "not superseded ~text"])

(deftest a-second-search-computes-nothing
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [where (location backend)
            writer (k/notebook where)
            n (write-mixed! writer)
            _ (k/close! writer)
            nb (k/notebook where)
            search-all #(mapv (fn [s] (k/search nb s)) selectors)
            results (atom [])
            search! #(swap! results conj (search-all))]
        (is (= {:hash 0 :text n :paths n} (counting search!))
            "the first searches compute each value once, and the hashes come with the records")
        (is (= {:hash 0 :text 0 :paths 0} (counting search!)))
        (is (apply = @results))
        (k/close! nb))
      (testing "without an index a search computes text and paths once per entry"
        (let [where (location backend)
              nb (k/notebook (assoc where :index? false))
              n (write-mixed! nb)]
          (is (= {:text n :paths n}
                 (dissoc (counting #(k/search nb "~text|path=templates/a.yaml not path=nowhere.yaml")) :hash)))
          (k/close! nb))))))

;; ------------------------------------------------- the values of a head

(defn- own-values?
  "Whether the entry state `e` holds values for exactly its heads, each
   computed from the head itself."
  [{:keys [heads values]}]
  (and (= (set (keys heads)) (set (keys values)))
       (every? (fn [[h v]]
                 (let [rec (get heads h)]
                   (and (= h @(:hash v) (record/hash-of rec))
                        (= (derived/search-text rec) @(:text v))
                        (= (derived/cited-paths rec) @(:paths v)))))
               values)))

(defn- entry-state
  [records]
  (get-in (reduce index/add-record {} (map (fn [r] [:revision r]) records)) [:entries "e"]))

(deftest each-head-of-a-fork-keeps-its-own-values
  (let [rev (fn [n body & [more]]
              (merge {:entry "e" :seq n :base nil :title "t" :body body :labels {"kind" "fact"} :evidence []
                      :actor "claude" :at "2026-12-06T00:00:00Z"} more))
        r1 (rev 1 "one.yaml")
        here (rev 2 "here.yaml" {:base (record/hash-of r1)})
        there (rev 2 "there.yaml" {:base (record/hash-of r1)})
        joined (rev 3 "joined.yaml" {:bases (sort (map record/hash-of [here there]))})
        hashes #(set (map record/hash-of %))]
    (doseq [[order heads] [[[r1 here there] [here there]]
                           [[there here r1] [here there]]
                           [[here r1 there] [here there]]
                           [[r1 here there joined] [joined]]
                           [[joined there r1 here] [joined]]]]
      (let [e (entry-state order)]
        (is (own-values? e) (pr-str (map :body order)))
        (is (= (hashes heads) (set (keys (:values e)))) (pr-str (map :body order)))))
    (testing "a signed copy replaces an unsigned head and keeps its values"
      (let [before (entry-state [r1 here])
            signed (assoc here :sig (.getBytes "sig"))
            e (get-in (index/add-record {:entries {"e" before}} [:revision signed]) [:entries "e"])]
        (is (identical? signed (:head e)))
        (is (own-values? e))
        (is (identical? (first (vals (:values before))) (first (vals (:values e)))))))))

(deftest a-head-superseded-during-a-read
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [nb (k/notebook (location backend))
            {:keys [entry revision]} (k/write! nb {:title "t" :body "before" :labels {"kind" "fact"} :actor "claude"})
            held (k/current nb entry)]
        (is (= revision @(:hash (store/head-values (:store nb) entry held))))
        (is (nil? (store/head-values (:store nb) entry (dissoc (assoc held ::copy true) ::copy)))
            "an equal record is not the head")
        (k/revise! nb entry {:base revision :body "after" :actor "claude"})
        (is (nil? (store/head-values (:store nb) entry held)))
        (let [values (#'k/values-of nb entry held)]
          (is (= revision @(:hash values)))
          (is (= "before" (:body @(:text values)))))
        (is (= "after" (:body @(:text (#'k/values-of nb entry (k/current nb entry))))))
        (k/close! nb)))))

(deftest equal-records-keep-their-own-hashes
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [where (location backend)
            s (store/open where)
            rev {:entry "e" :seq 1 :base nil :title "t" :body "b" :labels {"kind" "fact"} :evidence []
                 :actor "claude" :at "2026-12-06T00:00:00Z" :data {:n 1}}
            obs {:entry "e" :revision (record/hash-of rev) :outcome "held" :actor "claude" :evidence []
                 :at "2026-12-06T00:00:00Z" :n 1}
            revs [rev (assoc rev :data {:n 1N})]
            observations [obs (assoc obs :n 1N)]
            hashes #(set (map record/hash-of %))]
        (is (apply = revs))
        (is (= 2 (count (hashes revs))))
        (run! #(store/put! s :revision % nil) revs)
        (run! #(store/put! s :observation % nil) observations)
        (let [nb (k/notebook where)
              held (k/heads nb "e")]
          (is (= (hashes revs) (set (keys held))))
          (doseq [[h rec] held
                  :let [{:keys [hash text]} (store/head-values (:store nb) "e" rec)]]
            (is (= h @hash))
            (is (= (pr-str (:data rec)) (:data @text))))
          (let [hashed (store/hashed-observations (:store nb) "e")]
            (is (= (hashes observations) (set (map first hashed))))
            (is (every? (fn [[h o]] (= h (record/hash-of o))) hashed)))
          (k/close! nb))))))

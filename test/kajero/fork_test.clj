;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.fork-test
  "A forked entry - two revisions on one base, from copies that were apart
   - is shown with every head and refuses a write until a revision names
   them all, and within one store two writers on one base never both land.
   On both backends."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.index :as index]
            [kajero.record :as record]
            [kajero.revisions :as revs]
            [kajero.store :as store]
            [kajero.test-temp :as temp])
  (:import (java.util.concurrent CountDownLatch Executors TimeUnit)))

(use-fixtures :each temp/each)

(defn- opts
  [backend]
  (if (= :files backend)
    {:dir (str (temp/temp-dir) "/notes")}
    {:path (str (temp/temp-dir) "/notes.db")}))

(defn- refusal
  [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (assoc (ex-data e) :message (ex-message e)))))

(defn- fork!
  "An entry with a first revision and two revisions on it, the second put
   into the store as a sync would; [entry first-hash heads]."
  [nb]
  (let [{:keys [entry revision]} (k/write! nb {:title "t" :labels {"kind" "fact"} :actor "claude"})
        r2 (:revision (k/revise! nb entry {:base revision :body "here" :actor "claude"}))
        sibling {:entry entry :seq 2 :base revision :title "t" :body "there" :labels {"kind" "fact"}
                 :evidence [] :actor "claude" :at "2026-12-06T01:00:00Z"}]
    (is (= :added (store/put! (index/inner (:store nb)) :revision sibling nil)))
    (index/refresh! (:store nb))
    [entry revision (sort [r2 (record/hash-of sibling)])]))

(deftest a-fork-is-shown-and-refuses-writes-until-joined
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [nb (k/notebook (opts backend))
            [entry first-rev heads] (fork! nb)
            e (k/entry nb entry)]
        (is (true? (:forked? e)))
        (is (= heads (:heads e)))
        (is (true? (get-in e [:standing :forked?])))
        (is (= (first heads) (:revision e)) "every copy shows the same head first")
        (is (= [entry] (map :entry (k/search nb "forked"))))
        (is (empty? (k/search nb "not forked")))
        (testing "a revision on one head is refused, naming the heads"
          (let [r (refusal #(k/revise! nb entry {:base (first heads) :body "x" :actor "claude"}))]
            (is (= :kajero/forked (:reason r)))
            (is (= heads (:heads r)))))
        (testing "so is retiring it, and a base that was never a head"
          (is (= :kajero/forked (:reason (refusal #(k/retire! nb entry {:base (first heads) :reason "x" :actor "claude"})))))
          (is (= :kajero/forked (:reason (refusal #(k/revise! nb entry {:base first-rev :body "x" :actor "claude"}))))))
        (testing "bases naming only some heads are refused"
          (is (= :kajero/forked (:reason (refusal #(k/revise! nb entry {:bases [(first heads)] :body "x" :actor "claude"}))))))
        (testing "a revision naming every head joins them"
          (let [{:keys [revision]} (k/revise! nb entry {:base (first heads) :bases (reverse heads)
                                                        :body "both" :actor "claude"})
                cur (k/current nb entry)
                e2 (k/entry nb entry)]
            (is (= revision (record/hash-of cur)))
            (is (= heads (:bases cur)))
            (is (= 3 (:seq cur)))
            (is (nil? (:forked? e2)))
            (is (nil? (:heads e2)))
            (is (empty? (k/search nb "forked")))
            (testing "and the history keeps every revision"
              (is (= 4 (count (filter #(= :revision (:kind %)) (k/history nb entry))))))
            (testing "after which a write needs the new head again"
              (is (= :kajero/stale-base (:reason (refusal #(k/revise! nb entry {:base (first heads) :body "y" :actor "claude"})))))
              (is (some? (:revision (k/revise! nb entry {:base revision :body "y" :actor "claude"})))))))
        (k/close! nb)))))

(deftest a-forked-revision-cites-as-current
  (let [nb (k/notebook (opts :files))
        [entry first-rev heads] (fork! nb)
        {:keys [citations]} (k/verify-citations nb (mapv #(str entry "@" %) (conj (vec heads) first-rev)))]
    (is (= [:current :current :superseded] (map :status citations)))
    (is (false? (:intact? (k/verify-citations nb [(str entry "@" (first heads))]))))
    (is (every? :forked? citations))
    (is (= (set heads) (set (:superseded-by (last citations)))))
    (k/close! nb)))

(deftest the-store-refuses-a-revision-that-does-not-build-on-the-heads
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [s (store/open (opts backend))
            r1 {:entry "e" :seq 1 :base nil :title "t" :body "" :labels {"kind" "fact"} :evidence []
                :actor "claude" :at "2026-12-06T00:00:00Z"}
            h1 (store/append! s :revision r1 nil)
            r2 (assoc r1 :seq 2 :base h1 :body "a")
            stale (assoc r1 :seq 2 :base h1 :body "b")]
        (store/append! s :revision r2 nil)
        (is (= :kajero/stale-base (:reason (refusal #(store/append! s :revision stale nil)))))
        (is (= :kajero/stale-base (:reason (refusal #(store/append! s :revision (assoc r1 :at "later") nil))))
            "a second first revision of one entry")
        (is (= 1 (count (store/heads s "e"))))))))

(deftest of-many-writers-on-one-base-exactly-one-lands
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [o (opts backend)
            nbs (vec (repeatedly 4 #(k/notebook o)))
            {:keys [entry revision]} (k/write! (first nbs) {:title "t" :labels {"kind" "fact"} :actor "claude"})
            start (CountDownLatch. 1)
            pool (Executors/newFixedThreadPool 8)
            futures (doall (for [i (range 8)]
                             (.submit pool ^Callable
                                      (fn []
                                        (.await start)
                                        (try (k/revise! (nbs (mod i 4)) entry {:base revision :body (str "w" i) :actor "claude"})
                                             :landed
                                             (catch clojure.lang.ExceptionInfo e (:reason (ex-data e))))))))]
        (.countDown start)
        (let [results (mapv #(.get ^java.util.concurrent.Future %) futures)]
          (.shutdown pool)
          (.awaitTermination pool 10 TimeUnit/SECONDS)
          (is (= 1 (count (filter #{:landed} results))) (pr-str results))
          (is (every? #{:landed :kajero/stale-base} results))
          (is (false? (revs/forked? (store/heads (store/open o) entry)))))
        (run! k/close! nbs)))))

(deftest the-index-derives-the-same-heads-as-the-store
  (let [o (opts :files)
        nb (k/notebook o)
        [entry _ heads] (fork! nb)
        fresh (k/notebook o)]
    (is (= heads (revs/head-hashes (store/heads (:store nb) entry))))
    (is (= heads (revs/head-hashes (store/heads (:store fresh) entry))))
    (is (= heads (revs/head-hashes (store/heads (store/open o) entry))))
    (run! k/close! [nb fresh])))

(deftest a-signed-copy-of-a-superseded-revision-stays-out-of-the-heads
  (let [r1 {:entry "e" :seq 1 :base nil :title "t" :actor "claude" :at "2026-12-06T00:00:00Z"}
        r2 {:entry "e" :seq 2 :base (record/hash-of r1) :title "t2" :actor "claude" :at "2026-12-06T00:00:01Z"}
        state (reduce index/add-record {}
                      [[:revision (assoc r1 :sig nil)] [:revision (assoc r2 :sig nil)]
                       [:revision (assoc r1 :sig (byte-array [1]))]])]
    (is (= [(record/hash-of r2)] (keys (get-in state [:entries "e" :heads]))))
    (is (= (record/hash-of r2) (record/hash-of (get-in state [:entries "e" :head]))))))

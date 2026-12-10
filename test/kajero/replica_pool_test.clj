;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.replica-pool-test
  "The bounded pool a sync puts records through: records are cut into
   levels of one kind and one :seq, a level is put at most n at a time
   and finishes before the next starts, and a failing put stops every put
   not yet started and returns only once none runs."
  (:require [clojure.test :refer [deftest is testing]]
            [kajero.replica :as replica])
  (:import (java.util.concurrent CountDownLatch TimeUnit)))

(defn- rev [entry seq] {:kind :revision :hash (str entry "-" seq) :record {:entry entry :seq seq}})
(defn- obs [h] {:kind :observation :hash h :record {:entry "e"}})
(defn- lnk [h] {:kind :link :hash h :record {}})

(def ^:private todo
  [(rev "a" 1) (rev "b" 1) (rev "c" 1) (rev "a" 2) (rev "b" 2) (rev "a" 3)
   (obs "o1") (obs "o2") (lnk "l1")])

(deftest records-are-cut-into-levels-of-one-kind-and-one-seq
  (is (= [["a-1" "b-1" "c-1"] ["a-2" "b-2"] ["a-3"] ["o1" "o2"] ["l1"]]
         (mapv #(mapv :hash %) (replica/levels todo))))
  (is (= [] (vec (replica/levels []))))
  (testing "a revision without :seq is a level of its own kind, before observations"
    (is (= [["x"] ["o1"]]
           (mapv #(mapv :hash %) (replica/levels [{:kind :revision :hash "x" :record {}} (obs "o1")]))))))

(defn- recording
  "A put that records when each record starts and ends, holding each for
   `ms` milliseconds, and the log it writes to."
  [ms]
  (let [log (atom []) running (atom 0) peak (atom 0)]
    {:log log :peak peak
     :put (fn [{:keys [hash]}]
            (swap! log conj [:start hash])
            (swap! peak max (swap! running inc))
            (Thread/sleep (long ms))
            (swap! running dec)
            (swap! log conj [:end hash])
            [:put hash])}))

(deftest results-come-back-in-the-order-of-the-records
  (doseq [n [1 2 4 8 32]]
    (let [{:keys [put]} (recording 1)]
      (is (= (mapv #(vector :put (:hash %)) todo) (replica/put-levels n put todo)) n))))

(deftest no-more-than-n-records-are-put-at-once
  (doseq [n [1 2 3]]
    (let [{:keys [put peak]} (recording 20)]
      (replica/put-levels n put todo)
      (is (<= @peak n) n)))
  (testing "a pool of 4 puts the three records of the first level at once"
    (let [{:keys [put peak]} (recording 50)]
      (replica/put-levels 4 put todo)
      (is (= 3 @peak)))))

(deftest a-level-ends-before-the-next-starts
  (let [{:keys [put log]} (recording 5)
        level-of (into {} (for [[i l] (map-indexed vector (replica/levels todo)) r l] [(:hash r) i]))]
    (replica/put-levels 8 put todo)
    (testing "every start of level i+1 comes after every end of level i"
      (let [events (map-indexed (fn [i [what h]] [i what (level-of h)]) @log)]
        (doseq [lvl (range 1 5)]
          (let [last-end (apply max (keep (fn [[i what l]] (when (and (= :end what) (= (dec lvl) l)) i)) events))
                first-start (apply min (keep (fn [[i what l]] (when (and (= :start what) (= lvl l)) i)) events))]
            (is (< last-end first-start) lvl)))))))

(deftest a-failing-put-stops-the-sync-and-returns-once-none-runs
  (let [log (atom []) running (atom 0)
        put (fn [{:keys [hash]}]
              (swap! running inc)
              (try
                (swap! log conj hash)
                (Thread/sleep 30)
                (when (= "b-1" hash) (throw (ex-info "S3 answered 500" {:hash hash})))
                hash
                (finally (swap! running dec))))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"S3 answered 500" (replica/put-levels 4 put todo)))
    (is (zero? @running) "no put is still running when the failure is thrown")
    (is (= #{"a-1" "b-1" "c-1"} (set @log)) "nothing of a later level started")
    (Thread/sleep 100)
    (is (= #{"a-1" "b-1" "c-1"} (set @log)) "and nothing starts afterwards")))

(deftest a-put-queued-behind-a-failed-one-never-starts
  ;; a pool of 2 over a level of 5: the first two run, one fails, the
  ;; three queued behind them are skipped
  (let [level (mapv #(rev (str "e" %) 1) (range 5))
        gate (CountDownLatch. 1)
        started (atom [])
        put (fn [{:keys [hash]}]
              (swap! started conj hash)
              (if (= "e0-1" hash)
                (do (.await gate 5 TimeUnit/SECONDS) (throw (ex-info "boom" {})))
                (do (.countDown gate) (Thread/sleep 50) hash)))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"boom" (replica/put-levels 2 put level)))
    (is (<= (count @started) 3) "at most the two running and one taken before the failure was seen")
    (is (contains? (set @started) "e0-1"))))

(deftest the-exception-of-the-first-failed-record-is-thrown
  (let [put (fn [{:keys [hash]}]
              (when (#{"a-1" "c-1"} hash) (throw (ex-info (str "failed " hash) {})))
              hash)]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"failed a-1" (replica/put-levels 4 put todo)))))

(deftest a-pool-of-one-or-none-puts-in-order-on-the-calling-thread
  (doseq [n [nil 0 1]]
    (let [threads (atom #{})
          put (fn [{:keys [hash]}] (swap! threads conj (Thread/currentThread)) hash)]
      (is (= (mapv :hash todo) (replica/put-levels n put todo)))
      (is (= #{(Thread/currentThread)} @threads) (str n)))))

(deftest an-error-that-is-no-exception-stops-the-sync-too
  (let [started (atom [])
        put (fn [{:keys [hash]}]
              (swap! started conj hash)
              (when (= "a-1" hash) (throw (AssertionError. "assert")))
              hash)]
    (is (thrown? AssertionError (replica/put-levels 4 put todo)))
    (is (every? #{"a-1" "b-1" "c-1"} @started))))

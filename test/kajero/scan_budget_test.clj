;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.scan-budget-test
  "Every whole-notebook scan of kajero.core takes a permit of the
   notebook's scan budget."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.scans :as scans]
            [kajero.test-temp :as temp])
  (:import (java.util.concurrent Semaphore TimeUnit TimeoutException)))

(use-fixtures :each temp/each)

(defn- notebook [budget]
  (k/notebook {:path (str (temp/temp-dir) "/notes.db") :scans budget}))

(defn- held!
  "Takes the only permit of `budget` the way another request would."
  [budget]
  (.acquire ^Semaphore (:semaphore budget)))

(defn- refusal [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(defn- within
  "(f) on another thread, failing instead of hanging on a deadlock."
  [f]
  (try (.get ^java.util.concurrent.Future (future-call f) 10 TimeUnit/SECONDS)
       (catch TimeoutException _ (throw (AssertionError. "deadlocked")))))

(def ^:private fact {:title "a fact" :labels {"kind" "fact"} :actor "claude"})

(defn- schema-and-migration!
  [nb]
  (let [{s1 :entry} (k/write! nb {:title "v1" :labels {"kind" "schema"} :data [:map [:name :string]] :actor "claude"})
        {s2 :entry} (k/write! nb {:title "v2" :labels {"kind" "schema"} :data [:map [:host :string]] :actor "claude"})
        {a :entry} (k/write! nb {:title "a" :labels {"kind" "fact" "schema" s1} :data {:name "a"} :actor "claude"})
        {b :entry} (k/write! nb {:title "b" :labels {"kind" "fact" "schema" s1} :data {:name "b"} :actor "claude"})
        {m :entry} (k/write! nb {:title "v1 to v2" :labels {"kind" "migration"}
                                 :data {:from s1 :to s2 :steps [[:rename :name :host]]} :actor "claude"})]
    {:s1 s1 :s2 s2 :a a :b b :m m}))

(deftest every-scan-refuses-busy-while-the-permit-is-held
  (let [budget (scans/budget {:permits 1 :wait-ms 0})
        nb (notebook budget)
        {:keys [s1 m a]} (schema-and-migration! nb)
        rev (:revision (k/entry nb a))
        entries (count (k/search nb ""))]
    (held! budget)
    (is (= :kajero/busy (refusal #(k/search nb ""))))
    (is (= :kajero/busy (refusal #(k/labels nb))))
    (is (= :kajero/busy (refusal #(k/schema-users nb s1))))
    (is (= :kajero/busy (refusal #(k/recheck-candidates nb "claude"))))
    (is (= :kajero/busy (refusal #(k/migrate! nb m {:actor "claude" :dry-run? true}))))
    (testing "a write refused busy writes nothing"
      (is (= :kajero/busy (refusal #(k/write! nb fact))))
      (is (= :kajero/busy (refusal #(k/revise! nb a {:base rev :labels {"kind" "fact" "schema" s1 "new" "x"} :actor "claude"}))))
      (.release ^Semaphore (:semaphore budget))
      (is (= entries (count (k/search nb ""))))
      (is (= rev (:revision (k/entry nb a))) "the revision stays the current one"))))

(deftest a-write-takes-one-permit-for-both-checks
  (let [nb (notebook (scans/budget {:permits 1 :wait-ms 0}))]
    (k/write! nb fact)
    (let [{:keys [warnings similar]} (within #(k/write! nb (assoc fact :labels {"kind" "fact" "new" "y"})))]
      (is (seq warnings) "the new label is reported")
      (is (seq similar) "the entry of the same title is reported"))))

(deftest a-migration-revises-under-its-own-permit
  (let [nb (notebook (scans/budget {:permits 1 :wait-ms 0}))
        {:keys [m s2 a b]} (schema-and-migration! nb)
        {:keys [entries]} (within #(k/migrate! nb m {:actor "claude"}))]
    (is (= [:migrated :migrated] (map :status entries)))
    (is (= s2 (get-in (k/entry nb a) [:labels "schema"])))
    (is (= s2 (get-in (k/entry nb b) [:labels "schema"])))))

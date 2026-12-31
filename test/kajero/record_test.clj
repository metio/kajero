;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.record-test
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.record :as record]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.verify :as verify]))

(use-fixtures :each temp/each)

(defn- text [record] (String. (record/->bytes record) "UTF-8"))

(defn- rec [data]
  {:entry "e-1" :seq 1 :actor "claude" :at "2026-12-11T00:00:00Z" :title "t" :data data})

(deftest numerically-equal-keys-stay-apart
  (testing "1 and 1.0 are two keys, and the record is not the one holding only 1"
    (let [forged (rec (edn/read-string "{1 \"evil\" 1.0 \"safe\"}"))
          honest (rec {1 "safe"})]
      (is (str/includes? (text forged) "\"evil\""))
      (is (not= (record/hash-of honest) (record/hash-of forged)))))
  (testing "every numeric type of one value keeps its own key"
    (is (= "{1/2 :d, 1.0 :b, 1 :a, 1M :c}"
           (pr-str (:data (edn/read-string (text (rec (edn/read-string "{1 :a 1.0 :b 1M :c 1/2 :d}")))))))))
  (testing "a set keeps 1, 1.0 and 1M"
    (is (= 3 (count (:data (edn/read-string (text (rec (edn/read-string "#{1 1.0 1M}"))))))))))

(deftest a-key-equal-under-compare-can-not-take-over-a-signature
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [v (verify/verifier actors)
          honest (rec {80 "http" 443 "https"})
          sig (record/sign key honest)
          forged (assoc (rec (edn/read-string "{80 \"evil\" 80.0 \"http\" 443 \"https\"}")) :sig sig)]
      (is (= :verified (:signature (verify/verdict v :revision (assoc honest :sig sig)))))
      (is (= :bad-signature (:signature (verify/verdict v :revision forged)))))))

(deftest the-bytes-do-not-depend-on-the-order-keys-arrive-in
  (let [kvs [[1.0 :a] [1 :b] [1M :c] [0.5 :d] [1/2 :e] [##Inf :f] [##-Inf :g] [nil :h]
             ["s" :i] [:k :j] ['sym :k] [[1] :l] [[1.0] :m] ['(1 2) :n] [#{1} :o] [{:x 1} :p]]
        texts (set (for [order [kvs (reverse kvs) (shuffle kvs) (shuffle kvs)]]
                     (text (rec (into {} order)))))]
    (is (= 1 (count texts)))))

(deftest keys-of-kinds-compare-can-not-mix-are-ordered-rather-than-refused
  (is (= "{nil 3, 1.5 4, :b 2, \"a\" 1}"
         (pr-str (:data (edn/read-string (text (rec {"a" 1 :b 2 nil 3 1.5 4})))))))
  (is (string? (record/hash-of (rec {"a" 1 :b 2 [1] 3 '(1 2) 4 #{1} 5 {:x 1} 6 \c 7 true 8})))))

(deftest records-compare-already-ordered-keep-their-bytes
  (testing "numbers sort by value across types, as compare sorts them"
    (is (= "{-1 :a, 0.5 :b, 1 :c, 3/2 :d, 2.0M :e}"
           (pr-str (:data (edn/read-string (text (rec {2.0M :e 3/2 :d 1 :c 0.5 :b -1 :a}))))))))
  (testing "vectors sort by length, then element by element"
    (is (= "{[3] :a, [0 9] :b, [1 2] :c}"
           (pr-str (:data (edn/read-string (text (rec {[1 2] :c [0 9] :b [3] :a})))))))))

(deftest keys-that-print-alike-have-no-canonical-form
  (let [two-nans (rec (hash-map ##NaN 1 Double/NaN 2))]
    (is (= 2 (count (:data two-nans))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"no canonical form" (record/hash-of two-nans)))))

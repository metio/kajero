;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.revisions-test
  "Heads, forks and the current revision are derived from the revisions
   alone, whatever order they arrive in."
  (:require [clojure.test :refer [deftest is testing]]
            [kajero.record :as record]
            [kajero.revisions :as revs])
  (:import (java.util Random)))

(defn- rev
  [entry n base & [extra]]
  (merge {:entry entry :seq n :base base :title (str "t" n) :body "" :labels {"kind" "fact"}
          :evidence [] :actor "claude" :at (str "2026-12-06T00:00:0" n "Z")}
         extra))

(defn- chain
  "A first revision and `n` more, each on the one before."
  [n]
  (reduce (fn [acc i] (conj acc (rev "e" (inc i) (record/hash-of (peek acc)))))
          [(rev "e" 1 nil)]
          (range 1 (inc n))))

(deftest bases-come-from-bases-or-base
  (is (= [] (revs/bases-of {:base nil})))
  (is (= ["a"] (revs/bases-of {:base "a"})))
  (is (= ["a" "b"] (revs/bases-of {:base "a" :bases ["a" "b" "a"]}))))

(deftest a-chain-has-one-head-its-last-revision
  (let [c (chain 3)
        hs (revs/heads record/hash-of c)]
    (is (= [(record/hash-of (peek c))] (keys hs)))
    (is (= (peek c) (revs/current hs)))
    (is (false? (revs/forked? hs)))))

(deftest two-revisions-on-one-base-fork-the-entry
  (let [[r1 r2] (chain 1)
        sibling (rev "e" 2 (record/hash-of r1) {:title "other"})
        hs (revs/heads record/hash-of [r1 r2 sibling])]
    (is (revs/forked? hs))
    (is (= #{(record/hash-of r2) (record/hash-of sibling)} (set (keys hs))))
    (testing "the current revision is the head with the smallest hash among the deepest"
      (is (= (first (sort [(record/hash-of r2) (record/hash-of sibling)]))
             (record/hash-of (revs/current hs)))))
    (testing "a revision naming both heads joins them"
      (let [join (rev "e" 3 (record/hash-of r2) {:bases (revs/head-hashes hs)})
            joined (revs/heads record/hash-of [r1 r2 sibling join])]
        (is (= [(record/hash-of join)] (keys joined)))
        (is (false? (revs/forked? joined)))))
    (testing "a deeper head is current whatever its hash"
      (let [r3 (rev "e" 3 (record/hash-of sibling))]
        (is (= r3 (revs/current (revs/heads record/hash-of [r1 r2 sibling r3]))))))))

(deftest heads-do-not-depend-on-the-order-of-the-revisions
  (let [[r1 r2 r3] (chain 2)
        a (rev "e" 2 (record/hash-of r1) {:title "a"})
        b (rev "e" 3 (record/hash-of a) {:title "b"})
        all [r1 r2 r3 a b]
        expected (revs/heads record/hash-of all)
        rnd (Random. 20261206)]
    (dotimes [_ 50]
      (let [shuffled (let [l (java.util.ArrayList. ^java.util.Collection all)]
                       (java.util.Collections/shuffle l rnd)
                       (vec l))]
        (is (= expected (revs/heads record/hash-of shuffled)))
        (is (= (revs/ordered record/hash-of all) (revs/ordered record/hash-of shuffled)))))))

(deftest a-base-the-copy-lacks-changes-nothing
  (let [orphan (rev "e" 4 "sha256-0000000000000000000000000000000000000000000000000000000000000000")]
    (is (= [(record/hash-of orphan)] (keys (revs/heads record/hash-of [orphan]))))))

(deftest a-signed-copy-wins-over-the-unsigned-one
  (let [r (rev "e" 1 nil)
        signed (assoc r :sig (byte-array [1 2 3]))]
    (is (some? (:sig (revs/current (revs/heads record/hash-of [r signed])))))
    (is (some? (:sig (revs/current (revs/heads record/hash-of [signed r])))))
    (is (= 1 (count (revs/ordered record/hash-of [r signed r]))))
    (is (some? (:sig (first (revs/ordered record/hash-of [r signed])))))))

(deftest ordered-sorts-by-depth-then-time-then-hash
  (let [c (chain 3)]
    (is (= c (revs/ordered record/hash-of (reverse c))))))

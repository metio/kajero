;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.merkle-test
  "Properties of the Merkle tree over generated sets of leaves: the digest
   depends on the set alone, every change of the set changes it, and the
   tree built leaf by leaf equals the tree built in one pass."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [kajero.merkle :as merkle])
  (:import (java.util Collections HexFormat Random)))

(defn- rand-hash [^Random r]
  (let [b (byte-array 32)]
    (.nextBytes r b)
    (str "sha256-" (.formatHex (HexFormat/of) b))))

(def ^:private verdicts ["verified:canonical" "verified:legacy" "unsigned" "bad-signature"])

(defn- rand-nth* [^Random r xs] (nth xs (.nextInt r (count xs))))

(defn- rand-leaf [^Random r]
  (let [kind (rand-nth* r [:revision :observation :link :page])]
    {:hash (rand-hash r)
     :sig (when (pos? (.nextInt r 4)) (rand-hash r))
     :verdict (rand-nth* r verdicts)
     :kind kind
     :entries (case kind
                :page []
                :link [(str (java.util.UUID. (.nextLong r) (.nextLong r))) (str (java.util.UUID. (.nextLong r) (.nextLong r)))]
                [(str (java.util.UUID. (.nextLong r) (.nextLong r)))])}))

(defn- leaves [seed n]
  (let [r (Random. seed)] (vec (repeatedly n #(rand-leaf r)))))

(defn- shuffled [seed xs]
  (let [l (java.util.ArrayList. ^java.util.Collection xs)]
    (Collections/shuffle l (Random. seed))
    (vec l)))

(defn- shape
  "The nodes of a tree with their digests as hex, comparable by value."
  [node]
  (when node
    (cond-> {:n (:n node) :digest (.formatHex (HexFormat/of) ^bytes (:digest node))}
      (:kids node) (assoc :kids (mapv shape (:kids node)))
      (:leaves node) (assoc :leaves (vec (keys (:leaves node)))))))

(def ^:private sizes
  "Sizes on both sides of a split and of several levels of the trie."
  [0 1 2 31 32 33 64 100 511 512 513 2000])

(deftest the-digest-does-not-depend-on-the-order-of-insertion
  (doseq [n sizes seed (range 5)]
    (let [ls (leaves (+ (* 1000 n) seed) n)
          d (merkle/digest (merkle/add-all merkle/empty-tree ls))]
      (is (= d (merkle/digest (merkle/add-all merkle/empty-tree (shuffled seed ls)))) (str n " leaves, seed " seed))
      (is (= d (merkle/digest (merkle/add-all merkle/empty-tree (reverse ls))))))))

(deftest the-incremental-tree-equals-the-tree-built-in-one-pass
  (doseq [n sizes seed (range 5)]
    (let [ls (leaves (+ (* 7000 n) seed) n)
          incremental (merkle/add-all merkle/empty-tree ls)
          scratch (merkle/build (shuffled seed ls))]
      (is (= (merkle/digest incremental) (merkle/digest scratch)) (str n " leaves, seed " seed))
      (is (= (shape incremental) (shape scratch)) "the same nodes, not only the same digest")
      (is (= n (merkle/size incremental) (merkle/size scratch))))))

(deftest adding-a-tree-to-a-built-tree-equals-building-both
  (doseq [n [0 40 700] m [1 33 300]]
    (let [ls (leaves (+ n m) (+ n m))
          [a b] (split-at n ls)]
      (is (= (merkle/digest (merkle/build ls))
             (merkle/digest (merkle/add-all (merkle/build a) b)))))))

(deftest adding-one-leaf-changes-the-digest
  (let [r (Random. 42)]
    (doseq [n sizes]
      (let [ls (leaves (+ 99 n) n)
            t (merkle/build ls)
            more (merkle/add t (rand-leaf r))]
        (is (not= (merkle/digest t) (merkle/digest more)) (str "a leaf added to " n))
        (is (= (inc n) (merkle/size more)))))))

(deftest every-field-of-a-leaf-is-in-the-digest
  (let [ls (leaves 5 200)
        t (merkle/build ls)
        l (nth ls 17)]
    (doseq [[what changed] [["verdict" (assoc l :verdict (if (= "unsigned" (:verdict l)) "bad-signature" "unsigned"))]
                            ["signature" (assoc l :sig (rand-hash (Random. 1)))]
                            ["no signature" (assoc l :sig nil :verdict "unsigned")]
                            ["kind" (assoc l :kind (if (= :page (:kind l)) :link :page))]
                            ["entries" (update l :entries conj "another")]]]
      (let [t2 (merkle/add t changed)]
        (is (not= (merkle/digest t) (merkle/digest t2)) what)
        (is (= (merkle/size t) (merkle/size t2)) (str what " replaces the leaf"))
        (is (= changed (merkle/lookup t2 (:hash l))))))))

(deftest entries-are-framed-one-by-one
  (let [h (rand-hash (Random. 3))]
    (is (not= (seq (merkle/leaf-digest {:hash h :verdict "unsigned" :kind :link :entries ["a,b"]}))
              (seq (merkle/leaf-digest {:hash h :verdict "unsigned" :kind :link :entries ["a" "b"]}))))))

(deftest adding-an-equal-leaf-keeps-the-tree
  (let [ls (leaves 8 300)
        t (merkle/build ls)]
    (is (identical? t (merkle/add t (nth ls 120))))
    (is (= (merkle/digest t) (merkle/digest (merkle/add-all t ls))))))

(deftest leaves-come-back-in-hash-order
  (doseq [n [0 5 33 1000]]
    (let [ls (leaves (+ 11 n) n)
          t (merkle/add-all merkle/empty-tree (shuffled 3 ls))]
      (is (= (sort-by :hash ls) (merkle/leaves t)))
      (is (every? #(= % (merkle/lookup t (:hash %))) ls)))))

(deftest a-lookup-of-an-absent-or-malformed-hash-finds-nothing
  (let [t (merkle/build (leaves 1 100))]
    (is (nil? (merkle/lookup t (rand-hash (Random. 77)))))
    (is (nil? (merkle/lookup t "sha256-xyz")))
    (is (nil? (merkle/lookup nil (rand-hash (Random. 77)))))))

(deftest a-leaf-must-be-keyed-by-a-record-hash
  (doseq [bad [nil "" "abc" "sha256-ABCDEF" (str "sha1-" (str/join (repeat 64 "a")))]]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"record hash"
                          (merkle/add nil {:hash bad :verdict "unsigned" :kind :page :entries []})))))

(deftest leaves-sharing-a-long-prefix-split-deeply
  (let [prefix (str/join (repeat 62 "a"))
        ls (for [i (range 200)]
             {:hash (str "sha256-" prefix (format "%02x" i)) :verdict "unsigned" :kind :page :entries []})
        incremental (merkle/add-all nil (shuffled 1 ls))]
    (is (= (merkle/digest (merkle/build ls)) (merkle/digest incremental)))
    (is (= 200 (merkle/size incremental)))))

(deftest the-root-binds-format-actors-and-tree
  (let [d (merkle/digest (merkle/build (leaves 2 10)))
        a "sha256-0000000000000000000000000000000000000000000000000000000000000000"
        r (merkle/root 1 a d)]
    (is (merkle/valid-key? r))
    (is (= r (merkle/root 1 a d)))
    (is (not= r (merkle/root 2 a d)))
    (is (not= r (merkle/root 1 nil d)))
    (is (not= r (merkle/root 1 a (merkle/digest nil))))))

(deftest the-empty-tree-has-a-fixed-digest
  (is (= (merkle/digest nil) (merkle/digest (merkle/build []))))
  (is (zero? (merkle/size nil)))
  (testing "and it differs from a tree of one leaf"
    (is (not= (merkle/digest nil) (merkle/digest (merkle/build (leaves 1 1)))))))

(defn- vector-hash
  "The record hash of the i-th leaf of the vectors below."
  [i]
  (str "sha256-" (.formatHex (HexFormat/of)
                             (.digest (java.security.MessageDigest/getInstance "SHA-256")
                                      (.getBytes (str "leaf-" i) "UTF-8")))))

(defn- vector-leaf
  "The i-th leaf of the vectors below: signed or not, both kinds, zero to
   three entries."
  [i]
  {:hash (vector-hash i) :sig (when (even? i) (vector-hash (+ 1000 i)))
   :verdict (if (even? i) "verified" "unsigned") :kind (if (zero? (mod i 3)) :entry :link)
   :entries (mapv #(str "e" %) (range (mod i 4)))})

(deftest digests-keep-the-bytes-of-format-1
  ;; Signed checkpoints carry these digests, so format 1 fixes them; they
  ;; were computed by the tree of commit 6f82a3c.
  (let [forty (merkle/build (map vector-leaf (range 40)))]
    (is (= "sha256-57ab4fff2f9e60d07a93e41a8c635e41fd416df69554ec549b0f570ebe39c40d" (merkle/digest nil)))
    (is (= "sha256-5d422b2d5fde9aab597e8ef013d0bec1648bce821047b89e4ce08a9e0c8e5d08"
           (merkle/digest (merkle/build [(vector-leaf 1)]))))
    (is (= "sha256-960ecd6f9fb703308f3cd18f48bee6682482a8316b64381ede5e5040dffc8ce7" (merkle/digest forty)))
    (is (= "6cad65cede929cab265787704aefa83b8c6b68f7d17cc1f19e2aa786ab1e6da0"
           (.formatHex (HexFormat/of) (merkle/leaf-digest (vector-leaf 7)))))
    (is (= "ff8df9c16b4ddc557a0da6fd09b3768344fd24054c73a2be7186437be343d299"
           (.formatHex (HexFormat/of)
                       (merkle/leaf-digest {:hash (str "sha256-" (str/join (repeat 64 "0")))
                                            :sig nil :verdict nil :kind nil :entries []}))))
    (is (= "sha256-f519f46a45c85a46ecbd6d7180101e447494125ccbf5ef8af9b4bec8368153a4"
           (merkle/root 1 (vector-hash 99) (merkle/digest forty))))
    (is (= "sha256-a389a78f2a9010e097a8b20bc2d58e4755c1efbfd9d5a79a5bf22588b85fbede"
           (merkle/root 1 nil (merkle/digest forty))))))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence-test
  (:require [briko.clock.fake :as fake]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.evidence :as ev]
            [kajero.test-temp :as temp]
            [kajero.tik :as tik]))

(use-fixtures :each temp/each)

(def ^:private known "5084203b-b89a-479e-9075-02fdf34806d9")

(defn- cites-word
  "Reads items `word:<x>` as {:evidence item :x x}."
  [item]
  (when-let [[_ x] (re-matches #"word:(\w+)" item)]
    {:evidence item :x x}))

(defn- counting-check
  [calls]
  (fn [{:keys [x]}]
    (swap! calls conj x)
    (if (= "good" x)
      {:verification :verified :reason "good"}
      {:verification :failed :reason "not good"})))

(defn- await-result
  "Resolves `ref` until it is no longer pending, for at most 5 s."
  [r ref]
  (loop [n 0]
    (let [v (ev/resolve-ref r ref)]
      (if (and (= :pending (:verification v)) (< n 500))
        (do (Thread/sleep 10) (recur (inc n)))
        v))))

(deftest refs-are-read-in-order-and-once
  (let [r (ev/checked {:kind "word" :cites cites-word :check (constantly nil) :ttl-ms 1000})]
    (is (= [{:evidence "word:a" :x "a"} {:evidence "word:b" :x "b"}]
           (ev/refs r ["echo ok" "word:a" "word:b" "word:a" "word:"])))
    (testing "non-string items are read as their printed form, as tik's were"
      (is (= [] (ev/refs r [1 nil]))))))

(deftest a-synchronous-checked-resolver-checks-in-the-calling-thread
  (let [calls (atom [])
        r (ev/checked {:kind "word" :cites cites-word :check (counting-check calls) :ttl-ms 1000 :verify :sync})]
    (is (= [{:evidence "word:good" :kind "word" :verification :verified :reason "good"}
            {:evidence "word:bad" :kind "word" :verification :failed :reason "not good"}]
           (ev/results r ["word:good" "word:bad"])))
    (testing "a result is reused within its time-to-live"
      (ev/results r ["word:good"])
      (is (= ["good" "bad"] @calls)))))

(deftest a-result-expires-after-its-ttl
  (let [calls (atom [])
        clock (fake/clock)
        r (ev/checked {:kind "word" :cites cites-word :check (counting-check calls) :ttl-ms 1000
                       :verify :sync :clock clock})]
    (ev/results r ["word:good"])
    (fake/advance! clock 999)
    (ev/results r ["word:good"])
    (is (= ["good"] @calls))
    (fake/advance! clock 2)
    (ev/results r ["word:good"])
    (is (= ["good" "good"] @calls))))

(deftest a-background-resolver-answers-pending-and-checks-once
  (let [calls (atom [])
        gate (promise)
        check (counting-check calls)
        r (ev/checked {:kind "word" :cites cites-word :ttl-ms 60000
                       :check (fn [ref] (deref gate 5000 nil) (check ref))})
        ref (first (ev/refs r ["word:good"]))]
    (is (= {:evidence "word:good" :kind "word" :verification :pending} (ev/resolve-ref r ref)))
    (testing "a second read while the check runs does not queue it again"
      (ev/prefetch! r [ref])
      (ev/resolve-ref r ref))
    (deliver gate true)
    (is (= :verified (:verification (await-result r ref))))
    (is (= ["good"] @calls))))

(deftest a-check-that-throws-is-unverifiable
  (let [r (ev/checked {:kind "word" :cites cites-word :ttl-ms 1000 :verify :sync
                       :check (fn [_] (throw (ex-info "boom /secret/path" {})))})]
    (is (= [{:evidence "word:x" :kind "word" :verification :unverifiable :reason "internal error"}]
           (ev/results r ["word:x"])))))

(deftest an-error-in-a-background-check-leaves-the-queue-working
  (let [r (ev/checked {:kind "word" :cites cites-word :ttl-ms 60000
                       :check (fn [{:keys [x]}]
                                (if (= "deep" x)
                                  (throw (StackOverflowError.))
                                  {:verification :verified :reason "good"}))})
        [deep good] (ev/refs r ["word:deep" "word:good"])]
    (is (= :pending (:verification (ev/resolve-ref r deep))))
    (is (= {:evidence "word:deep" :kind "word" :verification :unverifiable :reason "internal error"}
           (await-result r deep)))
    (ev/resolve-ref r good)
    (is (= :verified (:verification (await-result r good))) "the next reference is still checked")))

(deftest two-spellings-of-one-reference-share-a-check
  (let [calls (atom [])
        r (ev/checked {:kind "word" :ttl-ms 1000 :verify :sync
                       :cites #(when-let [[_ x] (re-matches #"(?:word:|w:)(\w+)" %)] {:evidence % :x x})
                       :key :x
                       :check (counting-check calls)})]
    (is (= ["word:good" "w:good"] (mapv :evidence (ev/results r ["word:good" "w:good"]))))
    (is (= ["good"] @calls))))

(deftest the-tik-resolver-keeps-the-tik-citation-rules
  (testing "unbound, a ticket is listed by id and every citation is admitted"
    (let [r (tik/resolver nil)]
      (is (= "tik" (ev/kind r)))
      (is (= [{:ticket known}] (ev/results r [(str "tik:" known) "tik:nope" (str "tik:" known)])))
      (is (nil? (ev/admit-all! [r] ["tik:00000000-0000-0000-0000-000000000000"])))))
  (testing "bound, a missing ticket is refused and a known one shown as the lookup answers it"
    (let [r (tik/resolver (fn [id] (when (= known id) {:ticket id :title "t"})))]
      (is (= [{:ticket known :title "t"}] (ev/results r [(str "tik:" known)])))
      (is (= :kajero/no-ticket
             (try (ev/admit-all! [r] ["tik:00000000-0000-0000-0000-000000000000"]) nil
                  (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))))))

(defn- notebook [opts]
  (k/notebook (merge {:dir (str (temp/temp-dir) "/notes")} opts)))

(def ^:private entry
  {:title "a note" :labels {"kind" "fact"} :actor "claude"})

(deftest an-entry-carries-evidence-checks-only-when-a-resolver-reads-its-evidence
  (let [r (ev/checked {:kind "word" :cites cites-word :check (counting-check (atom [])) :ttl-ms 1000 :verify :sync})]
    (testing "a notebook without resolvers adds no key"
      (let [nb (notebook {})
            {id :entry} (k/write! nb (assoc entry :evidence ["word:good"]))]
        (is (not (contains? (k/entry nb id) :evidence-checks)))
        (is (= [] (:tickets (k/entry nb id))))))
    (testing "a resolver's results come from the revisions and observations"
      (let [nb (notebook {:resolvers [r]})
            {id :entry rev :revision} (k/write! nb (assoc entry :evidence ["word:good" "plain text"]))]
        (k/observe! nb id {:outcome "held" :revision rev :evidence ["word:bad"] :actor "seb"})
        (is (= [{:evidence "word:good" :kind "word" :verification :verified :reason "good"}
                {:evidence "word:bad" :kind "word" :verification :failed :reason "not good"}]
               (:evidence-checks (k/entry nb id))))))
    (testing "an advisory resolver never refuses a write"
      (let [nb (notebook {:resolvers [r]})]
        (is (string? (:entry (k/write! nb (assoc entry :evidence ["word:bad"])))))))))

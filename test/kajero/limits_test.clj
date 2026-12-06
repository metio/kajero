;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.limits-test
  (:require [briko.clock.fake :as fake]
            [clojure.test :refer [deftest is testing]]
            [kajero.limits :as limits]))

(defn- lim
  "A limiter of `budgets` on a fake clock, and the clock."
  [budgets]
  (let [c (fake/clock)]
    [(limits/limiter budgets {:clock c}) c]))

(defn- admitted
  "How many of `n` requests of `principal` under `limit` are admitted."
  [l limit principal n]
  (count (filter nil? (repeatedly n #(limits/take! l limit principal)))))

(deftest a-bucket-admits-its-burst-then-refuses
  (let [[l _] (lim {:w {:per-second 1.0 :burst 5}})]
    (is (= 5 (admitted l :w "a" 5)))
    (is (= {:retry-after-ms 1000} (limits/take! l :w "a")))
    (is (= {:retry-after-ms 1000} (limits/take! l :w "a")) "a refused request takes nothing")))

(deftest a-bucket-refills-at-its-rate-and-never-beyond-its-burst
  (let [[l c] (lim {:w {:per-second 2.0 :burst 4}})]
    (is (= 4 (admitted l :w "a" 4)))
    (fake/advance! c 250)
    (is (= {:retry-after-ms 250} (limits/take! l :w "a")) "half a token after 250 ms at 2/s")
    (fake/advance! c 250)
    (is (nil? (limits/take! l :w "a")) "one token after 500 ms")
    (is (some? (limits/take! l :w "a")))
    (fake/advance! c 3600000)
    (is (= 4 (admitted l :w "a" 10)) "an hour of quiet refills to the burst, not more")))

(deftest retry-after-is-exact-for-a-slow-rate
  (let [[l c] (lim {:w {:per-second (/ 1.0 60.0) :burst 1}})]
    (is (nil? (limits/take! l :w "a")))
    (is (= {:retry-after-ms 60000} (limits/take! l :w "a")))
    (fake/advance! c 59000)
    (is (= {:retry-after-ms 1000} (limits/take! l :w "a")))
    (fake/advance! c 1000)
    (is (nil? (limits/take! l :w "a")))))

(deftest two-actors-never-share-a-bucket
  (let [[l _] (lim {:w {:per-second 1.0 :burst 3}})]
    (is (= 3 (admitted l :w "runaway" 100)))
    (is (= 3 (admitted l :w "quiet" 3)) "the runaway spent its own budget only")
    (is (some? (limits/take! l :w "quiet")))))

(deftest each-limit-keeps-its-own-budget-for-the-same-actor
  (let [[l _] (lim {:requests {:per-second 1.0 :burst 10} :writes {:per-second 1.0 :burst 2}})]
    (is (= 2 (admitted l :writes "a" 5)))
    (is (= 10 (admitted l :requests "a" 10)))))

(deftest a-limit-without-a-budget-and-a-nil-limiter-admit-everything
  (let [[l _] (lim {:w nil})]
    (is (= 1000 (admitted l :w "a" 1000)))
    (is (= 1000 (admitted l :unknown "a" 1000))))
  (is (nil? (limits/take! nil :w "a"))))

(deftest full-buckets-are-dropped-once-there-are-too-many
  (with-redefs [limits/max-buckets 3]
    (let [[l c] (lim {:w {:per-second 1.0 :burst 2}})]
      (limits/take! l :w "a")
      (limits/take! l :w "b")
      (limits/take! l :w "c")
      (fake/advance! c 5000)
      (limits/take! l :w "d")
      (is (= #{[:w "d"]} (set (keys @(:buckets l)))) "a, b and c had refilled, so dropping them changes nothing")
      (limits/take! l :w "d")
      (limits/take! l :w "e")
      (limits/take! l :w "f")
      (limits/take! l :w "g")
      (is (contains? @(:buckets l) [:w "d"]) "a spent bucket is kept")
      (is (some? (limits/take! l :w "d")) "and still refuses"))))

(deftest budgets-parse-strictly
  (is (= {:per-second 10.0 :burst 120} (limits/parse-budget "V" "600/m,burst=120")))
  (is (= {:per-second 5.0 :burst 5} (limits/parse-budget "V" "5/s")))
  (is (= {:per-second (/ 7.0 3600.0) :burst 7} (limits/parse-budget "V" " 7/h ")))
  (is (nil? (limits/parse-budget "V" "off")))
  (doseq [bad ["" "0/s" "10" "10/d" "10/s,burst=0" "-1/s" "10/s burst=3" "1e3/s" "unlimited"]]
    (testing bad
      (let [e (is (thrown? clojure.lang.ExceptionInfo (limits/parse-budget "KAJERO_RATE_PAGES" bad)))]
        (is (= :kajero/bad-rate-limit (:reason (ex-data e))))
        (is (re-find #"KAJERO_RATE_PAGES" (ex-message e)))))))

(deftest budgets-come-from-the-environment-or-the-defaults
  (is (= limits/defaults (limits/budgets {})))
  (is (= (assoc limits/defaults :mcp-writes {:per-second 2.0 :burst 2} :pages nil)
         (limits/budgets {"KAJERO_RATE_MCP_WRITES" "2/s" "KAJERO_RATE_PAGES" "off"}))))

(deftest retry-after-seconds-round-up-to-at-least-one
  (is (= 1 (limits/retry-after-seconds {:retry-after-ms 1})))
  (is (= 1 (limits/retry-after-seconds {:retry-after-ms 1000})))
  (is (= 2 (limits/retry-after-seconds {:retry-after-ms 1001}))))

(deftest concurrent-takes-never-admit-more-than-the-burst
  (let [l (limits/limiter {:w {:per-second 1.0E-9 :burst 50}})
        results (->> (range 400) (pmap (fn [_] (limits/take! l :w "a"))) doall)]
    (is (= 50 (count (filter nil? results))))))

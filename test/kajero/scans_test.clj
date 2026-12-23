;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.scans-test
  (:require [clojure.test :refer [deftest is testing]]
            [kajero.scans :as scans])
  (:import (java.util.concurrent CountDownLatch Semaphore TimeUnit)))

(def ^:private mib (* 1024 1024))

(defn- refusal [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (ex-data e))))

(deftest the-heap-sizes-the-budget
  (is (= 16 (scans/permits-for (* 512 mib))))
  (is (= 4 (scans/permits-for (* 128 mib))))
  (is (= 1 (scans/permits-for (* 16 mib))) "at least one permit")
  (is (= 64 (scans/permits-for (* 64 1024 mib))) "at most max-permits"))

(deftest the-variable-overrides-the-heap
  (is (= {:permits 16 :from :heap :max-memory (* 512 mib)} (scans/from-env {} (* 512 mib))))
  (is (= {:permits 3 :from :env :max-memory (* 512 mib)}
         (scans/from-env {"KAJERO_SCAN_PERMITS" "3"} (* 512 mib))))
  (doseq [bad ["0" "-1" "x" "1025"]]
    (testing bad
      (let [e (try (scans/from-env {"KAJERO_SCAN_PERMITS" bad} (* 512 mib)) nil
                   (catch clojure.lang.ExceptionInfo e e))]
        (is (= :kajero/bad-scan-permits (:reason (ex-data e))))
        (is (re-find #"KAJERO_SCAN_PERMITS" (ex-message e)))))))

(deftest the-start-line-names-the-budget
  (is (= "scan budget 16 permits (from heap 512 MB)"
         (scans/describe (scans/from-env {} (* 512 mib)))))
  (is (= "scan budget 3 permits (KAJERO_SCAN_PERMITS)"
         (scans/describe (scans/from-env {"KAJERO_SCAN_PERMITS" "3"} 0)))))

(deftest a-held-permit-refuses-busy
  (let [b (scans/budget {:permits 1 :wait-ms 0})
        ran (atom false)]
    (.acquire ^Semaphore (:semaphore b))
    (is (= {:reason :kajero/busy :retry-after-seconds 2}
           (refusal #(scans/with-permit b (fn [] (reset! ran true))))))
    (is (false? @ran) "nothing ran")))

(deftest a-thread-nests-scans-under-one-permit
  (let [b (scans/budget {:permits 1 :wait-ms 0})]
    (is (= :inner (scans/with-permit b #(scans/with-permit b (constantly :inner)))))
    (is (= 1 (.availablePermits ^Semaphore (:semaphore b))))))

(deftest the-permit-is-released-when-the-scan-throws
  (let [b (scans/budget {:permits 1 :wait-ms 0})]
    (is (thrown? ArithmeticException (scans/with-permit b #(/ 1 0))))
    (is (= 1 (.availablePermits ^Semaphore (:semaphore b))))
    (is (= :again (scans/with-permit b (constantly :again))))))

(deftest another-thread-takes-its-own-permit
  (let [b (scans/budget {:permits 1 :wait-ms 0})]
    (is (= {:reason :kajero/busy :retry-after-seconds 2}
           (scans/with-permit b #(deref (future (refusal (fn [] (scans/with-permit b (constantly :x))))))))
        "a thread started inside a scan does not share its permit")))

(deftest waiting-scans-are-admitted-in-arrival-order
  (let [b (scans/budget {:permits 1 :wait-ms 10000})
        sem ^Semaphore (:semaphore b)
        order (atom [])
        done (CountDownLatch. 3)]
    (.acquire sem)
    (doseq [i (range 3)]
      (future (scans/with-permit b #(swap! order conj i)) (.countDown done))
      ;; each waiter queues before the next starts
      (while (< (.getQueueLength sem) (inc i)) (Thread/sleep 1)))
    (.release sem)
    (is (.await done 10 TimeUnit/SECONDS))
    (is (= [0 1 2] @order))))

(deftest no-budget-scans-at-once
  (is (= :ran (scans/with-permit nil (constantly :ran)))))

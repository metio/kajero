;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.scans
  "The scan budget: how many whole-notebook scans a process runs at once.

   A scan of every entry - a search, the labels in use, the checks of a
   write, a migration - holds what it reads of the notebook on the heap
   until it answers, so enough of them at once exhaust it. A budget is a
   fair semaphore of N permits shared by every notebook of the process,
   since the heap they compete for is one. A scan waits up to `wait-ms`
   for a permit, and one that gets none is refused as :kajero/busy with
   the seconds to wait before sending the call again.

   N is read from the heap at start, never in a top-level def: the native
   image initialises namespaces at build time, in a JVM with a different
   heap. KAJERO_SCAN_PERMITS sets N without a rebuild."
  (:require [clojure.math :as math])
  (:import (java.util.concurrent Semaphore TimeUnit)))

(def scan-bytes
  "What one whole-notebook scan is estimated to hold on the heap: a text
   scan of a notebook of some 3000 entries is estimated, not measured, at
   5-10 MiB, so 16 MiB leaves a margin. A larger notebook needs KAJERO_SCAN_PERMITS."
  (* 16 1024 1024))

(def heap-share
  "The share of the heap the scans may take; the rest is left to the
   standing heap, which is not known before the notebook warmed up."
  0.5)

(def max-permits
  "The most permits the heap gives; more never bind, since a server
   admits no more requests in flight per endpoint."
  64)

(def max-env-permits
  "The most permits KAJERO_SCAN_PERMITS may name."
  1024)

(def wait-ms
  "How long a scan waits for a permit before it is refused."
  2000)

(def retry-after-seconds
  "The seconds a busy refusal asks the caller to wait."
  2)

(def env-name "KAJERO_SCAN_PERMITS")

(defn permits-for
  "N for a heap of `max-memory` bytes: the share of the heap the scans
   may take divided by what one scan holds, at least 1 and at most
   max-permits."
  [max-memory]
  (-> (long (math/floor (/ (* (double max-memory) heap-share) scan-bytes)))
      (max 1)
      (min max-permits)))

(defn from-env
  "{:permits n :from :env|:heap :max-memory bytes}: KAJERO_SCAN_PERMITS of
   `env` when set, an integer 1-1024, else permits-for `max-memory`. A
   malformed value is refused with :kajero/bad-scan-permits."
  [env max-memory]
  (if-let [v (env env-name)]
    (let [n (parse-long (str v))]
      (when-not (and n (<= 1 n max-env-permits))
        (throw (ex-info (str env-name " is an integer from 1 to " max-env-permits ", not " (pr-str v))
                        {:reason :kajero/bad-scan-permits :value v})))
      {:permits n :from :env :max-memory max-memory})
    {:permits (permits-for max-memory) :from :heap :max-memory max-memory}))

(defn budget
  "A budget of `permits` permits, each scan waiting up to `wait-ms` for
   one. :from and :max-memory are kept for describe."
  [{:keys [permits] :as opts}]
  (merge {:wait-ms wait-ms}
         opts
         {:semaphore (Semaphore. (int permits) true)
          ;; Per thread, not a dynamic var: bindings are conveyed into
          ;; the threads a request starts, and a conveyed flag would let
          ;; such a thread scan without a permit of its own.
          :held (ThreadLocal.)}))

(defn busy
  "The refusal of a scan that got no permit."
  []
  (ex-info (str "the server is running as many whole-notebook scans as its heap allows; wait "
                retry-after-seconds " seconds and send the call again")
           {:reason :kajero/busy :retry-after-seconds retry-after-seconds}))

(defn busy?
  "Whether `e` is a busy refusal."
  [e]
  (= :kajero/busy (:reason (ex-data e))))

(defn with-permit
  "(f) under a permit of `budget`. A thread already holding one of the
   same budget runs f without taking another, so nested scans never
   deadlock; a nil budget runs f at once. Throws busy when no permit is
   free within the budget's wait, before f has run."
  [budget f]
  (if (nil? budget)
    (f)
    (let [{:keys [^Semaphore semaphore ^ThreadLocal held]} budget]
      (if (.get held)
        (f)
        ;; the timed tryAcquire is the one that honours fairness
        (if (.tryAcquire semaphore (long (:wait-ms budget)) TimeUnit/MILLISECONDS)
          (try
            (.set held true)
            (f)
            (finally
              (.remove held)
              (.release semaphore)))
          (throw (busy)))))))

(defn describe
  "The scan budget as the start line names it."
  [{:keys [permits from max-memory]}]
  (str "scan budget " permits " permits ("
       (if (= :env from)
         env-name
         (str "from heap " (quot (long max-memory) (* 1024 1024)) " MB"))
       ")"))

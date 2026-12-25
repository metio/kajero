;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.recheck-scheduler-test
  "The scheduler against a notebook with real keys, running real,
   harmless programs (test, env, sleep) through briko.process, and a
   scripted runner where a real program cannot produce the case."
  (:require [briko.digest :as digest]
            [briko.process.fake :as fake]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.limits :as limits]
            [kajero.log :as log]
            [kajero.mcp :as mcp]
            [kajero.metrics :as metrics]
            [kajero.recheck :as recheck]
            [kajero.recheck.config :as config]
            [kajero.recheck.scheduler :as scheduler]
            [kajero.test-keys :as keys]
            [kajero.scans :as scans]
            [kajero.test-temp :as temp])
  (:import (java.time Instant)
           (java.util.concurrent Semaphore)))

(use-fixtures :each temp/each)

(defn- program
  "The first of `paths` that is an executable file, or nil."
  [& paths]
  (first (filter #(.canExecute (io/file %)) paths)))

(def ^:private test-bin (program "/usr/bin/test" "/bin/test"))
(def ^:private env-bin (program "/usr/bin/env" "/bin/env"))
(def ^:private sleep-bin (program "/usr/bin/sleep" "/bin/sleep"))

(defn- base-config
  [key-file outputs]
  {:kajero/rechecks 1
   :actor "rechecker"
   :key key-file
   :outputs outputs
   :checks {"equals" {:description "two words are the same"
                      :argv [test-bin {:param "a"} "=" {:param "b"}]
                      :params {"a" {:re "[a-z]{1,16}"} "b" {:re "[a-z]{1,16}"}}
                      :interval-ms 3600000
                      :retry-ms 600000
                      :timeout-ms 10000}
            "environment" {:argv [env-bin]
                           :env {"ONLY" "this"}}
            "slow" {:argv [sleep-bin "10"]
                    :timeout-ms 200}
            "missing" {:argv ["/nonexistent/kajero-recheck-tool"]}}})

(defn- setup
  "A notebook whose actors file grants a writer and the re-check actor
   their own keys, and a scheduler context over it; nil without
   ssh-keygen or the programs."
  [& [{:keys [over now runner limiter]}]]
  (when (and test-bin env-bin sleep-bin)
    (when-let [writer-key (keys/key-file)]
      (let [checker-key (keys/key-file)
            dir (temp/temp-dir)
            actors (keys/write-actors! (str dir "/actors") [["writer" writer-key] ["rechecker" checker-key]])
            cfg (config/config (merge (base-config checker-key (str dir "/outputs")) over))
            nb (k/notebook {:path (str dir "/notes.db") :actors actors :rechecks cfg})
            ;; observations take the wall clock's time, so the
            ;; scheduler's starts there too
            clock (atom (or now (Instant/now)))]
        {:nb nb :cfg cfg :dir dir :clock clock
         :writer {:actor "writer" :key writer-key}
         :metrics (metrics/registry)
         :ctx (scheduler/context nb cfg {:now #(deref clock) :runner runner :limiter limiter
                                         :metrics nil})}))))

(defn- write!
  [{:keys [nb writer]} labels]
  (:entry (k/write! nb (assoc writer :title (str "claim " (random-uuid)) :labels (merge {"kind" "fact"} labels)))))

(defn- observations
  [nb id]
  (filter #(= :observation (:kind %)) (k/history nb id)))

(defmacro ^:private quietly
  "Runs body with the log lines collected instead of written; returns
   [result lines]."
  [& body]
  `(let [lines# (atom [])]
     (with-redefs [log/write-line! #(swap! lines# conj %)]
       [(do ~@body) @lines#])))

(deftest a-check-that-holds-records-held-signed-by-the-scheduler
  (when-let [{:keys [nb ctx dir] :as s} (setup)]
    (try
      (let [id (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})
            rev (:revision (k/entry nb id))
            [runs lines] (quietly (scheduler/tick! ctx))
            [o] (observations nb id)]
        (is (= [:held] (mapv :outcome runs)))
        (is (= "held" (:outcome o)))
        (is (= "rechecker" (:actor o)) "the scheduler's own actor")
        (is (= :verified (:signature o)) "signed with its own key")
        (is (= rev (:revision o)) "on the revision that named the check")
        (is (= 1 (get-in (k/entry nb id) [:standing :held])))
        (is (str/starts-with? (first (:evidence o)) "recheck:equals@sha256:"))
        (testing "the output digest names the kept output record"
          (let [d (subs (second (:evidence o)) (count "output:sha256:"))
                f (io/file dir "outputs" (str d ".edn"))]
            (is (.isFile f))
            (is (= d (digest/sha256-hex (slurp f))))
            (is (str/includes? (slurp f) (pr-str [test-bin "same" "=" "same"])))))
        (is (some #(str/includes? % "recheck equals on") lines) "the run is logged"))
      (finally (k/close! nb)))))

(deftest a-check-that-fails-records-failed-and-disputes-the-entry
  (when-let [{:keys [nb ctx] :as s} (setup)]
    (try
      (let [id (write! s {"recheck" "equals" "recheck.a" "one" "recheck.b" "two"})
            [runs] (quietly (scheduler/tick! ctx))
            [o] (observations nb id)]
        (is (= [:failed] (mapv :outcome runs)))
        (is (= "failed" (:outcome o)))
        (is (seq (:evidence o)) "a failed observation carries its evidence")
        (is (true? (get-in (k/entry nb id) [:standing :disputed?]))))
      (finally (k/close! nb)))))

(deftest a-recorded-check-is-not-due-again-until-its-interval-or-a-new-revision
  (when-let [{:keys [nb ctx clock writer] :as s} (setup)]
    (try
      (let [id (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})]
        (quietly (scheduler/tick! ctx))
        (is (empty? (first (quietly (scheduler/tick! ctx)))) "nothing is due right after a run")
        (swap! clock #(.plusSeconds ^Instant % 3601))
        (is (= [:held] (mapv :outcome (first (quietly (scheduler/tick! ctx))))) "due again after the interval")
        (let [cur (:revision (k/entry nb id))]
          (k/revise! nb id (assoc writer :base cur :labels {"kind" "fact" "recheck" "equals"
                                                            "recheck.a" "same" "recheck.b" "other"})))
        (is (= [:failed] (mapv :outcome (first (quietly (scheduler/tick! ctx))))) "a new revision is due at once"))
      (finally (k/close! nb)))))

(deftest a-check-runs-with-its-own-environment-only
  (when-let [{:keys [nb ctx dir] :as s} (setup)]
    (try
      (let [id (write! s {"recheck" "environment"})
            [[run]] (quietly (scheduler/tick! ctx))
            out (slurp (io/file dir "outputs" (str (subs (:digest run) (count "sha256:")) ".edn")))]
        (is (= :held (:outcome run)))
        (is (= 1 (count (observations nb id))))
        (is (str/includes? out "ONLY=this"))
        (is (not (str/includes? out "PATH=")) "nothing of the server's environment reaches the program")
        (is (not (str/includes? out "HOME="))))
      (finally (k/close! nb)))))

(deftest a-timeout-or-a-missing-tool-records-nothing
  (when-let [{:keys [nb ctx clock] :as s} (setup)]
    (try
      (let [slow (write! s {"recheck" "slow"})
            missing (write! s {"recheck" "missing"})
            [runs lines] (quietly (scheduler/tick! ctx))
            by-entry (into {} (map (juxt :entry identity)) runs)]
        (is (= {:outcome :inconclusive :reason :timed-out} (select-keys (by-entry slow) [:outcome :reason])))
        (is (= {:outcome :inconclusive :reason :not-launched} (select-keys (by-entry missing) [:outcome :reason])))
        (is (empty? (observations nb slow)) "never held, never failed")
        (is (empty? (observations nb missing)))
        (is (some #(str/includes? % "(timed-out)") lines))
        (testing "an inconclusive run is retried after the retry time, not before"
          (is (empty? (first (quietly (scheduler/tick! ctx)))))
          (swap! clock #(.plusMillis ^Instant % 3600000))
          (is (= 2 (count (first (quietly (scheduler/tick! ctx))))))))
      (finally (k/close! nb)))))

(deftest a-crash-records-nothing
  (let [runner (fake/runner [[(constantly true) {:exit 139 :err "Segmentation fault"}]])]
    (when-let [{:keys [nb ctx] :as s} (setup {:runner runner})]
      (try
        (let [id (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})
              [[run]] (quietly (scheduler/tick! ctx))]
          (is (= :inconclusive (:outcome run)))
          (is (= :unexpected-exit (:reason run)))
          (is (empty? (observations nb id))))
        (finally (k/close! nb))))))

(deftest an-unsigned-revision-starts-nothing
  (when-let [{:keys [nb ctx]} (setup)]
    (try
      (let [id (:entry (k/write! nb {:actor "anonymous" :title "unsigned claim"
                                     :labels {"kind" "fact" "recheck" "equals" "recheck.a" "x" "recheck.b" "x"}}))
            [runs lines] (quietly (scheduler/tick! ctx))]
        (is (empty? runs))
        (is (empty? (observations nb id)))
        (is (some #(str/includes? % "cannot run (unsigned)") lines))
        (is (= 1 (count lines)))
        (is (empty? (second (quietly (scheduler/tick! ctx))))
            "a broken label is logged once per revision, not every tick"))
      (finally (k/close! nb)))))

(deftest a-forged-observation-does-not-hold-a-check-off
  (when-let [{:keys [nb ctx] :as s} (setup)]
    (try
      (let [id (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})]
        ;; an unsigned observation naming the scheduler's actor
        (k/observe! nb id {:actor "rechecker" :outcome "held" :evidence ["forged"]})
        (is (= [:held] (mapv :outcome (first (quietly (scheduler/tick! ctx))))) "still due"))
      (finally (k/close! nb)))))

(deftest a-value-that-breaks-its-rule-runs-nothing
  (let [runner (fake/runner [])]
    (when-let [{:keys [nb ctx] :as s} (setup {:runner runner})]
      (try
        (doseq [v ["-rf" "a b" "x;rm" "UPPER"]]
          (write! s {"recheck" "equals" "recheck.a" v "recheck.b" "x"}))
        (write! s {"recheck" "equals" "recheck.a" "x" "recheck.b" "x" "recheck.cmd" "id"})
        (let [[runs lines] (quietly (scheduler/tick! ctx))]
          (is (empty? runs))
          (is (empty? (fake/calls runner)) "no program started")
          (is (= 5 (count (filter #(str/includes? % "(bad-params)") lines)))))
        (finally (k/close! nb))))))

(deftest the-scheduler-is-rate-limited-like-any-actor
  (let [lim (limits/limiter {:mcp-writes {:per-second 0.001 :burst 1}})]
    (when-let [{:keys [nb ctx] :as s} (setup {:limiter lim})]
      (try
        (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})
        (write! s {"recheck" "equals" "recheck.a" "one" "recheck.b" "two"})
        (let [[runs lines] (quietly (scheduler/tick! ctx))]
          (is (= 1 (count runs)) "one token, one run")
          (is (some #(str/includes? % "write budget of rechecker is spent") lines))
          (is (nil? (limits/take! lim :mcp-writes "someone-else")) "the budget is per actor"))
        (finally (k/close! nb))))))

(deftest max-per-tick-bounds-a-tick
  (when-let [{:keys [nb ctx] :as s} (setup {:over {:max-per-tick 2}})]
    (try
      (dotimes [_ 3] (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"}))
      (is (= 2 (count (first (quietly (scheduler/tick! ctx))))))
      (is (= 1 (count (first (quietly (scheduler/tick! ctx))))) "the rest waits for the next tick")
      (finally (k/close! nb)))))

(deftest only-runs-the-entries-named
  (when-let [{:keys [nb ctx] :as s} (setup)]
    (try
      (let [a (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})]
        (write! s {"recheck" "equals" "recheck.a" "one" "recheck.b" "two"})
        (is (= [a] (mapv :entry (first (quietly (scheduler/tick! ctx #{a})))))))
      (finally (k/close! nb)))))

(deftest runs-are-counted-in-the-metrics
  (when-let [{:keys [nb cfg] :as s} (setup)]
    (try
      (let [reg (metrics/registry)
            ctx (scheduler/context nb cfg {:metrics reg})]
        (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})
        (write! s {"recheck" "missing"})
        (quietly (scheduler/tick! ctx))
        (let [text (metrics/text reg)]
          (is (str/includes? text "kajero_rechecks_total{check=\"equals\",outcome=\"held\"} 1"))
          (is (str/includes? text "kajero_rechecks_total{check=\"missing\",outcome=\"inconclusive\"} 1"))))
      (finally (k/close! nb)))))

(deftest the-scheduler-needs-a-key-the-actors-file-grants-to-its-own-actor
  (when-let [{:keys [nb cfg]} (setup)]
    (try
      (is (nil? (scheduler/check-actor! nb cfg ["writer"])))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not grant"
                            (scheduler/check-actor! nb (assoc cfg :key (keys/key-file)) [])))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not grant"
                            (scheduler/check-actor! nb (assoc cfg :actor "writer2") [])))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"actor of its own"
                            (scheduler/check-actor! nb cfg ["rechecker"])))
      (finally (k/close! nb)))))

(deftest writes-warn-about-a-check-that-would-not-run
  (when-let [{:keys [nb writer]} (setup)]
    (try
      (let [w (k/write! nb (assoc writer :title "a" :labels {"kind" "fact" "recheck" "equals" "recheck.a" "x"}))]
        (is (some #(str/includes? % "recheck: check equals needs parameter b") (:warnings w)))
        (is (not-any? #(str/includes? % "new label key recheck.a") (:warnings w))
            "a parameter label is no new label key"))
      (let [w (k/write! nb (assoc writer :title "b" :labels {"kind" "fact" "recheck" "equals"
                                                             "recheck.a" "x" "recheck.b" "y"}))]
        (is (not-any? #(str/starts-with? % "recheck:") (:warnings w))))
      (finally (k/close! nb)))))

(deftest the-mcp-tool-lists-the-checks
  (when-let [{:keys [nb]} (setup)]
    (try
      (let [listing (mcp/call-tool nb {:actor "agent"} "kajero_rechecks" {})]
        (is (true? (:enabled listing)))
        (is (false? (:scheduled listing)) "this notebook runs no scheduler")
        (is (= #{"equals" "environment" "slow" "missing"} (set (map :id (:checks listing)))))
        (is (not (str/includes? (pr-str listing) test-bin)) "no argv"))
      (is (contains? mcp/read-only-tools "kajero_rechecks"))
      (finally (k/close! nb)))))

(deftest the-mcp-tool-says-when-the-process-schedules-the-checks
  (when-let [{:keys [nb cfg dir]} (setup)]
    (let [scheduled (k/notebook {:path (str dir "/scheduled.db") :rechecks cfg :rechecks-scheduled? true})
          unconfigured (k/notebook {:path (str dir "/unconfigured.db") :rechecks-scheduled? true})]
      (try
        (is (true? (:scheduled (mcp/call-tool scheduled {:actor "agent"} "kajero_rechecks" {}))))
        (is (false? (:scheduled (mcp/call-tool unconfigured {:actor "agent"} "kajero_rechecks" {})))
            "nothing is scheduled without re-checks")
        (finally (k/close! scheduled) (k/close! unconfigured) (k/close! nb))))))

(deftest the-listing-of-a-notebook-without-rechecks-says-so
  (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db")})]
    (try
      (is (= {:enabled false :scheduled false :actor nil :checks []}
             (mcp/call-tool nb {:actor "agent"} "kajero_rechecks" {})))
      (finally (k/close! nb)))))

(deftest a-tick-that-throws-does-not-stop-the-schedule
  (let [calls (atom 0)
        done (promise)]
    (with-redefs [scheduler/tick! (fn [_] (when (= 2 (swap! calls inc)) (deliver done true))
                                    (throw (ex-info "boom" {})))
                  log/write-line! (fn [_])]
      (let [stop (scheduler/start! {:cfg {:tick-ms 10}})]
        (try
          (is (true? (deref done 5000 false)))
          (finally (stop)))))))

(deftest a-tick-that-throws-an-error-does-not-stop-the-schedule
  (let [calls (atom 0)
        done (promise)]
    (with-redefs [scheduler/tick! (fn [_] (when (= 2 (swap! calls inc)) (deliver done true))
                                    (throw (AssertionError. "x")))
                  log/write-line! (fn [_])]
      (let [stop (scheduler/start! {:cfg {:tick-ms 10}})]
        (try
          (is (true? (deref done 5000 false)))
          (finally (stop)))))))

(deftest recheck-evidence-passes-the-secret-check
  ;; the observation's evidence is digests and counts, never output
  (is (= ["recheck:equals@sha256:00" "output:sha256:11" "exit 0 after 1 ms; stdout 0 characters, stderr 0 characters"]
         (recheck/evidence {:id "equals" :digest "sha256:00"} {:exit 0 :out "" :err ""} {:outcome :held} "sha256:11" 1))))

(deftest a-busy-round-runs-nothing-and-throws-nothing
  (when-let [{:keys [nb cfg] :as s} (setup)]
    (write! s {"recheck" "equals" "recheck.a" "same" "recheck.b" "same"})
    (let [budget (scans/budget {:permits 1 :wait-ms 0})
          ctx (scheduler/context (assoc nb :scans budget) cfg {:metrics nil})]
      (.acquire ^Semaphore (:semaphore budget))
      (let [[runs lines] (quietly (scheduler/tick! ctx))]
        (is (= [] runs))
        (is (some #(str/includes? % "no scan permit is free") lines)))
      (.release ^Semaphore (:semaphore budget))
      (is (= 1 (count (first (quietly (scheduler/tick! ctx))))) "the next round runs what is due"))))

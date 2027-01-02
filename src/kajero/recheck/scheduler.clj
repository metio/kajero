;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.recheck.scheduler
  "Runs the re-checks entries name (see kajero.recheck) and records what
   they found as ordinary observations.

   The scheduler is an actor of its own: the configuration names its
   actor and private key, and it refuses to start unless the notebook's
   actors file grants that key to that actor, exactly as a per-agent MCP
   token is checked (kajero.tokens/key-granted?). Every observation it
   records is signed with that key and goes through kajero.core/observe!
   like any other, so the notebook's own rules (signing, evidence, secret
   refusal) apply to it. It takes one token of the :mcp-writes budget of
   kajero.limits for its actor before each run, from the same limiter the
   server's agents draw on, and ends a tick early when the budget is
   spent.

   Each tick asks kajero.recheck/due what is due, runs at most
   :max-per-tick checks one after another, each through briko.process
   (an argv, never a shell; the check's own environment and nothing of
   the server's; stdin closed; a deadline; bounded output), judges the
   result and records `held` or `failed` on the revision it ran against.
   A run that is inconclusive - a timeout, a missing tool, a crash, an
   exit the check does not name - records nothing in the notebook; the
   scheduler remembers it in memory and tries again after the check's
   :retry-ms. Every run is logged and counted in
   kajero_rechecks_total{check,outcome}.

   With :outputs, the output record of every run (see
   kajero.recheck/output-record) is kept owner-only in that directory
   under its digest, so the digest an observation names can be checked
   against the bytes it was taken over."
  (:require [briko.fs :as bfs]
            [briko.process :as process]
            [clojure.string :as str]
            [kajero.core :as k]
            [kajero.limits :as limits]
            [kajero.log :as log]
            [kajero.metrics :as metrics]
            [kajero.recheck :as recheck]
            [kajero.scans :as scans]
            [kajero.signature :as signature]
            [kajero.tokens :as tokens]
            [kajero.verify :as verify])
  (:import (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.time Instant)
           (java.util.concurrent Executors ScheduledExecutorService ThreadFactory TimeUnit)))

(set! *warn-on-reflection* true)

(defn- refuse!
  [message]
  (throw (ex-info message {:reason :kajero/bad-recheck-config})))

(defn check-actor!
  "Refuses unless the actors file of notebook `nb` grants the key of
   `cfg` to its actor, and unless that actor is none of `others` (the
   actors the server writes as for people and agents), so a re-check's
   result can always be told apart from what anybody else recorded."
  [nb {:keys [actor key]} others]
  (when (contains? (set (remove nil? others)) actor)
    (refuse! (str "the re-check actor " actor " is also an actor the server writes as for people or agents;"
                  " give the scheduler an actor of its own")))
  (signature/refuse-composite-key! key ":key of the re-check configuration")
  (when-not (tokens/key-granted? (verify/registry (:verifier nb)) actor key)
    (refuse! (str "the actors file does not grant the re-check key to " actor
                  "; add its public key to KAJERO_ACTORS with namespaces=\"kajero\""))))

(defn context
  "What a tick needs: the notebook, the prepared configuration, the
   limiter and metrics registry it shares with the server (either may be
   nil), the briko.process runner (nil runs programs on this host), a
   clock function returning the current Instant, and its memory of runs."
  [nb cfg {:keys [limiter metrics runner now]}]
  (when-let [dir (:outputs cfg)]
    (bfs/ensure-private-directory! dir))
  {:nb nb
   :cfg cfg
   :limiter limiter
   :metrics metrics
   :runner runner
   :now (or now #(Instant/now))
   :attempts (atom {})
   :reported (atom #{})})

(defn- private-temp-dir
  ^String []
  ;; on POSIX the JDK creates temporary directories rwx------
  (str (Files/createTempDirectory "kajero-recheck" (make-array FileAttribute 0))))

(defn- run-program
  "The result of running the due item's argv as its check says."
  [{:keys [runner]} {:keys [check argv]}]
  (let [scratch (when-not (:dir check) (private-temp-dir))]
    (try
      (process/run argv {:env (:env check)
                         :dir (or (:dir check) scratch)
                         :timeout-ms (:timeout-ms check)
                         :max-out-bytes (:max-output-bytes check)
                         :max-err-bytes (min 65536 (long (:max-output-bytes check)))
                         :stop-grace-ms 1000
                         :runner runner})
      (catch InterruptedException e (throw e))
      (catch Exception e
        {:error (or (ex-message e) (str (class e)))})
      (finally
        (when scratch
          (try (bfs/delete-tree! scratch) (catch Exception _ nil)))))))

(defn- keep-output!
  [cfg record record-digest]
  (when-let [dir (:outputs cfg)]
    (try (bfs/atomic-write! (str dir "/" (subs record-digest (count "sha256:")) ".edn") record {:private? true})
         (catch Exception e
           (log/message! "warning" "re-check output could not be kept:" (ex-message e))))))

(defn- event
  [{:keys [entry revision check]} outcome reason ms extra]
  (merge {:event "recheck" :level (if (#{:held :failed} outcome) "info" "warning")
          :msg (str/join " " (cond-> ["recheck" (:id check) "on" entry (name outcome)]
                               reason (conj (str "(" (name reason) ")"))
                               true (conj (str ms "ms"))))
          :check (:id check) :entry entry :revision revision :outcome (name outcome) :ms ms}
         (when reason {:reason (name reason)})
         extra))

(defn run-one!
  "Runs one due item and records what it found: {:entry :revision :check
   :outcome :reason :observation :digest}, :observation the hash of the
   recorded observation for held or failed. An observation the notebook
   refuses is logged and reported as :outcome :refused."
  [{:keys [nb cfg metrics attempts now] :as ctx} {:keys [entry revision check argv] :as item}]
  (let [started (System/nanoTime)
        result (run-program ctx item)
        ms (quot (- (System/nanoTime) started) 1000000)
        judgement (if (:error result)
                    {:outcome :inconclusive :reason :error}
                    (recheck/judge check result))
        record (recheck/output-record argv result)
        record-digest (recheck/output-digest record)
        obs (recheck/observation item result judgement record-digest ms)
        _ (keep-output! cfg record record-digest)
        recorded (when obs
                   (try {:observation (:observation (k/observe! nb entry (assoc obs :actor (:actor cfg) :key (:key cfg))))}
                        (catch clojure.lang.ExceptionInfo e
                          {:refused (or (some-> (:reason (ex-data e)) name) "refused") :message (ex-message e)})))
        outcome (if (:refused recorded) :refused (:outcome judgement))]
    (swap! attempts assoc [entry revision] {:at (now) :inconclusive? (contains? #{:inconclusive :refused} outcome)})
    (metrics/inc! metrics "kajero_rechecks_total" {:check (:id check) :outcome outcome})
    (log/emit! (event item outcome (or (:reason judgement) (some-> (:refused recorded) keyword)) ms
                      (cond-> {:digest record-digest}
                        (:message recorded) (assoc :message (:message recorded)))))
    (cond-> {:entry entry :revision revision :check (:id check) :outcome outcome :digest record-digest}
      (:reason judgement) (assoc :reason (:reason judgement))
      (:observation recorded) (assoc :observation (:observation recorded))
      (:message recorded) (assoc :message (:message recorded)))))

(defn- report-skipped!
  "Logs each candidate that names a re-check which cannot run, once per
   revision and reason, so a broken label is visible without filling the
   log every tick."
  [{:keys [reported]} skipped]
  (doseq [{:keys [entry revision reason message]} skipped
          :let [k [entry revision reason]]
          :when (not (contains? @reported k))]
    (swap! reported conj k)
    (log/emit! {:event "recheck-skipped" :level "warning"
                :msg (str "recheck on " entry " cannot run (" (name reason) "): " message)
                :entry entry :revision revision :reason (name reason)})))

(defn plan
  "What a tick would run now and what it would skip, without running:
   kajero.recheck/due over `candidates`, the notebook's own unless given."
  ([{:keys [nb cfg] :as ctx}] (plan ctx (k/recheck-candidates nb (:actor cfg))))
  ([{:keys [cfg attempts now]} candidates]
   (recheck/due {:cfg cfg :now (now) :attempts @attempts} candidates)))

(defn- busy-or-candidates
  "The re-check candidates of `nb`, or nil when no scan permit is free;
   a busy round is logged and the next tick runs as planned."
  [nb cfg]
  (try (k/recheck-candidates nb (:actor cfg))
       (catch clojure.lang.ExceptionInfo e
         (if (scans/busy? e)
           (do (log/emit! {:event "recheck-busy" :level "info"
                           :msg "recheck: no scan permit is free; the due re-checks wait for the next tick"})
               nil)
           (throw e)))))

(declare tick-over!)

(defn tick!
  "One round: runs what is due, at most :max-per-tick, and returns the
   result of each run. Ends early when the actor's :mcp-writes budget is
   spent; what is left stays due for the next tick. With `only`, a set
   of entry ids, runs only those."
  ([ctx] (tick! ctx nil))
  ([{:keys [nb cfg] :as ctx} only]
   (if-let [candidates (busy-or-candidates nb cfg)]
     (tick-over! ctx only candidates)
     [])))

(defn- tick-over!
  [{:keys [cfg limiter metrics attempts] :as ctx} only candidates]
  (let [named (into #{} (map (juxt :entry :revision)) candidates)
        {:keys [due skipped]} (plan ctx candidates)
        due (cond->> due only (filter #(contains? only (:entry %))))]
    (report-skipped! ctx skipped)
     ;; runs of revisions no entry names any more are forgotten, so the
     ;; memory stays bounded by what the notebook names
    (swap! attempts select-keys named)
    (loop [[item & more] (take (:max-per-tick cfg) due) done []]
      (if (nil? item)
        done
        (if-let [denied (limits/take! limiter :mcp-writes (:actor cfg))]
          (do (metrics/inc! metrics "kajero_rate_limited_total" {:limit :mcp-writes :actor (:actor cfg)})
              (log/emit! {:event "recheck-rate-limited" :level "warning"
                          :msg (str "recheck: the write budget of " (:actor cfg) " is spent; "
                                    (inc (count more)) " re-checks wait for the next tick")
                          :actor (:actor cfg) :retry-after-ms (:retry-after-ms denied)})
              done)
          (recur more (conj done (run-one! ctx item))))))))

(defn- daemon-factory
  ^ThreadFactory []
  (reify ThreadFactory
    (newThread [_ r]
      (doto (Thread. ^Runnable r "kajero-recheck")
        (.setDaemon true)))))

(defn start!
  "Runs tick! every :tick-ms of the configuration on one daemon thread,
   the first a tick after the start, and returns a function that stops
   it. A tick that throws is logged and the next one runs as planned."
  [ctx]
  (let [^ScheduledExecutorService ex (Executors/newSingleThreadScheduledExecutor (daemon-factory))
        period (long (get-in ctx [:cfg :tick-ms]))]
    (.scheduleWithFixedDelay ex
                             ^Runnable (fn []
                                         (try (tick! ctx)
                                              ;; any Throwable would cancel every later tick
                                              #_{:splint/disable [lint/catch-throwable]}
                                              (catch Throwable e
                                                (log/message! "warning" "re-check tick failed:" (or (ex-message e) (.getName (class e)))))))
                             period period TimeUnit/MILLISECONDS)
    (fn [] (.shutdownNow ex))))

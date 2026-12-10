;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.ops
  "What the server offers operators: /healthz, /readyz and /metrics, the
   route names the metrics and logs use, and the gauges of a notebook.

   /healthz answers 200 while the process serves at all. /readyz runs
   every readiness check and answers 200 when all hold, else 503, naming
   each check and whether it held, never why: a reason can carry a path
   or an error text, and the endpoints need no token. /metrics is served
   only with KAJERO_METRICS_TOKEN_FILE, to a request carrying that token
   as its bearer token: the metrics name the actors that use the server
   and how much, which is nobody's business but the operator's. Its token
   grants nothing else, and no MCP token reads the metrics."
  (:require [briko.digest :as digest]
            [briko.loopback :as loopback]
            [clojure.string :as str]
            [kajero.index :as index]
            [kajero.merkle :as merkle]
            [kajero.metrics :as metrics]
            [kajero.store :as store]))

(set! *warn-on-reflection* true)

(def operator-paths
  "The paths of the operator endpoints, which are never rate limited and
   are served whichever surfaces the server offers."
  #{"/healthz" "/readyz" "/metrics"})

(defn route
  "The name of the route `path` belongs to, from a fixed set, so a metric
   or log field never carries an entry id, a page name or a query."
  [path]
  (let [p (str path)]
    (cond
      (= "/mcp" p) "mcp"
      (= "/healthz" p) "healthz"
      (= "/readyz" p) "readyz"
      (= "/metrics" p) "metrics"
      (= "/" p) "home"
      (str/starts-with? p "/auth/") "auth"
      (str/ends-with? p ".edn") "edn"
      (= "/view" p) "view"
      (= "/labels" p) "labels"
      (= "/new" p) "new"
      (str/starts-with? p "/e/") "entry"
      (str/starts-with? p "/p/") "page"
      :else "other")))

(defn- plain
  [status body & [headers]]
  {:status status
   :headers (merge {"Content-Type" "text/plain; charset=utf-8" "Cache-Control" "no-store"} headers)
   :body body})

(def ^:private only-get
  (plain 405 "only GET\n" {"Allow" "GET, HEAD"}))

(defn- get? [method] (contains? #{"GET" "HEAD"} method))

(defn healthz
  "The liveness answer: 200 for a GET."
  [{:keys [method]}]
  (if (get? method) (plain 200 "ok\n") only-get))

(defn readiness
  "The verdict of every check in `checks` (name -> a function that throws
   or returns false when the check fails), in order: [[name held?] ...]."
  [checks]
  (mapv (fn [[check-name f]]
          [check-name (try (not (false? (f)))
                           (catch Exception _ false))])
        checks))

(defn readyz
  "The readiness answer for `checks` (see `readiness`): 200 when every
   check holds, else 503, with one line per check, `<name> ok` or
   `<name> failed`."
  [checks {:keys [method]}]
  (if (get? method)
    (let [verdicts (readiness checks)]
      (plain (if (every? second verdicts) 200 503)
             (str/join (map (fn [[n ok?]] (str n (if ok? " ok" " failed") "\n")) verdicts))))
    only-get))

(defn notebook-checks
  "The readiness checks of the notebook `nb`: its store answers, which
   reads what other processes appended since the last refresh."
  [nb]
  [["notebook" #(some? (store/entries (:store nb)))]])

(defn gauges
  "The gauges of the notebook `nb`, read once per scrape: entries, the
   records of its checkpoint tree once it is complete, whether its
   warm-up finished, heap in use and the start time of the process."
  [nb started-ms]
  (fn []
    (let [s (:store nb)
          tree (index/tree s)
          ck (some-> (:checkpoints nb) deref)
          rt (Runtime/getRuntime)]
      {"kajero_entries" (count (store/entries s))
       "kajero_records" (when (and tree (:ready? tree)) (merkle/size (:merkle tree)))
       "kajero_warm_up_ready" (if (or (nil? (:config ck)) (= :ready (:phase ck))) 1 0)
       "kajero_jvm_heap_used_bytes" (- (.totalMemory rt) (.freeMemory rt))
       "kajero_process_start_time_seconds" (/ (double started-ms) 1000.0)})))

(defn process-gauges
  "The gauges of a server of several notebooks for its own registry, read
   once per scrape: heap in use and the start time of the process. Each
   notebook's registry has the gauges of its notebook (see `gauges`)."
  [started-ms]
  (fn []
    (let [rt (Runtime/getRuntime)]
      {"kajero_jvm_heap_used_bytes" (- (.totalMemory rt) (.freeMemory rt))
       "kajero_process_start_time_seconds" (/ (double started-ms) 1000.0)})))

(defn metrics-token
  "The token of KAJERO_METRICS_TOKEN_FILE in the environment `env`, read
   by briko.loopback/read-token-file, which refuses a file its group or
   others can reach and a token shorter than 32 characters; nil when the
   variable is not set, which leaves /metrics unserved."
  [env]
  (some-> (env "KAJERO_METRICS_TOKEN_FILE") loopback/read-token-file))

(defn- bearer
  [authorization]
  (when (string? authorization)
    (second (re-matches #"(?i)Bearer ([!-~]+)" authorization))))

(defn metrics-response
  "The answer of /metrics in `reg` for the token `token`: 404 when there
   is no token (the endpoint is not served), 401 for a request without
   that bearer token, compared in constant time, and the text format
   otherwise. A refused request is counted, never logged with its
   header."
  [reg token {:keys [method headers]}]
  (cond
    (nil? token) nil
    (not (get? method)) only-get
    (let [presented (bearer (get headers "authorization"))]
      (not (and presented (digest/constant-time= presented token))))
    (do (metrics/inc! reg "kajero_metrics_refusals_total")
        (:bearer loopback/refusals))
    :else (plain 200 (metrics/text reg) {"Content-Type" metrics/content-type})))

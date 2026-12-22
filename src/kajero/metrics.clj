;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.metrics
  "Counters, histograms and gauges, written in the Prometheus text
   exposition format 0.0.4: a few dozen lines instead of a client library,
   with nothing to configure for the native image.

   A registry is a value the server creates and hands to what records
   into it, never a process-wide one, so two servers in one process, or a
   test, never share counts. Every metric is declared in `metrics` with
   its type, help and label names; recording a metric or a label the
   declaration does not name is refused, so nothing reaches the output
   that was not written down here first.

   A label value is what the server chose: a route name, a tool of the
   tool list, a refusal reason, a status code, or an actor a bearer token
   maps to. None is ever taken from a request, and no metric holds an
   entry's title or content, a selector, a path with an entry id, or a
   token. `label-value` keeps each value to at most 64 characters of
   [A-Za-z0-9_.:@-] and writes `other` instead of anything else, so even
   a mistake cannot write free text into the output."
  (:require [clojure.math :as math]
            [clojure.string :as str]))

(set! *warn-on-reflection* true)

(def duration-buckets
  "The upper bounds of the latency histograms, in seconds."
  [0.005 0.01 0.025 0.05 0.1 0.25 0.5 1.0 2.5 5.0 10.0 30.0])

(def metrics
  "Every metric a registry records, by name."
  {"kajero_http_requests_total"
   {:type :counter :labels [:route :status]
    :help "HTTP requests answered, by route and status code."}
   "kajero_http_request_duration_seconds"
   {:type :histogram :labels [:route] :buckets duration-buckets
    :help "Time from receiving an HTTP request to answering it, by route."}
   "kajero_mcp_requests_total"
   {:type :counter :labels [:actor :auth]
    :help "Authenticated requests on /mcp, by the actor the credential maps to and how it authenticated (token, legacy or svid), rate limited ones included."}
   "kajero_mcp_tool_calls_total"
   {:type :counter :labels [:tool :outcome]
    :help "Tool calls, by tool and outcome: ok, or the reason of the refusal (secret, stale-base, rate-limited, unknown-parameter and so on)."}
   "kajero_mcp_tool_call_duration_seconds"
   {:type :histogram :labels [:tool] :buckets duration-buckets
    :help "Time a tool call took, by tool."}
   "kajero_auth_refusals_total"
   {:type :counter :labels [:reason]
    :help "Requests on /mcp refused before reaching MCP, by reason: origin, no-token, unknown, revoked, key-not-granted, store-unreadable, svid-only, bundle-unreadable and the svid- reasons of an SVID (svid-malformed, svid-refused, svid-unknown-key, svid-bad-signature, svid-audience, svid-time, svid-issuer, svid-subject, svid-unmapped)."}
   "kajero_logins_total"
   {:type :counter :labels [:outcome]
    :help "Logins to the pages through OIDC, by outcome: ok, or the reason of the refusal (unknown-state, unknown-subject, bad-nonce, expired and so on)."}
   "kajero_rate_limited_total"
   {:type :counter :labels [:limit :actor]
    :help "Requests refused by a rate limit, by limit (mcp-requests, mcp-writes, pages) and actor; a page request without a session has no actor."}
   "kajero_rechecks_total"
   {:type :counter :labels [:check :outcome]
    :help "Re-checks run, by check and outcome: held and failed record an observation; inconclusive and refused record none."}
   "kajero_metrics_refusals_total"
   {:type :counter :labels []
    :help "Requests for /metrics refused for a missing or wrong bearer token."}
   "kajero_entries"
   {:type :gauge :labels []
    :help "Entries in the notebook, retired ones included."}
   "kajero_records"
   {:type :gauge :labels []
    :help "Records in the notebook's checkpoint tree; absent while it warms up or without checkpoints."}
   "kajero_warm_up_ready"
   {:type :gauge :labels []
    :help "1 once the checkpoint warm-up has finished or the notebook keeps no checkpoints, else 0."}
   "kajero_jvm_heap_used_bytes"
   {:type :gauge :labels []
    :help "Heap in use."}
   "kajero_process_start_time_seconds"
   {:type :gauge :labels []
    :help "Start time of the process since the epoch, in seconds."}})

(defn registry
  "An empty registry. `gauges` is a function returning the current value
   of every gauge, {name value}, called once per scrape; a gauge it leaves
   out or answers nil for is not written."
  ([] (registry (constantly {})))
  ([gauges]
   {:series (atom {}) :gauges gauges}))

(def ^:private label-pattern #"[A-Za-z0-9_.:@-]{1,64}")

(defn label-value
  "`v` as a label value: its name or text when that is 1 to 64 characters
   of [A-Za-z0-9_.:@-], else `other`."
  [v]
  (let [s (cond (keyword? v) (name v) (nil? v) "" :else (str v))]
    (cond
      (= "" s) ""
      (re-matches label-pattern s) s
      :else "other")))

(defn- series-key
  [metric-name labels]
  (let [{declared :labels :as m} (get metrics metric-name)]
    (when-not m
      (throw (ex-info (str "no metric " metric-name) {:reason :kajero/unknown-metric})))
    (when-not (= (set declared) (set (keys labels)))
      (throw (ex-info (str metric-name " takes the labels " declared ", not " (vec (keys labels)))
                      {:reason :kajero/unknown-metric})))
    [metric-name (mapv #(label-value (get labels %)) declared)]))

(defn inc!
  "Adds 1 to the counter `metric-name` with `labels` in `reg`; a nil
   `reg` records nothing."
  ([reg metric-name] (inc! reg metric-name {}))
  ([reg metric-name labels]
   (when reg
     (swap! (:series reg) update (series-key metric-name labels) (fnil inc 0)))
   nil))

(defn observe!
  "Records `value` in the histogram `metric-name` with `labels` in `reg`."
  [reg metric-name labels value]
  (when reg
    (let [k (series-key metric-name labels)
          bounds (:buckets (get metrics metric-name))
          v (double value)]
      (swap! (:series reg) update k
             (fn [h]
               (let [{:keys [counts] :as h} (or h {:counts (vec (repeat (count bounds) 0)) :sum 0.0 :count 0})]
                 (assoc h
                        :counts (mapv (fn [n bound] (if (<= v (double bound)) (inc (long n)) n)) counts bounds)
                        :sum (+ (double (:sum h)) v)
                        :count (inc (long (:count h)))))))))
  nil)

(defn time!
  "Calls `f`, records the seconds it took in the histogram `metric-name`
   with `labels`, and returns what it returned, also when it throws."
  [reg metric-name labels f]
  (let [started (System/nanoTime)]
    (try (f)
         (finally (observe! reg metric-name labels (/ (double (- (System/nanoTime) started)) 1e9))))))

;; ------------------------------------------------------------ the text format

(defn- escape-label
  "A label value escaped for the text format: backslash, double quote
   and line feed."
  [s]
  (-> (str s) (str/replace "\\" "\\\\") (str/replace "\"" "\\\"") (str/replace "\n" "\\n")))

(defn- escape-help
  [s]
  (-> (str s) (str/replace "\\" "\\\\") (str/replace "\n" "\\n")))

(defn- number-text
  [v]
  (let [d (double v)]
    (cond
      (Double/isNaN d) "NaN"
      (Double/isInfinite d) (if (pos? d) "+Inf" "-Inf")
      (and (== d (math/rint d)) (< (abs d) 1e15)) (str (long d))
      :else (str d))))

(defn- label-text
  [pairs]
  (if (empty? pairs)
    ""
    (str "{" (str/join "," (map (fn [[k v]] (str (name k) "=\"" (escape-label v) "\"")) pairs)) "}")))

(defn- sample-lines
  [metric-name {:keys [type labels buckets]} values series]
  (case type
    :counter (for [[vs n] (sort-by key series)]
               (str metric-name (label-text (map vector labels vs)) " " (number-text n)))
    :gauge (when (some? values) [(str metric-name " " (number-text values))])
    :histogram (mapcat (fn [[vs {:keys [counts sum count]}]]
                         (let [pairs (map vector labels vs)]
                           (concat
                            (map (fn [bound n]
                                   (str metric-name "_bucket" (label-text (concat pairs [[:le (number-text bound)]])) " " n))
                                 buckets counts)
                            [(str metric-name "_bucket" (label-text (concat pairs [[:le "+Inf"]])) " " count)
                             (str metric-name "_sum" (label-text pairs) " " (number-text sum))
                             (str metric-name "_count" (label-text pairs) " " count)])))
                       (sort-by key series))))

(defn text
  "Every metric of `reg` in the Prometheus text format 0.0.4, each with
   its HELP and TYPE lines, sorted by name; a counter or histogram with no
   series yet and a gauge without a value write their HELP and TYPE only."
  [reg]
  (let [by-metric (group-by ffirst @(:series reg))
        gauges ((:gauges reg))]
    (str/join
     (for [[metric-name m] (sort-by key metrics)
           :let [series (into {} (map (fn [[[_ vs] v]] [vs v])) (get by-metric metric-name))
                 lines (sample-lines metric-name m (get gauges metric-name) series)]]
       (str "# HELP " metric-name " " (escape-help (:help m)) "\n"
            "# TYPE " metric-name " " (name (:type m)) "\n"
            (str/join (map #(str % "\n") lines)))))))

(def content-type
  "The Content-Type of `text`."
  "text/plain; version=0.0.4; charset=utf-8")

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.metrics-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [kajero.metrics :as metrics]))

;; A reader of the text format 0.0.4, strict enough to fail anything a
;; Prometheus server would refuse: comment lines are HELP or TYPE of a
;; declared metric, every sample names a metric whose TYPE came first,
;; label values are quoted with only \\, \" and \n escaped, and values are
;; Go floats.

(def ^:private metric-name #"[a-zA-Z_:][a-zA-Z0-9_:]*")
(def ^:private sample-line
  #"([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:[a-zA-Z_][a-zA-Z0-9_]*=\"(?:[^\"\\\n]|\\[\\\"n])*\"(?:,[a-zA-Z_][a-zA-Z0-9_]*=\"(?:[^\"\\\n]|\\[\\\"n])*\")*)?\})? ([-+]?(?:[0-9]+(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?|Inf|NaN))")

(defn parse
  "The samples of `text` as [[name labels-text value] ...]; throws on any
   line the format does not allow."
  [text]
  (when-not (str/ends-with? text "\n")
    (throw (ex-info "the text must end with a line feed" {})))
  (loop [[line & more] (str/split-lines text) typed {} samples []]
    (cond
      (nil? line) samples
      (str/starts-with? line "# HELP ")
      (let [[_ n] (re-matches #"# HELP (\S+) .*" line)]
        (when-not (and n (re-matches metric-name n)) (throw (ex-info (str "bad HELP: " line) {})))
        (recur more typed samples))
      (str/starts-with? line "# TYPE ")
      (let [[_ n t] (re-matches #"# TYPE (\S+) (counter|gauge|histogram|summary|untyped)" line)]
        (when-not n (throw (ex-info (str "bad TYPE: " line) {})))
        (when (contains? typed n) (throw (ex-info (str "TYPE twice: " n) {})))
        (recur more (assoc typed n t) samples))
      :else
      (let [[_ n labels v] (or (re-matches sample-line line) (throw (ex-info (str "bad sample: " line) {})))
            base (str/replace n #"_(bucket|sum|count)$" "")]
        (when-not (or (typed n) (= "histogram" (typed base)))
          (throw (ex-info (str "sample before its TYPE: " line) {})))
        (recur more typed (conj samples [n labels (Double/parseDouble (str/replace v #"Inf" "Infinity"))]))))))

(deftest an-empty-registry-writes-help-and-type-of-every-metric
  (let [samples (parse (metrics/text (metrics/registry)))]
    (is (= [] samples))
    (is (= (count metrics/metrics)
           (count (re-seq #"(?m)^# TYPE " (metrics/text (metrics/registry))))))))

(deftest counters-histograms-and-gauges-write-the-text-format
  (let [reg (metrics/registry (constantly {"kajero_entries" 42 "kajero_records" nil
                                           "kajero_process_start_time_seconds" 1.7651e9}))]
    (metrics/inc! reg "kajero_http_requests_total" {:route "mcp" :status 200})
    (metrics/inc! reg "kajero_http_requests_total" {:route "mcp" :status 200})
    (metrics/inc! reg "kajero_http_requests_total" {:route "mcp" :status 429})
    (doseq [v [0.001 0.03 0.03 7.0 100.0]]
      (metrics/observe! reg "kajero_http_request_duration_seconds" {:route "mcp"} v))
    (let [text (metrics/text reg)
          samples (parse text)
          value (fn [n labels] (some (fn [[sn sl v]] (when (and (= n sn) (= labels sl)) v)) samples))]
      (is (= 2.0 (value "kajero_http_requests_total" "{route=\"mcp\",status=\"200\"}")))
      (is (= 1.0 (value "kajero_http_requests_total" "{route=\"mcp\",status=\"429\"}")))
      (testing "histogram buckets are cumulative and end in +Inf"
        (is (= 1.0 (value "kajero_http_request_duration_seconds_bucket" "{route=\"mcp\",le=\"0.005\"}")))
        (is (= 3.0 (value "kajero_http_request_duration_seconds_bucket" "{route=\"mcp\",le=\"0.05\"}")))
        (is (= 4.0 (value "kajero_http_request_duration_seconds_bucket" "{route=\"mcp\",le=\"10\"}")))
        (is (= 5.0 (value "kajero_http_request_duration_seconds_bucket" "{route=\"mcp\",le=\"+Inf\"}")))
        (is (= 5.0 (value "kajero_http_request_duration_seconds_count" "{route=\"mcp\"}")))
        (is (< 107.06 (value "kajero_http_request_duration_seconds_sum" "{route=\"mcp\"}") 107.07)))
      (is (= 42.0 (value "kajero_entries" nil)))
      (is (= 1.7651e9 (value "kajero_process_start_time_seconds" nil)))
      (is (nil? (value "kajero_records" nil)) "a gauge without a value is left out")
      (is (str/includes? text "# TYPE kajero_http_request_duration_seconds histogram\n")))))

(deftest label-values-are-only-ever-short-identifiers
  (is (= "claude" (metrics/label-value "claude")))
  (is (= "rate-limited" (metrics/label-value :kajero/rate-limited)))
  (is (= "200" (metrics/label-value 200)))
  (is (= "" (metrics/label-value nil)))
  (doseq [free-text ["a title with spaces" "x\"y" "line\nbreak" "/e/1234" (str/join (repeat 65 "a")) "ü"]]
    (is (= "other" (metrics/label-value free-text)) free-text))
  (let [reg (metrics/registry)]
    (metrics/inc! reg "kajero_rate_limited_total" {:limit :mcp-writes :actor "Secret Title\n\"x\""})
    (is (str/includes? (metrics/text reg) "kajero_rate_limited_total{limit=\"mcp-writes\",actor=\"other\"} 1\n"))
    (is (seq (parse (metrics/text reg))))))

(deftest only-declared-metrics-and-labels-are-recorded
  (let [reg (metrics/registry)]
    (is (thrown? clojure.lang.ExceptionInfo (metrics/inc! reg "kajero_made_up_total" {})))
    (is (thrown? clojure.lang.ExceptionInfo (metrics/inc! reg "kajero_http_requests_total" {:route "mcp"})))
    (is (thrown? clojure.lang.ExceptionInfo
                 (metrics/inc! reg "kajero_http_requests_total" {:route "mcp" :status 200 :title "x"})))
    (is (nil? (metrics/inc! nil "kajero_made_up_total" {})) "a nil registry records nothing")))

(deftest time-records-also-when-the-call-throws
  (let [reg (metrics/registry)]
    (is (thrown? clojure.lang.ExceptionInfo
                 (metrics/time! reg "kajero_mcp_tool_call_duration_seconds" {:tool "kajero_get"}
                                #(throw (ex-info "x" {})))))
    (is (str/includes? (metrics/text reg) "kajero_mcp_tool_call_duration_seconds_count{tool=\"kajero_get\"} 1\n"))))

(deftest the-reader-refuses-what-prometheus-would
  (doseq [bad ["x 1" "# TYPE x counter\nx{a=b} 1\n" "# TYPE x counter\nx{a=\"\n\"} 1\n" "# TYPE x counter\nx one\n"]]
    (is (thrown? clojure.lang.ExceptionInfo (parse bad)) (pr-str bad))))

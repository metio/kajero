;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.log-test
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [kajero.log :as log]
            [kajero.web :as web]))

(deftest the-format-is-text-unless-json-is-named
  (is (= :text (log/format-of nil)))
  (is (= :text (log/format-of "  ")))
  (is (= :json (log/format-of "JSON")))
  (is (= :text (log/format-of "text")))
  (is (thrown? clojure.lang.ExceptionInfo (log/format-of "jsonl")))
  (is (thrown? clojure.lang.ExceptionInfo (log/configure! :yaml))))

(deftest a-text-line-is-the-message-as-it-always-read
  (let [e (web/request-event "POST" "/mcp" 200 12 "claude")]
    (is (= "POST /mcp 200 12ms actor=claude" (log/render :text 0 e)))
    (is (= "GET /e/abc 404 3ms" (log/render :text 0 (web/request-event "GET" "/e/abc" 404 3 nil))))))

(deftest a-json-line-is-one-object-with-time-level-event-and-fields
  (let [line (log/render :json 1765000000000 (web/request-event "POST" "/mcp" 429 7 "claude"))
        parsed (json/parse-string line)]
    (is (not (str/includes? line "\n")))
    (is (= {"ts" "2025-12-06T05:46:40Z" "level" "info" "event" "http-request" "method" "POST"
            "path" "/mcp" "route" "mcp" "status" 429 "ms" 7 "actor" "claude"
            "msg" "POST /mcp 429 7ms actor=claude"}
           parsed))
    (is (not (contains? (json/parse-string (log/render :json 0 (web/request-event "GET" "/" 200 1 nil))) "actor"))
        "a nil field is left out")))

(deftest a-message-keeps-its-kajero-prefix-in-both-formats
  (let [lines (atom [])]
    (with-redefs [log/write-line! #(swap! lines conj %)]
      (log/message! "warning" "checkpoint" "x.edn" "ignored"))
    (is (= ["kajero: checkpoint x.edn ignored"] @lines)))
  (is (= "kajero: y" (get (json/parse-string (log/render :json 0 {:event "message" :msg "kajero: y"})) "msg"))))

(deftest a-json-line-escapes-hidden-code-points
  (let [line (log/render :json 0 {:event "message" :msg (str "a" (char 0x202E) "b")})]
    (is (re-find #"(?i)\\u202e" line))
    (is (= (str "a" (char 0x202E) "b") (get (json/parse-string line) "msg")))))

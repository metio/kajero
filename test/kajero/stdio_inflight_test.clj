;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.stdio-inflight-test
  "serve-stdio, run with the options `kajero.mcp/-main` passes (an
   in-flight registry included), writes the answer of every request it
   accepted before it returns, even when the input ends while a request
   runs. A client that pipes its requests and closes stdin reads every
   answer, because `-main` closes the notebook and exits as soon as
   serve-stdio returns."
  (:require [briko.mcp.inflight :as inflight]
            [briko.mcp.stdio :as stdio]
            [briko.mcp.stdio.fake :as stdio-fake]
            [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [kajero.core :as k]
            [kajero.mcp :as mcp]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(def ^:private writer {:actor "claude"})

(defrecord GatedPort [inner gated? entered gate]
  stdio/Port
  (read-bytes [_ buf] (stdio/read-bytes inner buf))
  (write-line [_ line]
    (when (gated? line)
      (deliver entered line)
      @gate)
    (stdio/write-line inner line)))

(defn- answer-id
  "The id of the JSON-RPC message `line`, nil for a notification."
  [line]
  (get (json/parse-string line) "id"))

(defn- input
  "The JSON lines of `messages` as one input, each ended by a line feed."
  [messages]
  (str/join (map #(str (json/generate-string %) "\n") messages)))

(def ^:private requests
  [{:jsonrpc "2.0" :id 0 :method "initialize"
    :params {:protocolVersion "2025-11-25" :capabilities {} :clientInfo {:name "test" :version "1"}}}
   {:jsonrpc "2.0" :id 1 :method "tools/call" :params {:name "kajero_labels" :arguments {}}}])

;; The port holds the write of the tools/call answer until the test lets
;; it go. At that moment briko's in-flight registry has already freed the
;; request's key, and the input has ended, so a serve that waits only for
;; an empty registry returns before the answer is written. Holding the
;; write makes that interleaving certain instead of a matter of timing.
(deftest serve-stdio-returns-only-after-every-answer-is-written
  (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db")})
        opts (mcp/options nb writer)
        entered (promise)
        gate (promise)
        inner (stdio-fake/port (input requests))
        port (->GatedPort inner #(= 1 (answer-id %)) entered gate)
        done (future (mcp/serve-stdio (assoc opts :port port))
                     (stdio-fake/written inner))]
    (try
      (is (some? (deref entered 10000 nil)) "the tools/call answer's write began")
      (is (empty? (inflight/running (:inflight opts)))
          "the registry freed the key before the answer was written")
      (is (= ::serving (deref done 300 ::serving))
          "serve-stdio waits for the held answer although the input ended and the registry is empty")
      (finally (deliver gate :go)))
    (let [at-return (deref done 10000 ::timeout)]
      (is (not= ::timeout at-return) "serve-stdio returned once the answer was written")
      (is (= #{0 1} (set (keep answer-id (when (sequential? at-return) at-return))))
          "both answers were written when serve-stdio returned"))))

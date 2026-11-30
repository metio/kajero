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
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [kajero.core :as k]
            [kajero.mcp :as mcp]
            [briko.skill-catalog.tree :as tree]
            [kajero.skills :as skills]
            [kajero.test-temp :as temp])
  (:import (java.net URLClassLoader)))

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

(defn- staged-catalog
  "The catalog a build stages, read through a class loader as the jar is."
  []
  (let [classes (temp/temp-dir)]
    (tree/stage! "skills" classes skills/resource-root)
    (skills/from-classpath (URLClassLoader. (into-array java.net.URL [(.toURL (.toURI (io/file classes)))]) nil))))

(defn- slow-skills-list
  "What serve-stdio, run with the options `-main` passes and `extra` over
   them, writes for an initialize and a skills/list whose manifest
   signing takes 1.5 s, when the input ends right after both requests."
  [extra]
  (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db")})
        real (mcp/manifest-signer writer)
        opts (merge (mcp/options nb writer)
                    {:catalog (staged-catalog)
                     :sign (fn [entry] (Thread/sleep 1500) (real entry))}
                    extra)
        port (stdio-fake/port (input [(first requests) {:jsonrpc "2.0" :id 101 :method "skills/list" :params {}}]))]
    (mcp/serve-stdio (assoc opts :port port))
    (set (keep answer-id (stdio-fake/written port)))))

(deftest a-request-running-past-a-second-after-the-input-ended-is-still-answered
  (is (= #{0 101} (slow-skills-list nil))
      "serve waits for running requests up to the in-flight registry's deadline"))

(deftest a-shutdown-of-one-second-drops-the-slow-answer
  ;; the positive control of the test above: briko's default of 1000 ms
  ;; cancels the skills/list still signing when the input ended
  (is (= #{0} (slow-skills-list {:shutdown-ms 1000}))))

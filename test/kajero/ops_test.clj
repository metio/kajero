;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.ops-test
  "Rate limits, metrics, health endpoints and the server's log, through
   /mcp and through a real server."
  (:require [briko.clock.fake :as fake]
            [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.limits :as limits]
            [kajero.log :as log]
            [kajero.mcp :as mcp]
            [kajero.metrics :as metrics]
            [kajero.metrics-test :as mt]
            [kajero.test-temp :as temp]
            [kajero.web :as web])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.util Random)))

(use-fixtures :each temp/each)

(defn- notebook []
  (k/notebook {:path (str (temp/temp-dir) "/notes.db")}))

(defn- hex-token
  "A bearer token built at run time, so the source holds no credential."
  []
  (str/replace (str (random-uuid) (random-uuid)) "-" ""))

(def ^:private token-a (hex-token))
(def ^:private token-b (hex-token))

(defn- authenticate
  "Two agents, each with its own token."
  [authorization]
  (condp = authorization
    (str "Bearer " token-a) {:writer {:actor "agent-a"} :auth :token}
    (str "Bearer " token-b) {:writer {:actor "agent-b"} :auth :token}
    (if authorization {:refused :unknown} {:refused :no-token})))

(defn- endpoint
  [nb opts]
  (mcp/http-endpoint nb (merge {:authenticate authenticate :port 7270 :log (fn [_])} opts)))

(defn- post [handler token body & [headers]]
  (handler {:method "POST"
            :headers (merge (when token {"authorization" (str "Bearer " token)}) headers)
            :body (json/generate-string body)}))

(defn- session! [handler token]
  (get-in (post handler token {:jsonrpc "2.0" :id 0 :method "initialize" :params {:protocolVersion "2025-11-25"}})
          [:headers "Mcp-Session-Id"]))

(defn- call [handler token sid tool args]
  (post handler token {:jsonrpc "2.0" :id 1 :method "tools/call" :params {:name tool :arguments args}}
        {"mcp-session-id" sid}))

(defn- tool-result
  "The parsed text and isError of a tools/call answer."
  [response]
  (let [r (get (json/parse-string (:body response)) "result")]
    [(json/parse-string (get-in r ["content" 0 "text"])) (get r "isError")]))

(defn- write [handler token sid title & [body]]
  (call handler token sid "kajero_write" (cond-> {:title title :labels {"kind" "fact"}} body (assoc :body body))))

(defn- github-shaped
  "A fake GitHub token, built at run time from split prefixes."
  []
  (let [rng (Random. 11)
        alnum "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"]
    (str "gh" "p_" (str/join (repeatedly 36 #(.charAt alnum (.nextInt rng (count alnum))))))))

;; ------------------------------------------------------------ /mcp

(deftest a-runaway-actor-gets-429-with-retry-after-and-the-others-carry-on
  (let [nb (notebook)
        clock (fake/clock)
        lim (limits/limiter {:mcp-requests {:per-second 0.5 :burst 3} :mcp-writes nil} {:clock clock})
        handler (endpoint nb {:limiter lim})
        sa (session! handler token-a)]
    (is (= 200 (:status (write handler token-a sa "one"))))
    (is (= 200 (:status (write handler token-a sa "two"))))
    (let [r (write handler token-a sa "three")
          body (json/parse-string (:body r))]
      (is (= 429 (:status r)))
      (is (= "2" (get-in r [:headers "Retry-After"])) "half a token a second: two seconds to the next")
      (is (= "application/json" (get-in r [:headers "Content-Type"])))
      (is (= "agent-a" (:kajero/actor r)) "the request log still learns the actor")
      (is (= {"reason" "rate-limited" "limit" "mcp-requests" "retry_after_seconds" 2}
             (get-in body ["error" "data"])))
      (is (= -32029 (get-in body ["error" "code"])))
      (is (nil? (get body "id"))))
    (is (= 2 (count (k/search nb "label:kind=fact"))) "the refused request wrote nothing")
    (testing "another actor has its own budget"
      (let [sb (session! handler token-b)]
        (is (some? sb))
        (is (= 200 (:status (write handler token-b sb "from b"))))))
    (testing "the runaway is admitted again once its bucket refilled"
      (fake/advance! clock 2000)
      (is (= 200 (:status (write handler token-a sa "four")))))))

(deftest writes-over-the-write-budget-are-a-tool-error-and-write-nothing
  (let [nb (notebook)
        clock (fake/clock)
        lim (limits/limiter {:mcp-requests nil :mcp-writes {:per-second 0.1 :burst 2}} {:clock clock})
        handler (endpoint nb {:limiter lim})
        sa (session! handler token-a)]
    (is (= [false false] (map #(boolean (second (tool-result (write handler token-a sa %)))) ["w1" "w2"])))
    (let [r (write handler token-a sa "w3")
          [result error?] (tool-result r)]
      (is (= 200 (:status r)) "a JSON-RPC result: the request itself was admitted")
      (is (true? error?))
      (is (= "rate-limited" (get result "refused")))
      (is (= 10 (get result "retry_after_seconds")))
      (is (str/includes? (get result "message") "retry_after_seconds")))
    (is (= 2 (count (k/search nb "label:kind=fact"))))
    (testing "reads are not writes"
      (is (not (second (tool-result (call handler token-a sa "kajero_search" {:selector "label:kind=fact"})))))
      (is (not (second (tool-result (call handler token-a sa "kajero_labels" {}))))))
    (testing "another actor writes on its own budget"
      (let [sb (session! handler token-b)]
        (is (not (second (tool-result (write handler token-b sb "b1")))))))
    (fake/advance! clock 10000)
    (is (not (second (tool-result (write handler token-a sa "w4")))))))

(deftest without-a-limiter-nothing-is-limited
  (let [nb (notebook)
        handler (endpoint nb {})
        sa (session! handler token-a)]
    (is (every? #(= 200 (:status %)) (doall (for [i (range 40)] (write handler token-a sa (str "e" i))))))
    (is (= 40 (count (k/search nb "label:kind=fact"))))))

(deftest metrics-count-outcomes-and-never-hold-titles-secrets-or-tokens
  (let [nb (notebook)
        reg (metrics/registry)
        lim (limits/limiter {:mcp-requests nil :mcp-writes {:per-second 1.0E-6 :burst 3}})
        handler (endpoint nb {:limiter lim :metrics reg})
        title (str "PLANTED-TITLE-" (random-uuid))
        secret (github-shaped)
        unknown (hex-token)
        sa (session! handler token-a)]
    (write handler token-a sa title)
    (write handler token-a sa "about a credential" (str "the token is " secret))
    (call handler token-a sa "kajero_search" {:selector title})
    (call handler token-a sa "kajero_get" {:entry "nope"})
    (call handler token-a sa "kajero_get" {:entry "nope" :bogus 1})
    (write handler token-a sa "w2")
    (write handler token-a sa "w3")
    (post handler unknown {:jsonrpc "2.0" :id 1 :method "ping"})
    (post handler nil {:jsonrpc "2.0" :id 1 :method "ping"})
    (post handler token-a {:jsonrpc "2.0" :id 1 :method "ping"} {"origin" "http://evil.example"})
    (let [text (metrics/text reg)
          samples (mt/parse text)
          value (fn [n labels] (some (fn [[sn sl v]] (when (and (= n sn) (= labels sl)) v)) samples))]
      (is (= 2.0 (value "kajero_mcp_tool_calls_total" "{tool=\"kajero_write\",outcome=\"ok\"}")))
      (is (= 1.0 (value "kajero_mcp_tool_calls_total" "{tool=\"kajero_write\",outcome=\"secret\"}"))
          "an F07 secret refusal is counted by its reason")
      (is (= 1.0 (value "kajero_mcp_tool_calls_total" "{tool=\"kajero_write\",outcome=\"rate-limited\"}")))
      (is (= 1.0 (value "kajero_mcp_tool_calls_total" "{tool=\"kajero_get\",outcome=\"no-entry\"}")))
      (is (= 1.0 (value "kajero_mcp_tool_calls_total" "{tool=\"kajero_get\",outcome=\"unknown-parameter\"}"))
          "briko's refusal of the arguments is counted too")
      (is (= 1.0 (value "kajero_mcp_tool_calls_total" "{tool=\"kajero_search\",outcome=\"ok\"}")))
      (is (= 1.0 (value "kajero_rate_limited_total" "{limit=\"mcp-writes\",actor=\"agent-a\"}")))
      (is (= 1.0 (value "kajero_auth_refusals_total" "{reason=\"unknown\"}")) "an F02 token refusal")
      (is (= 1.0 (value "kajero_auth_refusals_total" "{reason=\"no-token\"}")))
      (is (= 1.0 (value "kajero_auth_refusals_total" "{reason=\"origin\"}")))
      (is (= 8.0 (value "kajero_mcp_requests_total" "{actor=\"agent-a\",auth=\"token\"}")))
      (is (= 4.0 (value "kajero_mcp_tool_call_duration_seconds_count" "{tool=\"kajero_write\"}")))
      (doseq [planted [title secret token-a token-b unknown (subs secret 4)]]
        (is (not (str/includes? text planted)) "metrics never hold a title, a secret or a token")))))

;; ------------------------------------------------------------ a real server

(defn- free-port []
  (with-open [s (java.net.ServerSocket. 0)] (.getLocalPort s)))

(defn- request
  "The status, headers and body of the answer of the server on `port` to
   `method` on `path` with `headers`."
  [port method path & [headers body]]
  (let [b (reduce (fn [^java.net.http.HttpRequest$Builder b [^String k ^String v]] (.header b k v))
                  (.method (HttpRequest/newBuilder (URI. (str "http://127.0.0.1:" port path)))
                           method
                           (if body (HttpRequest$BodyPublishers/ofString body) (HttpRequest$BodyPublishers/noBody)))
                  headers)
        r (.send (HttpClient/newHttpClient) (.build ^java.net.http.HttpRequest$Builder b) (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode r)
     :headers (into {} (map (fn [[k vs]] [k (first vs)])) (.map (.headers r)))
     :body (.body r)}))

(defn- with-server
  "Calls `f` with the port of a server of `nb` serving the pages, MCP as
   `mcp` and the operations `ops`, and stops it afterwards."
  [nb mcp ops f]
  (let [port (free-port)
        server (web/start! nb {:actor "seb"} port mcp nil ops)]
    (try (f port) (finally (.stop server 0)))))

(def ^:private mcp-cfg {:authenticate authenticate :writer nil})

(deftest health-endpoints-answer-without-a-token-and-name-each-check
  (let [nb (notebook)]
    (with-server nb mcp-cfg {} (fn [port]
                                 (is (= {:status 200 :body "ok\n"} (select-keys (request port "GET" "/healthz") [:status :body])))
                                 (is (= 200 (:status (request port "GET" "/readyz"))))
                                 (is (= "notebook ok\n" (:body (request port "GET" "/readyz"))))
                                 (is (= 405 (:status (request port "DELETE" "/healthz"))))))
    (testing "a failing check makes the server unready and names only the check"
      (with-server nb (assoc mcp-cfg :checks [["tokens" #(throw (ex-info "/secret/path unreadable" {}))]
                                              ["skills" (constantly true)]])
        {} (fn [port]
             (let [r (request port "GET" "/readyz")]
               (is (= 503 (:status r)))
               (is (= "notebook ok\ntokens failed\nskills ok\n" (:body r)))
               (is (not (str/includes? (:body r) "/secret/path"))))
             (is (= 200 (:status (request port "GET" "/healthz"))) "alive while unready"))))))

(deftest metrics-are-served-only-with-their-token
  (let [nb (notebook)
        token (hex-token)]
    (with-server nb mcp-cfg {} (fn [port]
                                 (is (= 404 (:status (request port "GET" "/metrics"))) "no token configured: no endpoint")))
    (with-server nb mcp-cfg {:metrics-token token} (fn [port]
                                                     (is (= 401 (:status (request port "GET" "/metrics"))))
                                                     (is (= 401 (:status (request port "GET" "/metrics" [["Authorization" (str "Bearer " (hex-token))]]))))
                                                     (is (= 401 (:status (request port "GET" "/metrics" [["Authorization" (str "Bearer " token-a)]])))
                                                         "an MCP token does not read the metrics")
                                                     (request port "GET" "/")
                                                     (let [r (request port "GET" "/metrics" [["Authorization" (str "Bearer " token)]])]
                                                       (is (= 200 (:status r)))
                                                       (is (= metrics/content-type (get-in r [:headers "content-type"])))
                                                       (let [samples (mt/parse (:body r))]
                                                         (is (some (fn [[n l]] (and (= "kajero_http_requests_total" n) (= "{route=\"home\",status=\"200\"}" l))) samples))
                                                         (is (some (fn [[n l v]] (and (= "kajero_entries" n) (nil? l) (= 0.0 v))) samples))
                                                         (is (some (fn [[n l]] (and (= "kajero_metrics_refusals_total" n) (nil? l))) samples))))))))

(deftest the-pages-share-one-budget-and-operator-endpoints-are-never-limited
  (let [nb (notebook)
        lim (limits/limiter {:pages {:per-second 1.0E-6 :burst 2}})]
    (with-server nb mcp-cfg {:limiter lim} (fn [port]
                                             (is (= [200 200] (map :status [(request port "GET" "/") (request port "GET" "/labels")])))
                                             (let [r (request port "GET" "/")]
                                               (is (= 429 (:status r)))
                                               (is (re-matches #"[1-9][0-9]*" (get-in r [:headers "retry-after"]))))
                                             (is (every? #(= 200 %) (for [_ (range 5)] (:status (request port "GET" "/healthz")))))
                                             (is (every? #(= 200 %) (for [_ (range 5)] (:status (request port "GET" "/readyz")))))))))

(deftest log-lines-never-hold-a-token-in-either-format
  (let [nb (notebook)
        unknown (hex-token)
        lines (atom [])
        exercise (fn [port]
                   (let [mcp (fn [token body]
                               (request port "POST" "/mcp" (cond-> [["Content-Type" "application/json"]
                                                                    ["Accept" "application/json, text/event-stream"]]
                                                             token (conj ["Authorization" (str "Bearer " token)]))
                                        (json/generate-string body)))]
                     (mcp token-a {:jsonrpc "2.0" :id 0 :method "initialize" :params {:protocolVersion "2025-11-25"}})
                     (mcp unknown {:jsonrpc "2.0" :id 1 :method "ping"})
                     (request port "GET" (str "/view?selector=" token-b))))]
    (with-redefs [log/write-line! #(swap! lines conj %)]
      (with-server nb mcp-cfg {} exercise)
      (log/configure! :json)
      (try
        (with-server nb mcp-cfg {} exercise)
        (finally (log/configure! :text))))
    (is (some #(re-find #"^POST /mcp 200 \d+ms actor=agent-a$" %) @lines))
    (is (some #(= "mcp: refused a bearer token: unknown" %) @lines))
    (let [json-lines (map json/parse-string (filter #(str/starts-with? % "{") @lines))]
      (is (some #(and (= "http-request" (get % "event")) (= "agent-a" (get % "actor")) (= "mcp" (get % "route"))) json-lines))
      (is (some #(and (= "mcp-auth-refused" (get % "event")) (= "unknown" (get % "reason"))) json-lines))
      (is (some #(= "/view" (get % "path")) json-lines) "the path without its query"))
    (doseq [t [token-a token-b unknown]]
      (is (not-any? #(str/includes? % t) @lines) "no line holds a token, a header or a query"))))

(deftest the-operator-listener-serves-health-and-metrics-and-nothing-else
  (let [token (hex-token)
        port (free-port)
        ops {:metrics (metrics/registry (constantly {})) :metrics-token token}
        server (web/start-ops! {:bind "127.0.0.1" :port port}
                               [["notebook" (constantly true)] ["tokens" #(throw (ex-info "/secret/path" {}))]]
                               ops nil)]
    (try
      (is (= {:status 200 :body "ok\n"} (select-keys (request port "GET" "/healthz") [:status :body])))
      (let [r (request port "GET" "/readyz")]
        (is (= 503 (:status r)))
        (is (= "notebook ok\ntokens failed\n" (:body r))))
      (testing "no Host check: a probe names the pod's address, not the server's"
        (with-open [sock (java.net.Socket. "127.0.0.1" (int port))]
          (let [out (.getOutputStream sock)]
            (.write out (.getBytes "GET /healthz HTTP/1.1\r\nHost: 10.1.2.3:7271\r\nConnection: close\r\n\r\n" "US-ASCII"))
            (.flush out)
            (is (str/starts-with? (slurp (.getInputStream sock)) "HTTP/1.1 200")))))
      (is (= 401 (:status (request port "GET" "/metrics"))))
      (let [r (request port "GET" "/metrics" [["Authorization" (str "Bearer " token)]])]
        (is (= 200 (:status r)))
        (is (some (fn [[n l]] (and (= "kajero_http_requests_total" n) (= "{route=\"healthz\",status=\"200\"}" l)))
                  (mt/parse (:body r)))
            "its requests are counted"))
      (testing "the pages, entries, EDN reads and MCP are not served"
        (doseq [path ["/" "/view" "/labels" "/e/x.edn" "/mcp"]]
          (is (= 404 (:status (request port "GET" path))) path))
        (is (= 404 (:status (request port "POST" "/mcp" [["Content-Type" "application/json"]] "{}")))))
      (is (= 405 (:status (request port "DELETE" "/healthz"))))
      (finally (.stop server 0)))))

(deftest a-head-request-is-answered-without-a-body-and-counted
  (let [port (free-port)
        reg (metrics/registry (constantly {}))
        lines (atom [])
        server (web/start-ops! {:bind "127.0.0.1" :port port} [["notebook" (constantly true)]]
                               {:metrics reg :metrics-token nil} nil)]
    (try
      (with-redefs [log/write-line! #(swap! lines conj %)]
        (let [r (request port "HEAD" "/healthz")]
          (is (= 200 (:status r)))
          (is (= "" (:body r)))))
      (is (not-any? #(str/includes? % "internal error") @lines) "no internal error is logged")
      (is (= 1.0 (some (fn [[n l v]] (when (and (= "kajero_http_requests_total" n)
                                                (= "{route=\"healthz\",status=\"200\"}" l))
                                       v))
                       (mt/parse (metrics/text reg)))))
      (finally (.stop server 0)))))

(deftest the-operator-listener-without-a-metrics-token-answers-404-on-metrics
  (let [port (free-port)
        reg (metrics/registry (constantly {}))
        server (web/start-ops! {:bind "127.0.0.1" :port port} [["notebook" (constantly true)]]
                               {:metrics reg :metrics-token nil} nil)]
    (try
      (doseq [headers [[] [["Authorization" (str "Bearer " (hex-token))]]]]
        (let [r (request port "GET" "/metrics" headers)]
          (is (= 404 (:status r)) "no token configured: the endpoint is not served")
          (is (= "the operator listener serves /healthz, /readyz and /metrics\n" (:body r)))))
      (is (= 200 (:status (request port "GET" "/healthz"))))
      (let [samples (mt/parse (metrics/text reg))]
        (is (some (fn [[n l]] (and (= "kajero_http_requests_total" n) (= "{route=\"metrics\",status=\"404\"}" l))) samples))
        (is (not-any? (fn [[n l]] (and (= "kajero_http_requests_total" n) (str/includes? (str l) "status=\"500\""))) samples)))
      (finally (.stop server 0)))))

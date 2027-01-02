;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.web-test
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.log :as log]
            [kajero.mcp :as mcp]
            [kajero.record :as record]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-mcp :as tm]
            [kajero.scans :as scans]
            [kajero.test-temp :as temp]
            [kajero.web :as web])
  (:import (java.util.concurrent Semaphore)))

(use-fixtures :each temp/each)

(defn- notebook
  "A fresh SQLite notebook in a temporary directory."
  []
  (k/notebook {:path (str (temp/temp-dir) "/notes.db")}))

(def ^:private writer {:actor "seb"})

(defn- get-page
  "The response of the pages to a GET of path with query."
  [nb path & [query]]
  (web/respond nb writer "t0ken" {:method "GET" :path path :query query}))

(defn- post
  "The response of the pages to a form posted to path, cross-site when cross-site?."
  [nb path form & [cross-site?]]
  (web/respond nb writer "t0ken" {:method "POST" :path path :form form :cross-site? cross-site?}))

(deftest every-page-renders
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb {:title "CoreDNS caches for 30s" :body "| ttl | 30 |\n|---|---|"
                                      :labels {"kind" "fact"} :actor "claude"})]
    (k/save-page! nb {:name "dns" :selector "label:kind=fact" :group-by "kind" :actor "seb"})
    (doseq [[path query] [["/"] ["/view" "selector=label%3Akind%3Dfact&group-by=kind"] ["/labels"]
                          ["/new"] [(str "/e/" entry)] ["/p/dns"]]]
      (let [{:keys [status body]} (get-page nb path query)]
        (is (= 200 status) path)
        (when-not (#{"/labels" "/new"} path)
          (is (str/includes? body "CoreDNS caches") path))))
    (is (str/includes? (:body (get-page nb (str "/e/" entry))) "<table>") "Markdown tables render")
    (is (nil? (get-page nb "/nowhere")))))

(deftest markdown-can-not-inject-markup
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb {:title "<script>alert(1)</script>" :body "<img src=x onerror=alert(1)>\n\n[x](javascript:alert(1))"
                                      :labels {"kind" "fact"} :actor "claude"})
        body (:body (get-page nb (str "/e/" entry)))]
    (is (not (str/includes? body "<script>alert")))
    (is (not (str/includes? body "<img src=x")))
    (is (not (str/includes? body "href=\"javascript:")))))

(defn- html
  "The HTML the pages render for the Markdown s."
  [s]
  (str (web/markdown s)))

(defn- inputs
  "Every <input> tag in the HTML h."
  [h]
  (re-seq #"<input[^>]*>" h))

(def ^:private unchecked "<input type=\"checkbox\" disabled=\"\">")
(def ^:private checked "<input type=\"checkbox\" disabled=\"\" checked=\"\">")

(deftest task-list-items-render-as-disabled-checkboxes
  (testing "an open item"
    (is (= [unchecked] (inputs (html "- [ ] drain the node")))))
  (testing "a done item, in either case"
    (is (= [checked] (inputs (html "- [x] drain the node"))))
    (is (= [checked] (inputs (html "- [X] drain the node")))))
  (testing "a nested list keeps each item's state"
    (let [h (html "- [ ] upgrade\n  - [x] drain\n  - [ ] uncordon")]
      (is (= [unchecked checked unchecked] (inputs h)))
      (is (str/includes? h (str "<li>" unchecked " upgrade\n<ul>")) "the sublist sits inside its item")))
  (testing "brackets elsewhere stay text"
    (let [h (html "- drain [ ] the node\n\n[ ] not a list\n\n- [x]")]
      (is (empty? (inputs h)))
      (is (str/includes? h "<li>drain [ ] the node</li>"))
      (is (str/includes? h "<p>[ ] not a list</p>")))))

(deftest task-list-items-can-not-inject-markup
  (let [h (html (str "- [ ] <img src=x onerror=alert(1)> [y](javascript:alert(1))\n"
                     "- [x] \" onclick=\"alert(1)\n"
                     "- [ ] <input type=checkbox checked>"))]
    (is (= [unchecked checked unchecked] (inputs h)) "the only inputs are the disabled checkboxes")
    (is (not (str/includes? h "<img src=x")))
    (is (not (str/includes? h "href=\"javascript:")))
    (is (str/includes? h "&quot; onclick=&quot;alert(1)"))
    (is (str/includes? h "&lt;input type=checkbox checked&gt;"))))

(deftest an-entry-page-renders-its-task-list
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb {:title "Drain runbook" :body "- [x] cordon\n- [ ] drain"
                                      :labels {"kind" "howto"} :actor "claude"})]
    (is (= [checked unchecked] (filter #(str/includes? % "checkbox") (inputs (:body (get-page nb (str "/e/" entry)))))))))

(deftest forms-write-as-the-local-human
  (let [nb (notebook)
        {:keys [status headers]} (post nb "/new" {"token" "t0ken" "title" "Velero runs at 02:00"
                                                  "labels" "kind=fact\nsystem=velero" "evidence" "kubectl get schedules"})
        id (subs (get headers "Location") 3)]
    (is (= 303 status))
    (is (= "seb" (:actor (k/entry nb id))))
    (is (= {"kind" "fact" "system" "velero"} (:labels (k/entry nb id))))
    (post nb (str "/e/" id "/observe") {"token" "t0ken" "outcome" "held" "evidence" "checked"
                                        "revision" (:revision (k/entry nb id))})
    (is (= 1 (get-in (k/entry nb id) [:standing :held])))
    (testing "a revision from an outdated form is refused"
      (let [old (:revision (k/entry nb id))]
        (post nb (str "/e/" id "/revise") {"token" "t0ken" "base" old "body" "first"})
        (is (= 400 (:status (post nb (str "/e/" id "/revise") {"token" "t0ken" "base" old "body" "second"}))))))))

(deftest a-foreign-form-can-not-write
  (let [nb (notebook)]
    (is (= 400 (:status (post nb "/new" {"token" "guess" "title" "x" "labels" "kind=fact"}))))
    (is (= 403 (:status (post nb "/new" {"token" "t0ken" "title" "x" "labels" "kind=fact"} true))))
    (is (empty? (k/search nb "")))))

(deftest data-renders-as-a-sortable-table-in-schema-order
  (let [nb (notebook)
        {schema :entry} (k/write! nb {:title "Nodes" :labels {"kind" "schema"}
                                      :data [:vector [:map [:name :string] [:cpus :int]]] :actor "claude"})
        {:keys [entry]} (k/write! nb {:title "Cluster nodes" :labels {"kind" "fact" "schema" schema}
                                      :data [{:cpus 8 :name "w-1"}] :actor "claude"})
        body (:body (get-page nb (str "/e/" entry)))]
    (is (str/includes? body "<table class=\"grid-data\">"))
    (is (re-find #"<th>name</th><th>cpus</th>" body) "columns follow the schema")
    (is (str/includes? (:body (get-page nb (str "/e/" schema))) "malli schema"))))

(deftest tools-read-the-same-data-as-edn
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb {:title "Cluster nodes" :labels {"kind" "fact"} :data [{:name "w-1"}] :actor "claude"})
        read (fn [path & [query]] (get-page nb path query))
        one (read (str "/e/" entry ".edn"))]
    (is (= "application/edn; charset=utf-8" (get-in one [:headers "Content-Type"])))
    (is (= [{:name "w-1"}] (:data (edn/read-string (:body one)))))
    (is (= [entry] (map :entry (edn/read-string (:body (read "/view.edn" "selector=label%3Akind%3Dfact"))))))
    (is (= {"kind" {"fact" 1}} (edn/read-string (:body (read "/labels.edn")))))
    (is (= 1 (count (edn/read-string (:body (read (str "/e/" entry "/history.edn")))))))
    (is (nil? (read "/e/no-such-entry.edn")))
    (is (= 400 (:status (read "/view.edn" "selector=bogus%3D"))))))

(deftest mcp-over-http-writes-as-the-mcp-writer
  (let [nb (notebook)
        handler (tm/endpoint nb {:actor "claude"})
        init (tm/post handler "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}")
        session {"mcp-session-id" (get-in init [:headers "Mcp-Session-Id"])}
        write (tm/post handler (str "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":"
                                    "{\"name\":\"kajero_write\",\"arguments\":{\"title\":\"t\",\"labels\":{\"kind\":\"fact\"}}}}")
                       session)]
    (is (= 200 (:status init)))
    (is (str/includes? (:body init) "2025-06-18") "answers in the client's revision")
    (is (= 200 (:status write)))
    (is (= ["claude"] (map #(:actor (k/entry nb (:entry %))) (k/search nb "label:kind=fact")))
        "the pages' writer is seb; MCP writes are claude's")
    (is (= 202 (:status (tm/post handler "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}" session))))))

(deftest mcp-over-http-is-guarded
  (let [nb (notebook)
        handler (tm/endpoint nb {:actor "claude"})
        session {"mcp-session-id" (tm/initialize! handler)}
        body "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"]
    (is (= 401 (:status (handler {:method "POST" :headers {} :body body}))))
    (is (= 401 (:status (tm/post handler body {"authorization" "Bearer wrong"}))))
    (is (= 403 (:status (tm/post handler body (assoc session "origin" "http://evil.example")))))
    (is (= 200 (:status (tm/post handler body (assoc session "origin" "http://127.0.0.1:7270")))))
    (is (= 400 (:status (tm/post handler body))) "a handshake-era request names its session")
    (is (= 405 (:status (handler {:method "GET" :headers {"authorization" (str "Bearer " tm/token)}}))))
    (is (= 204 (:status (handler {:method "DELETE" :headers (assoc session "authorization" (str "Bearer " tm/token))})))
        "DELETE ends the session")
    (is (= 404 (:status (tm/post handler body session))) "and it answers 404 afterwards")
    (is (thrown? clojure.lang.ExceptionInfo (mcp/http-endpoint nb {:token "s3cret" :writer {:actor "claude"} :port 7270}))
        "a token shorter than 32 characters is refused")))

(deftest surfaces-are-chosen-explicitly-or-follow-the-token
  (is (= #{"http"} (web/surfaces nil false)))
  (is (= #{"http" "mcp"} (web/surfaces nil true)))
  (is (= #{"mcp"} (web/surfaces "mcp" true)))
  (is (= #{"http"} (web/surfaces "http" true)))
  (is (thrown? clojure.lang.ExceptionInfo (web/surfaces "mcp" false)))
  (is (thrown? clojure.lang.ExceptionInfo (web/surfaces "web" true))))

(deftest schema-pages-show-their-users-and-migrations-their-schemas
  (let [nb (notebook)
        {s1 :entry s1-rev :revision} (k/write! nb {:title "Nodes v1" :labels {"kind" "schema"}
                                                   :data [:vector [:map [:name :string]]] :actor "claude"})
        {s2 :entry} (k/write! nb {:title "Nodes v2" :labels {"kind" "schema"}
                                  :data [:vector [:map [:host :string]]] :actor "claude"})
        {e :entry} (k/write! nb {:title "staging nodes" :labels {"kind" "fact" "schema" s1}
                                 :data [{:name "w-1"}] :actor "claude"})
        {m :entry} (k/write! nb {:title "v1 to v2" :labels {"kind" "migration"}
                                 :data {:from s1 :to s2 :steps [[:rename :name :host]]} :actor "claude"})]
    (is (str/includes? (:body (get-page nb (str "/e/" s1))) "used by 1 entry"))
    (is (str/includes? (:body (get-page nb (str "/e/" m))) "migration from"))
    (is (str/includes? (:body (get-page nb (str "/e/" m))) "Nodes v2"))
    (k/revise! nb s1 {:base s1-rev :data [:vector [:map [:name :string] [:zone {:optional true} :string]]] :actor "claude"})
    (is (str/includes? (:body (get-page nb (str "/e/" e))) "in an older revision"))
    (is (str/includes? (:body (get-page nb (str "/e/" s1))) "(older revision)"))))

;; ------------------------------------------------- the guard of every request

(def ^:private cfg (web/guard-config 7270 16))

(defn- request
  "A request to path on 127.0.0.1:7270 by method with `headers` over its Host."
  [method path & [headers]]
  {:method method :path path :headers (merge {"host" "127.0.0.1:7270"} headers)})

(defn- bytes-in
  "A stream of the UTF-8 bytes of s."
  [s] (java.io.ByteArrayInputStream. (.getBytes (str s) "UTF-8")))

(deftest requests-must-name-this-server
  (let [ok (request "GET" "/")]
    (is (nil? (web/request-guard cfg ok)))
    (is (nil? (web/request-guard cfg (assoc-in ok [:headers "host"] "localhost:7270"))))
    (is (nil? (web/request-guard cfg (assoc-in ok [:headers "host"] "LocalHost:7270")))
        "a host name is compared without regard to case")
    (is (= 421 (:status (web/request-guard cfg (assoc-in ok [:headers "host"] "rebound.example:7270"))))
        "a rebinding page sends its own host name")
    (is (= 421 (:status (web/request-guard cfg (update ok :headers dissoc "host")))))
    (is (= 421 (:status (web/request-guard cfg (assoc-in ok [:headers "host"] "127.0.0.1:7271")))))
    (is (= 421 (:status (web/request-guard cfg (assoc-in ok [:headers "host"] ["127.0.0.1:7270" "127.0.0.1:7270"]))))
        "a Host sent twice is refused")))

(deftest a-foreign-origin-is-refused-on-every-path
  (doseq [[method path] [["GET" "/"] ["GET" "/e/x.edn"] ["POST" "/new"] ["POST" "/mcp"]]]
    (is (= 403 (:status (web/request-guard cfg (request method path {"origin" "http://evil.example"}))))
        (str method " " path))
    (is (= 403 (:status (web/request-guard cfg (request method path {"origin" "null"}))))
        (str method " " path " from a sandboxed page"))))

(deftest forms-must-come-from-this-servers-pages
  (let [post (request "POST" "/new")]
    (is (nil? (web/request-guard cfg (assoc-in post [:headers "origin"] "http://127.0.0.1:7270"))))
    (is (nil? (web/request-guard cfg (assoc-in post [:headers "origin"] "http://localhost:7270"))))
    (is (= 403 (:status (web/request-guard cfg post))) "a POST without an Origin is no form of ours")
    (is (nil? (web/request-guard cfg (assoc post :path "/mcp"))) "MCP clients authenticate with their token")))

(deftest an-oversized-body-is-refused-by-its-length-before-it-is-read
  (let [post (request "POST" "/mcp")]
    (is (= 413 (:status (web/request-guard cfg (assoc-in post [:headers "content-length"] "17")))))
    (is (nil? (web/request-guard cfg (assoc-in post [:headers "content-length"] "16"))))
    (is (= 400 (:status (web/request-guard cfg (assoc-in post [:headers "content-length"] "-1"))))
        "a malformed Content-Length is refused")
    (is (= 421 (:status (web/request-guard cfg (-> post
                                                   (assoc-in [:headers "content-length"] "17")
                                                   (assoc-in [:headers "host"] "rebound.example:7270")))))
        "the Host is checked first, so a rebinding page learns nothing more")))

(deftest a-body-is-read-within-the-bound
  (let [routed (atom [])
        route (fn [r] (swap! routed conj r) {:status 200 :body "routed"})
        mcp (request "POST" "/mcp")
        form (request "POST" "/new" {"origin" "http://127.0.0.1:7270"})]
    (testing "a body without Content-Length longer than the bound is refused unread"
      (is (= 413 (:status (web/handle cfg 16 route mcp (bytes-in (str/join (repeat 17 "a"))))))))
    (testing "a body within the bound reaches the route as bytes and text"
      (is (= 200 (:status (web/handle cfg 16 route mcp (bytes-in "{}")))))
      (is (= "{}" (:body (last @routed))))
      (is (= "{}" (String. ^bytes (:raw (last @routed)) "UTF-8")))
      (is (nil? (:form (last @routed))) "a body on /mcp is never URL-decoded"))
    (testing "a form arrives decoded, and a malformed one is refused"
      (is (= 200 (:status (web/handle cfg 16 route form (bytes-in "title=a%20b")))))
      (is (= {"title" "a b"} (:form (last @routed))))
      (is (= 400 (:status (web/handle cfg 16 route form (bytes-in "title=%zz"))))))
    (testing "a refused request never reaches the route"
      (reset! routed [])
      (is (= 403 (:status (web/handle cfg 16 route (request "POST" "/new") (bytes-in "title=x")))))
      (is (= 421 (:status (web/handle cfg 16 route (assoc-in mcp [:headers "host"] "evil:7270") (bytes-in "{}")))))
      (is (empty? @routed)))
    (testing "a GET reads no body"
      (is (= 200 (:status (web/handle cfg 16 route (request "GET" "/") nil))))
      (is (nil? (:raw (last @routed)))))))

(defn- set-mode!
  "Sets the POSIX permissions of the file at path to mode, such as rw-------."
  [path mode]
  (java.nio.file.Files/setPosixFilePermissions (java.nio.file.Path/of path (make-array String 0))
                                               (java.nio.file.attribute.PosixFilePermissions/fromString mode)))

(deftest the-mcp-token-file-must-be-the-owners-alone
  (let [f (str (temp/temp-dir) "/mcp-token")
        token (str/join (repeat 32 "a"))
        env {"KAJERO_MCP_TOKEN_FILE" f "KAJERO_MCP_ACTOR" "claude"}
        nb (notebook)]
    (spit f (str token "\n"))
    (set-mode! f "rw-r--r--")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"owner only" (web/mcp-config nb env))
        "a token file others can read is refused")
    (set-mode! f "rw-------")
    (let [cfg (web/mcp-config nb env)]
      (is (= {:actor "claude" :key nil} (:writer cfg)))
      (is (= {:writer {:actor "claude" :key nil} :id :legacy} ((:authenticate cfg) (str "Bearer " token))))
      (is (= {:refused :unknown} ((:authenticate cfg) (str "Bearer " (str/join (repeat 32 "b")))))))
    (spit f "short\n")
    (is (thrown? clojure.lang.ExceptionInfo (web/mcp-config nb env)) "a short token is refused")))

;; ------------------------------------------------- through a real server

(defn- free-port
  "A TCP port free on this host when asked."
  []
  (with-open [s (java.net.ServerSocket. 0)] (.getLocalPort s)))

(defn- http-post
  "The status, body and Mcp-Session-Id of the answer of the server on port to a POST of body to path with headers."
  [port path body & [headers]]
  (let [request ^java.net.http.HttpRequest$Builder
        (reduce (fn [^java.net.http.HttpRequest$Builder b [^String k ^String v]] (.header b k v))
                (-> (java.net.http.HttpRequest/newBuilder (java.net.URI. (str "http://127.0.0.1:" port path)))
                    (.POST (java.net.http.HttpRequest$BodyPublishers/ofString body)))
                headers)
        response (.send (java.net.http.HttpClient/newHttpClient) (.build request)
                        (java.net.http.HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode response) :body (.body response)
     :session (.orElse (.firstValue (.headers response) "Mcp-Session-Id") nil)}))

(defmacro ^{:private true :clj-kondo/lint-as 'clojure.core/let} with-server
  "Runs body with port bound to a free port on which the pages of nb
   and MCP on /mcp serve, and stops the server afterwards."
  [[port nb] & body]
  `(let [~port (free-port)
         server# (web/start! ~nb writer ~port {:token (str/join (repeat 32 "k")) :writer {:actor "claude"}})]
     (try (let [res# (do ~@body)] res#) (finally (.stop server# 0)))))

(defn- mcp-write
  "The response of /mcp on `port` to a kajero_write of `args`, sent in
   the session an initialize opened first."
  [port args]
  (let [headers [["Authorization" (str "Bearer " (str/join (repeat 32 "k")))]
                 ["Content-Type" "application/json"]]
        {:keys [session]} (http-post port "/mcp"
                                     (json/generate-string {:jsonrpc "2.0" :id 0 :method "initialize"
                                                            :params {:protocolVersion "2025-11-25"}})
                                     headers)]
    (http-post port "/mcp"
               (json/generate-string {:jsonrpc "2.0" :id 1 :method "tools/call"
                                      :params {:name "kajero_write" :arguments args}})
               (conj headers ["Mcp-Session-Id" session]))))

(deftest an-mcp-body-is-json-and-never-url-decoded
  (let [nb (notebook)]
    (with-server [port nb]
      (let [{:keys [status body]} (mcp-write port {:title "printf %s at 100%" :body "a %zz escape and 2+2"
                                                   :labels {"kind" "fact"}})]
        (is (= 200 status) body)
        (let [entry (get (json/parse-string (get-in (json/parse-string body) ["result" "content" 0 "text"])) "entry")
              e (k/entry nb entry)]
          (is (= "printf %s at 100%" (:title e)))
          (is (= "a %zz escape and 2+2" (:body e)) "percent and plus signs arrive as written"))))))

(deftest a-page-form-that-is-not-url-encoded-is-refused-not-crashed
  (let [nb (notebook)]
    (with-server [port nb]
      (is (= 400 (:status (http-post port "/new" "title=%zz" [["Origin" (str "http://127.0.0.1:" port)]
                                                              ["Content-Type" "application/x-www-form-urlencoded"]])))))))

(deftest every-request-and-every-internal-error-reaches-the-log
  (let [nb (notebook)
        lines (atom [])]
    (with-redefs [log/write-line! (fn [line] (swap! lines conj line))]
      (with-server [port nb]
        (http-post port "/new" "title=%zz" [["Origin" (str "http://127.0.0.1:" port)]])
        (with-redefs [web/respond (fn [& _] (throw (ex-info "boom" {})))]
          (http-post port "/new" "title=x" [["Origin" (str "http://127.0.0.1:" port)]]))
        ;; The handler writes the access line after it has answered and closed
        ;; the exchange, so the client can hold the response before the line
        ;; exists; stopping the server or leaving the redef first would lose it.
        (let [deadline (+ (System/currentTimeMillis) 10000)]
          (while (and (< (count (filter #(re-find #"^POST /new \d+ \d+ms$" %) @lines)) 2)
                      (< (System/currentTimeMillis) deadline))
            (Thread/sleep 10)))))
    (is (some #(re-find #"^POST /new 400 \d+ms$" %) @lines))
    (is (some #(re-find #"^POST /new 500 \d+ms$" %) @lines))
    (is (some #(and (str/includes? % "internal error on POST /new") (str/includes? % "boom")) @lines)
        "the stack trace is logged")
    (is (not-any? #(str/includes? % "title=") @lines) "bodies and queries stay out of the log")))

(deftest the-entry-page-retires-and-restores
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb {:title "probe write" :labels {"kind" "fact"} :actor "claude"})
        page #(:body (get-page nb (str "/e/" entry)))]
    (is (str/includes? (page) "Retire this entry"))
    (is (= 303 (:status (post nb (str "/e/" entry "/retire") {"token" "t0ken" "base" revision "reason" "a probe"}))))
    (is (= {:reason "a probe"} (:retired (k/entry nb entry))))
    (is (= "seb" (:actor (k/entry nb entry))) "the retirement is the local human's")
    (is (str/includes? (page) "a probe - left out of searches until it is restored"))
    (is (str/includes? (page) "retired: a probe") "the history names the retirement")
    (is (not (str/includes? (:body (get-page nb "/")) "probe write")) "the front page leaves it out")
    (is (= 400 (:status (post nb (str "/e/" entry "/retire") {"token" "t0ken" "base" (:revision (k/entry nb entry))
                                                              "reason" "again"})))
        "a second retirement is refused")
    (post nb (str "/e/" entry "/restore") {"token" "t0ken" "base" (:revision (k/entry nb entry))})
    (is (not (contains? (k/entry nb entry) :retired)))
    (is (str/includes? (page) "<strong>restored</strong>"))
    (is (str/includes? (page) "Retire this entry"))
    (is (= 400 (:status (post nb (str "/e/" entry "/retire") {"token" "wrong" "base" (:revision (k/entry nb entry))
                                                              "reason" "forged"})))
        "a retirement with a guessed token is refused")
    (is (= 403 (:status (post nb (str "/e/" entry "/retire") {"token" "t0ken" "base" (:revision (k/entry nb entry))
                                                              "reason" "forged"} true)))
        "a retirement from another site is refused")
    (is (not (contains? (k/entry nb entry) :retired)))))

(deftest the-held-badge-shows-its-count-as-a-digit
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb {:title "Velero runs at 02:00" :labels {"kind" "fact"} :actor "claude"})
        badge #(re-find #"held \S+?</span>" (:body (get-page nb (str "/e/" entry))))]
    (is (= "held 0</span>" (badge)))
    (k/observe! nb entry {:outcome "held" :evidence ["kubectl get schedules"] :actor "claude"})
    (is (= "held 1</span>" (badge)))
    (is (not (str/includes? (:body (get-page nb (str "/e/" entry))) "𝍸")))))

(deftest the-history-names-the-selector-a-search-missed
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb {:title "45.92.49.20 is our own HAProxy" :labels {"kind" "fact"} :actor "claude"})]
    (k/observe! nb entry {:outcome "missed" :selector "etherpad|lernraum" :actor "claude"})
    (is (str/includes? (:body (get-page nb (str "/e/" entry))) "missed by: etherpad|lernraum"))))

(deftest the-signature-badge-says-whether-the-signature-verifies
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :actors actors})
          write #(:entry (k/write! nb (merge {:labels {"kind" "fact"} :actor "claude"} %)))
          good (write {:title "verified entry" :key key})
          unsigned (write {:title "unsigned entry"})
          bad (let [rec {:entry (str (random-uuid)) :seq 1 :base nil :title "bad entry" :body ""
                         :labels {"kind" "fact"} :evidence [] :actor "claude" :at "2026-11-26T00:00:00Z"}]
                (store/append! (:store nb) :revision rec (record/sign (keys/key-file) rec))
                (:entry rec))
          page #(:body (get-page nb (str "/e/" %)))
          badges #(set (re-seq #"bad signature</span>|unsigned</span>" %))]
      (is (= #{} (badges (page good))) "positive control: a verified entry carries no warning")
      (is (= #{"unsigned</span>"} (badges (page unsigned))))
      (is (= #{"bad signature</span>"} (badges (page bad))))
      (is (str/includes? (page bad) "badge bad-signature"))
      (testing "search results carry the badge too"
        (let [body (:body (get-page nb "/view" "selector=unverified"))]
          (is (str/includes? body "bad signature</span>"))
          (is (str/includes? body "unsigned</span>"))
          (is (not (str/includes? body "verified entry")))))
      (testing "the history marks the record"
        (is (str/includes? (page bad) " · bad signature"))))))

(defn- http-get
  "The status and body of the answer of the server on port to a GET of path."
  [port path]
  (let [response (.send (java.net.http.HttpClient/newHttpClient)
                        (.build (java.net.http.HttpRequest/newBuilder (java.net.URI. (str "http://127.0.0.1:" port path))))
                        (java.net.http.HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode response) :body (.body response)}))

(deftest a-slow-request-does-not-hold-up-a-fast-one
  (let [ticket "5084203b-b89a-479e-9075-02fdf34806d9"
        entered (java.util.concurrent.CountDownLatch. 1)
        release (java.util.concurrent.CountDownLatch. 1)
        nb (k/notebook {:path (str (temp/temp-dir) "/notes.db")
                        ;; the entry page waits in its ticket lookup until the test releases it
                        :tik-status (fn [id]
                                      (.countDown entered)
                                      (.await release 30 java.util.concurrent.TimeUnit/SECONDS)
                                      {:ticket id :title "slow" :current ["proven"]})})
        {:keys [entry]} (k/write! (assoc nb :tik-status nil)
                                  {:title "cites a slow ticket" :labels {"kind" "fact"} :actor "claude"
                                   :evidence [(str "tik:" ticket)]})]
    (with-server [port nb]
      (let [slow (future (http-get port (str "/e/" entry)))]
        (is (.await entered 30 java.util.concurrent.TimeUnit/SECONDS) "the slow request is running")
        (let [fast (deref (future (http-get port "/labels")) 10000 ::blocked)]
          (is (not= ::blocked fast) "the fast request answered while the slow one waits")
          (is (= 200 (:status fast)))
          (is (not (realized? slow)) "the slow request is still waiting"))
        (.countDown release)
        (is (= 200 (:status (deref slow 30000 ::timeout))))))))

(deftest every-page-carries-the-security-headers
  (let [nb (notebook)]
    (with-server [port nb]
      (let [response (.send (java.net.http.HttpClient/newHttpClient)
                            (.build (java.net.http.HttpRequest/newBuilder (java.net.URI. (str "http://127.0.0.1:" port "/"))))
                            (java.net.http.HttpResponse$BodyHandlers/ofString))
            header #(.orElse (.firstValue (.headers response) %) nil)]
        (is (= 200 (.statusCode response)))
        (is (= "nosniff" (header "X-Content-Type-Options")))
        (is (= "no-referrer" (header "Referrer-Policy")))
        (is (str/includes? (str (header "Content-Security-Policy")) "frame-ancestors 'none'"))
        (is (str/includes? (str (header "Content-Security-Policy")) "form-action 'self'"))))))

(deftest a-form-escape-that-is-not-utf-8-is-refused
  (let [nb (notebook)]
    (with-server [port nb]
      (is (= 400 (:status (http-post port "/new" "title=%FF" [["Origin" (str "http://127.0.0.1:" port)]
                                                              ["Content-Type" "application/x-www-form-urlencoded"]])))
          "a decoder that substitutes U+FFFD would have written the entry")
      (is (empty? (k/search nb "")) "nothing was written"))))

(deftest a-query-that-is-not-url-encoded-answers-400
  (let [nb (notebook)]
    (doseq [query ["selector=%zz" "selector=%FF" "selector=%ED%A0%80"]]
      (is (= 400 (:status (get-page nb "/view" query))) query))
    (is (= 200 (:status (get-page nb "/view" "selector=label%3Akind%3Dfact"))) "the positive control")))

(deftest a-busy-notebook-answers-503-with-retry-after
  (let [budget (scans/budget {:permits 1 :wait-ms 0})
        nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :scans budget})
        before (count (k/search nb ""))]
    (.acquire ^Semaphore (:semaphore budget))
    (doseq [[what response] [["/view" (get-page nb "/view" "selector=")]
                             ["/labels.edn" (get-page nb "/labels.edn")]
                             ["POST /new" (post nb "/new" {"token" "t0ken" "title" "t" "labels" "kind=fact"})]]]
      (is (= 503 (:status response)) what)
      (is (= "2" (get-in response [:headers "Retry-After"])) what))
    (.release ^Semaphore (:semaphore budget))
    (is (= before (count (k/search nb ""))) "the refused form wrote nothing")))

(deftest a-page-of-entries-renders-under-its-scan-permit
  (let [budget (scans/budget {:permits 1 :wait-ms 0})
        nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :scans budget})
        free #(.availablePermits ^Semaphore (:semaphore budget))
        markdown web/markdown
        rendered (atom [])]
    (k/write! nb {:title "t" :body "text" :labels {"kind" "fact"} :actor "claude"})
    (k/save-page! nb {:name "facts" :selector "label:kind=fact" :actor "seb"})
    (doseq [[path query] [["/view" "selector="] ["/view" "selector=&group-by=kind"] ["/p/facts"]]]
      (reset! rendered [])
      (with-redefs [web/markdown (fn [& args] (swap! rendered conj (free)) (apply markdown args))]
        (is (= 200 (:status (get-page nb path query))) path))
      (is (seq @rendered) path)
      (is (every? zero? @rendered) (str path " renders its entries while it holds the permit"))
      (is (= 1 (free)) (str path " releases the permit")))))

(deftest the-entry-page-marks-a-link-whose-source-is-retired
  (let [nb (notebook)
        {old :entry} (k/write! nb {:title "old" :labels {"kind" "fact"} :actor "claude"})
        {new :entry new-rev :revision} (k/write! nb {:title "new" :labels {"kind" "fact"} :actor "claude"})
        page #(:body (get-page nb (str "/e/" old)))]
    (k/link! nb {:source new :type "supersedes" :target old :actor "claude"})
    (is (not (str/includes? (page) "its source is retired")))
    (k/retire! nb new {:base new-rev :reason "a link set by mistake" :actor "claude"})
    (is (str/includes? (page) "its source is retired"))))

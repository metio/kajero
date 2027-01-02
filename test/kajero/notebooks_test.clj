;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.notebooks-test
  "Several notebooks served by one process: the file that names them,
   and every way a request of one notebook could reach another - a
   token, a session, a form, a reference, a search, a label count, a
   citation rank, a rate limit, a cache."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.auth :as auth]
            [kajero.core :as k]
            [kajero.derived :as derived]
            [kajero.index :as index]
            [kajero.limits :as limits]
            [kajero.metrics :as metrics]
            [kajero.notebooks :as notebooks]
            [kajero.ops :as ops]
            [kajero.sessions :as sessions]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.tokens :as tokens]
            [kajero.users :as users]
            [kajero.web :as web])
  (:import (java.nio.file Files Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)))

(use-fixtures :each temp/each)

(defn- path-of ^Path [p] (Path/of (str p) (make-array String 0)))

(defn- set-mode!
  [p mode]
  (Files/setPosixFilePermissions (path-of p) (PosixFilePermissions/fromString mode)))

;; ------------------------------------------------------------ the file

(defn- write-config!
  "Writes `v` as the notebooks file in a fresh directory, owner-only,
   and returns its path."
  [v]
  (let [p (str (temp/temp-dir) "/notebooks.edn")]
    (spit p (pr-str v))
    (set-mode! p "rw-------")
    p))

(defn- two-notebooks
  "The specs of two notebooks that share nothing."
  []
  (let [a (temp/temp-dir) b (temp/temp-dir)]
    [{:name "alpha" :dir (str a "/notes") :actors (str a "/actors") :mcp-tokens (str a "/tokens.edn")}
     {:name "beta" :dir (str b "/notes") :actors (str b "/actors") :mcp-tokens (str b "/tokens.edn")}]))

(def ^:private no-env (constantly nil))

(deftest a-file-of-notebooks-names-each-with-its-own-variables
  (let [[a b] (two-notebooks)
        p (write-config! {:kajero/notebooks 1 :notebooks [(assoc a :signing :required :rechecks "/srv/alpha/rechecks.edn"
                                                                 :anchor-dir "/srv/alpha/anchors" :anchor-witnesses "/srv/witnesses") b]})
        process {"KAJERO_PORT" "9999" "KAJERO_OIDC_USERS" "/process/users.edn" "KAJERO_RATE_PAGES" "off"}
        [na nb] (notebooks/read-config p process)]
    (is (= ["alpha" "beta"] [(:name na) (:name nb)]))
    (testing "a notebook's variables come from its own map"
      (is (= (:dir a) ((:env na) "KAJERO_DIR")))
      (is (= "required" ((:env na) "KAJERO_SIGNING")))
      (is (= (:actors b) ((:env nb) "KAJERO_ACTORS")))
      (is (= (:mcp-tokens b) ((:env nb) "KAJERO_MCP_TOKENS")))
      (is (= ["/srv/alpha/anchors" "/srv/witnesses"] (map (:env na) ["KAJERO_ANCHOR_DIR" "KAJERO_ANCHOR_WITNESSES"])))
      (is (= "/srv/alpha/rechecks.edn" ((:env na) "KAJERO_RECHECKS")) "each notebook schedules its own re-checks"))
    (testing "a variable a notebook leaves out is unset for it, never taken from the process"
      (is (nil? ((:env na) "KAJERO_DB")))
      (is (nil? ((:env na) "KAJERO_OIDC_USERS")) "the process's login allow-list is not the notebook's readers")
      (is (nil? ((:env na) "KAJERO_MCP_TOKEN_FILE")))
      (is (nil? ((:env nb) "KAJERO_RECHECKS"))))
    (testing "the server's settings come from the process"
      (is (= "9999" ((:env na) "KAJERO_PORT")))
      (is (= "off" ((:env nb) "KAJERO_RATE_PAGES"))))))

(deftest the-file-is-refused-when-it-does-not-fit
  (let [[a b] (two-notebooks)
        refused? (fn [v re]
                   (is (thrown-with-msg? clojure.lang.ExceptionInfo re
                                         (notebooks/read-config (write-config! v) no-env))
                       (pr-str v)))]
    (refused? {:kajero/notebooks 2 :notebooks [a]} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks []} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks [(assoc a :name "Alpha")]} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks [(assoc a :name "../beta")]} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks [(assoc a :name "a/b")]} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks [(assoc a :name (str/join (repeat 64 "a")))]} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks [(assoc a :mcp-token-file "/x")]} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks [(dissoc a :actors)]} #"does not fit its schema")
    (refused? {:kajero/notebooks 1 :notebooks [(assoc a :db "/x.db")]} #"exactly one of :dir and :db")
    (refused? {:kajero/notebooks 1 :notebooks [(dissoc a :dir)]} #"exactly one of :dir and :db")
    (refused? {:kajero/notebooks 1 :notebooks [a (assoc b :name "alpha")]} #"names a notebook twice"))
  (let [p (str (temp/temp-dir) "/notebooks.edn")]
    (spit p "{:kajero/notebooks 1 :notebooks [#=(eval 1)]}")
    (set-mode! p "rw-------")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"not readable EDN" (notebooks/read-config p no-env)))))

(deftest a-file-others-may-write-is-refused
  (let [p (write-config! {:kajero/notebooks 1 :notebooks (two-notebooks)})]
    (set-mode! p "rw-rw-r--")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"cannot be trusted" (notebooks/read-config p no-env)))
    (set-mode! p "rw-r--r--")
    (is (= 2 (count (notebooks/read-config p no-env))) "readable by others is fine: it holds paths, no secret"))
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not exist"
                        (notebooks/read-config (str (temp/temp-dir) "/none.edn") no-env))))

(deftest the-process-must-not-set-a-notebooks-variable
  (let [p (write-config! {:kajero/notebooks 1 :notebooks (two-notebooks)})]
    (doseq [v ["KAJERO_DIR" "KAJERO_DB" "KAJERO_ACTORS" "KAJERO_MCP_TOKENS" "KAJERO_MCP_TOKEN_FILE"
               "KAJERO_ACTOR" "KAJERO_KEY" "KAJERO_TIK_ROOT" "KAJERO_CHECKPOINT_KEY" "KAJERO_RECHECKS"]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo (re-pattern v)
                            (notebooks/read-config p {v "/somewhere"}))
          v))
    (is (= 2 (count (notebooks/read-config p {"KAJERO_OIDC_USERS" "/users.edn" "KAJERO_BIND" "127.0.0.1"})))
        "the login allow-list and the server's settings belong to the process")))

(deftest notebooks-sharing-a-file-are-refused
  (let [[a b] (two-notebooks)
        refused? (fn [b' re]
                   (is (thrown-with-msg? clojure.lang.ExceptionInfo re
                                         (notebooks/read-config (write-config! {:kajero/notebooks 1 :notebooks [a b']})
                                                                no-env))
                       (pr-str b')))]
    (refused? (assoc b :actors (:actors a)) #"must not share files: the actors file")
    (refused? (assoc b :mcp-tokens (:mcp-tokens a)) #"must not share files: the token store")
    (refused? (assoc b :dir (:dir a)) #"must not share files")
    (refused? (assoc b :dir (str (:dir a) "/inner")) #"must not share files")
    (refused? (assoc b :actors (str (:dir a) "/actors")) #"must not share files")
    (let [ck (str (temp/temp-dir) "/checkpoints")]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"must not share files: the checkpoints"
                            (notebooks/read-config
                             (write-config! {:kajero/notebooks 1
                                             :notebooks [(assoc a :checkpoint-key "/k" :checkpoint-dir ck)
                                                         (assoc b :checkpoint-key "/k" :checkpoint-dir ck)]})
                             no-env))))
    (refused? (assoc b :anchor-dir (str (:dir a) ".anchors")) #"must not share files: the anchors")
    (testing "the witnesses may be shared"
      (is (= 2 (count (notebooks/read-config (write-config! {:kajero/notebooks 1
                                                             :notebooks (mapv #(assoc % :anchor-witnesses "/w") [a b])})
                                             no-env)))))
    (refused? (assoc b :dir (str (:dir a) "/../notes")) #"must not share files")
    (testing "a link to another notebook's file is that file"
      (let [link (str (temp/temp-dir) "/actors-link")]
        (spit (:actors a) "")
        (Files/createSymbolicLink (path-of link) (path-of (:actors a)) (make-array FileAttribute 0))
        (refused? (assoc b :actors link) #"must not share files")
        (let [hard (str (temp/temp-dir) "/actors-hard")]
          (Files/createLink (path-of hard) (path-of (:actors a)))
          (refused? (assoc b :actors hard) #"must not share files"))))
    (is (= 2 (count (notebooks/read-config (write-config! {:kajero/notebooks 1 :notebooks [a b]}) no-env))))))

;; ----------------------------------------------------- per-notebook caches

(deftest each-notebook-computes-what-it-derives-itself
  (let [rec {:entry "e" :seq 1 :base nil :title "shared" :body "the same revision" :labels {"kind" "fact"}
             :evidence [] :actor "a" :at "2026-12-06T00:00:00Z"}
        open #(let [where {:dir (str (temp/temp-dir) "/" %)}]
                (store/append! (store/open where) :revision rec nil)
                (k/notebook where))
        na (open "a")
        nb (open "b")
        computed (atom 0)
        search-text derived/search-text]
    (with-redefs [derived/search-text (fn [rev] (swap! computed inc) (search-text rev))]
      (dotimes [_ 2] (is (= ["e"] (map :entry (k/search na "~shared")))))
      (is (= 1 @computed) "a notebook finds what it computed")
      (dotimes [_ 2] (is (= ["e"] (map :entry (k/search nb "~shared")))))
      (is (= 2 @computed) "another notebook does not: a hit would tell it the first holds the same revision")))
  (is (some? (index/add-record {} [:page {:name "p" :title "t" :selector "" :actor "a" :at "2026-12-06T00:00:00Z"}]))
      "a bare index state takes a record without its hash"))

;; ------------------------------------------------------------ the server

(defn- notebook-of
  "A notebook named `nb-name` signed by the actor claude with a key of its
   own, an actors file of its own and a token store of its own holding
   one token; nil without ssh-keygen."
  [nb-name]
  (when-let [key (keys/key-file)]
    (let [d (temp/temp-dir)
          actors (keys/write-actors! (str d "/actors") [["claude" key]])
          store (str d "/tokens.edn")
          nb (k/notebook {:dir (str d "/notes") :actors actors :signing :required})
          {:keys [token]} (tokens/issue! store {:actor "claude" :key key :actors actors})
          env {"KAJERO_MCP_TOKENS" store "KAJERO_ACTORS" actors "KAJERO_ACTOR" "claude" "KAJERO_KEY" key}]
      {:name nb-name :nb nb :token token :key key :actors actors :dir (str d "/notes")
       :writer {:actor "claude" :key key}
       :mcp (web/mcp-config nb #(get env %))})))

(defn- served
  "The services and server map of a server of `notebooks` without logins,
   with `extra` over each notebook and `server-extra` over the server."
  [notebooks & [server-extra]]
  (let [{:keys [services server]} (web/notebooks-server notebooks 7270 true server-extra nil)]
    {:services services :server server}))

(defn- route
  "The response of the server `s` to `request`."
  [{:keys [services server]} request]
  (web/notebooks-route services server (merge {:method "GET" :headers {}} request)))

(defn- mcp
  "The response of `s` to a JSON-RPC `body` posted to `path` with
   `token`, in the session `sid` when given."
  [s path token body & [sid]]
  (let [raw (.getBytes (json/generate-string body) "UTF-8")]
    (route s {:method "POST" :path path :raw raw :body (String. raw "UTF-8")
              :headers (cond-> {}
                         token (assoc "authorization" (str "Bearer " token))
                         sid (assoc "mcp-session-id" sid))})))

(defn- session! [s path token]
  (get-in (mcp s path token {:jsonrpc "2.0" :id 0 :method "initialize" :params {:protocolVersion "2025-11-25"}})
          [:headers "Mcp-Session-Id"]))

(defn- tool
  "The parsed result and isError of calling `tool-name` with `args` on
   `path` as the holder of `token`."
  [s path token tool-name args]
  (let [sid (session! s path token)
        r (get (json/parse-string (:body (mcp s path token {:jsonrpc "2.0" :id 1 :method "tools/call"
                                                            :params {:name tool-name :arguments args}}
                                              sid)))
               "result")]
    [(json/parse-string (get-in r ["content" 0 "text"])) (get r "isError")]))

(defn- two
  "Two served notebooks, alpha and beta, whose agents are both named
   claude; nil without ssh-keygen."
  [& [server-extra notebook-extra]]
  (when-let [a (notebook-of "alpha")]
    (let [b (notebook-of "beta")
          ns' [(merge a notebook-extra) (merge b notebook-extra)]]
      (assoc (served ns' server-extra) :a a :b b))))

(deftest a-token-of-one-notebook-is-refused-on-another
  (when-let [{:keys [a b] :as s} (two)]
    (let [initialize {:jsonrpc "2.0" :id 0 :method "initialize" :params {:protocolVersion "2025-11-25"}}
          own (mcp s "/n/alpha/mcp" (:token a) initialize)
          crossed (mcp s "/n/beta/mcp" (:token a) initialize)
          crossed-back (mcp s "/n/alpha/mcp" (:token b) initialize)
          unknown (mcp s "/n/beta/mcp" (:token (tokens/mint)) initialize)
          none (mcp s "/n/beta/mcp" nil initialize)
          nowhere (mcp s "/n/gamma/mcp" (:token a) initialize)]
      (is (= 200 (:status own)))
      (is (= "claude" (:kajero/actor own)))
      (is (= [401 401 401 401 401] (map :status [crossed crossed-back unknown none nowhere])))
      (is (apply = (map #(select-keys % [:status :headers :body]) [crossed crossed-back unknown none nowhere]))
          "another notebook's token, an unknown one, none, and a notebook that does not exist read alike")
      (is (every? #(nil? (:kajero/actor %)) [crossed crossed-back unknown nowhere])))
    (testing "the root /mcp of a server of several notebooks names nothing"
      (is (nil? (mcp s "/mcp" (:token a) {:jsonrpc "2.0" :id 0 :method "ping"}))))))

(deftest a-session-of-one-notebook-is-unknown-on-another
  (when-let [{:keys [a b] :as s} (two)]
    (let [sid (session! s "/n/alpha/mcp" (:token a))
          ping {:jsonrpc "2.0" :id 3 :method "ping"}]
      (is (= 200 (:status (mcp s "/n/alpha/mcp" (:token a) ping sid))))
      (is (= 404 (:status (mcp s "/n/beta/mcp" (:token b) ping sid)))
          "beta's agent cannot use the session alpha's agent opened, though both are named claude"))))

(deftest mcp-reads-and-writes-never-cross-notebooks
  (when-let [{:keys [a b] :as s} (two)]
    (let [[written] (tool s "/n/alpha/mcp" (:token a) "kajero_write"
                          {:title "Alpha secret: the vault code" :body "classified" :labels {"kind" "fact" "team" "red"}})
          id (get written "entry")
          rev (get written "revision")
          prefix (subs id 0 8)
          beta (fn [t args] (tool s "/n/beta/mcp" (:token b) t args))]
      (is (string? id))
      (testing "searching"
        (is (empty? (get (first (beta "kajero_search" {:selector "~vault"})) "entries")))
        (is (empty? (get (first (beta "kajero_search" {:selector "label:team=red"})) "entries")))
        (is (empty? (get (first (beta "kajero_search" {:selector (str "link=" id)})) "entries")))
        (is (empty? (get (first (beta "kajero_search" {:selector ""})) "entries")))
        (is (= 1 (count (get (first (tool s "/n/alpha/mcp" (:token a) "kajero_search" {:selector "~vault"})) "entries")))))
      (testing "reading by id or prefix"
        (doseq [ref [id prefix]]
          (let [[v err?] (beta "kajero_get" {:entry ref})]
            (is err? ref)
            (is (not (str/includes? (pr-str v) "vault")))))
        (let [nobody (str (subs id 0 9) "000000")]
          (is (= (str/replace (pr-str (beta "kajero_get" {:entry id})) id "ID")
                 (str/replace (pr-str (beta "kajero_get" {:entry nobody})) nobody "ID"))
              "an id of another notebook reads like an id nobody wrote"))
        (let [[v] (beta "kajero_history" {:entry id})]
          (is (not (str/includes? (pr-str v) "vault")))))
      (testing "the label counts"
        (let [[{labels "labels"}] (beta "kajero_labels" {})]
          (is (not (contains? labels "team")))
          (is (not (str/includes? (pr-str labels) "red")))))
      (testing "observing, revising, retiring, linking"
        (is (second (beta "kajero_observe" {:entry id :outcome "held" :evidence ["checked"]})))
        (is (second (beta "kajero_revise" {:entry id :base rev :title "taken over"})))
        (is (second (beta "kajero_retire" {:entry id :base rev :reason "gone"})))
        (let [[own] (beta "kajero_write" {:title "Beta note" :labels {"kind" "fact"}})]
          (is (second (beta "kajero_link" {:source (get own "entry") :type "see-also" :target id})))
          (is (second (beta "kajero_link" {:source id :type "see-also" :target (get own "entry")}))))
        (let [[e] (tool s "/n/alpha/mcp" (:token a) "kajero_get" {:entry id})]
          (is (= rev (get e "revision")) "alpha's entry is unchanged")
          (is (zero? (get-in e ["standing" "held"])))
          (is (empty? (get e "links")))))
      (testing "citation checks"
        (let [[v] (beta "kajero_verify_citations" {:citations [(str id "@" rev)]})]
          (is (= "unknown-entry" (get-in v ["citations" 0 "status"])))))
      (testing "the similar-entry check and the label warnings of a write"
        (let [[w] (beta "kajero_write" {:title "Alpha secret: the vault code" :labels {"kind" "fact" "team" "red"}})]
          (is (empty? (get w "similar")) "beta's write is not told about alpha's entry of the same title")
          (is (not-any? #(str/includes? % "red (") (get w "warnings")))
          (is (some #(str/includes? % "new label key team") (get w "warnings"))
              "team is new to beta, whatever alpha holds"))))))

(deftest citations-rank-only-within-their-notebook
  (when-let [{:keys [a b] :as s} (two)]
    (let [[t] (tool s "/n/alpha/mcp" (:token a) "kajero_write" {:title "Target zebra" :labels {"kind" "fact"}})
          target (get t "entry")]
      (dotimes [i 3]
        (tool s "/n/beta/mcp" (:token b) "kajero_write"
              {:title (str "Citer " i) :body (str "see [[" target "]] and [[" (subs target 0 8) "]]") :labels {"kind" "fact"}}))
      (let [[{[hit] "entries"}] (tool s "/n/alpha/mcp" (:token a) "kajero_search" {:selector "~zebra"})]
        (is (= target (get hit "entry")))
        (is (zero? (get hit "citations")) "beta's references to the id count nothing in alpha"))
      (tool s "/n/alpha/mcp" (:token a) "kajero_write"
            {:title "Alpha citer" :body (str "see [[" target "]]") :labels {"kind" "fact"}})
      (let [[{[hit] "entries"}] (tool s "/n/alpha/mcp" (:token a) "kajero_search" {:selector "~zebra"})]
        (is (= 1 (get hit "citations")) "a citation within alpha counts")))))

(defn- climb
  "The relative path from the entries/ of the flat-file notebook `from`
   to the directory of the entry `id` in the notebook `to`."
  [from to id]
  (str (.relativize (path-of (str (:dir from) "/entries")) (path-of (str (:dir to) "/entries/" id)))))

(defn- files-below
  "The paths of every file below `dir`, sorted."
  [dir]
  (->> (file-seq (io/file dir)) (filter #(.isFile ^java.io.File %)) (map str) sort vec))

(defn- page
  "The response of `s` to a GET of `path`."
  [s path & [query]]
  (route s {:path path :query query}))

(deftest a-relative-entry-id-never-climbs-into-another-notebook
  (when-let [{:keys [a b] :as s} (two)]
    (let [[written] (tool s "/n/alpha/mcp" (:token a) "kajero_write"
                          {:title "Alpha secret: the vault code" :body "classified" :labels {"kind" "fact"}})
          id (get written "entry")
          rev (get written "revision")
          ref (climb b a id)
          before (files-below (str (:dir a) "/entries"))
          beta (fn [t args] (tool s "/n/beta/mcp" (:token b) t args))]
      ;; the path resolves only through a beta/entries/ that exists
      (beta "kajero_write" {:title "Beta note" :labels {"kind" "fact"}})
      (is (str/starts-with? ref ".."))
      (is (.isDirectory (io/file (:dir b) "entries" ref)) "the path does reach alpha's entry from beta")
      (testing "kajero_history"
        (let [[v err?] (beta "kajero_history" {:entry ref})]
          (is err?)
          (is (not (str/includes? (pr-str v) "vault")))))
      (testing "kajero_observe"
        (let [[v err?] (beta "kajero_observe" {:entry ref :revision rev :outcome "held" :evidence ["checked"]})]
          (is err?)
          (is (not (str/includes? (pr-str v) "vault")))))
      (testing "the history page"
        (let [r (page s (str "/n/beta/e/" (str/replace ref "/" "%2F") "/history.edn"))]
          (is (= 400 (:status r)))
          (is (not (str/includes? (str (:body r)) "vault")))))
      (is (= before (files-below (str (:dir a) "/entries"))) "nothing was written into alpha")
      (let [[e] (tool s "/n/alpha/mcp" (:token a) "kajero_get" {:entry id})]
        (is (zero? (get-in e ["standing" "held"])))))))

(deftest pages-and-edn-reads-never-cross-notebooks
  (when-let [{:keys [a] :as s} (two)]
    (let [{id :entry} (k/write! (:nb a) {:actor "claude" :key (:key a) :title "Alpha vault"
                                         :body "classified" :labels {"kind" "fact" "team" "red"}})]
      (is (= 200 (:status (page s (str "/n/alpha/e/" id)))))
      (is (str/includes? (:body (page s (str "/n/alpha/e/" id))) "Alpha vault"))
      (let [crossed (page s (str "/n/beta/e/" id))
            never (page s (str "/n/beta/e/" (subs id 0 9) "000000"))]
        (is (= 404 (:status crossed)))
        (is (= (:body crossed) (:body never)) "an id of another notebook reads like an id nobody wrote"))
      (is (= 404 (:status (page s (str "/n/beta/e/" id ".edn")))))
      (is (= 404 (:status (page s (str "/n/beta/e/" id "/history.edn")))))
      (is (not (str/includes? (:body (page s "/n/beta/view" "selector=vault")) "vault</")))
      (is (not (str/includes? (:body (page s "/n/beta/view.edn" "selector=vault")) id)))
      (is (not (str/includes? (:body (page s "/n/beta/labels")) "team")))
      (is (not (str/includes? (:body (page s "/n/beta/labels.edn")) "team")))
      (is (not (str/includes? (:body (page s "/n/beta/")) "Alpha vault")))
      (is (str/includes? (:body (page s "/n/alpha/labels")) "team"))
      (testing "the links of a notebook's pages stay in the notebook"
        (let [html (:body (page s (str "/n/alpha/e/" id)))]
          (is (str/includes? html "action=\"/n/alpha/e/"))
          (is (str/includes? html "href=\"/n/alpha/view?selector="))
          (is (not (re-find #"(href|action)=\"/(e|view|p|labels|new|pages)\b" html))))))))

(deftest a-form-of-one-notebook-cannot-write-into-another
  (when-let [{:keys [a b] :as s} (two)]
    (let [{id :entry rev :revision} (k/write! (:nb a) {:actor "claude" :key (:key a) :title "Alpha" :labels {"kind" "fact"}})
          token-of (fn [svc] (:token (get (:services s) svc)))
          post (fn [path form] (route s {:method "POST" :path path :form form}))]
      (is (not= (token-of "alpha") (token-of "beta")) "each notebook mints its own form token")
      (testing "beta's own token on an entry of alpha"
        (let [r (post (str "/n/beta/e/" id "/observe") {"token" (token-of "beta") "outcome" "held" "revision" rev
                                                        "evidence" "x"})]
          (is (= 400 (:status r)))))
      (testing "alpha's token on beta"
        (let [r (post "/n/beta/new" {"token" (token-of "alpha") "title" "smuggled" "labels" "kind=fact"})]
          (is (= 400 (:status r)))
          (is (str/includes? (:body r) "not from this server"))))
      (is (empty? (k/search (:nb b) "")) "nothing was written into beta")
      (is (zero? (get-in (k/entry (:nb a) id) [:standing :held])) "alpha's entry was not observed")
      (testing "beta's form on beta writes into beta, redirected within it"
        (let [r (post "/n/beta/new" {"token" (token-of "beta") "title" "beta's own" "labels" "kind=fact"})]
          (is (= 303 (:status r)))
          (is (str/starts-with? (get-in r [:headers "Location"]) "/n/beta/e/"))
          (is (= 1 (count (k/search (:nb b) "")))))))))

(deftest references-to-other-notebooks-render-as-unavailable
  (when-let [{:keys [a b] :as s} (two)]
    (let [{alpha-id :entry} (k/write! (:nb a) {:actor "claude" :key (:key a) :title "Alpha" :labels {"kind" "fact"}})
          {beta-id :entry} (k/write! (:nb b) {:actor "claude" :key (:key b) :title "Beta" :labels {"kind" "fact"}})
          nobody (str (subs alpha-id 0 9) "000000")
          body (fn [ref] (str "before [[" ref "]] after"))
          render (fn [ref]
                   (let [{id :entry} (k/write! (:nb b) {:actor "claude" :key (:key b) :title (str "Citing " ref)
                                                        :body (body ref) :labels {"kind" "note"}})
                         html (:body (page s (str "/n/beta/e/" id)))]
                     (second (re-find #"(?s)<div class=\"body\">(.*?)</div>" html))))]
      (testing "an entry of the notebook links to its page"
        (let [html (render (subs beta-id 0 8))]
          (is (str/includes? html (str "<a rel=\"nofollow\" href=\"/n/beta/e/" beta-id "\">[[" (subs beta-id 0 8) "]]</a>")))
          (is (not (str/includes? html "unavailable")))))
      (testing "an entry of another notebook and an id nobody wrote render alike"
        (let [crossed (render alpha-id)
              never (render nobody)]
          (is (str/includes? crossed "<em>(unavailable)</em>"))
          (is (not (str/includes? crossed "href")))
          (is (= (str/replace crossed alpha-id "ID") (str/replace never nobody "ID")))))
      (testing "a reference in code stays code"
        (let [{id :entry} (k/write! (:nb b) {:actor "claude" :key (:key b) :title "Code"
                                             :body (str "`[[" beta-id "]]`") :labels {"kind" "note"}})
              html (:body (page s (str "/n/beta/e/" id)))]
          (is (str/includes? html (str "<code>[[" beta-id "]]</code>")))))
      (testing "an opaque kajero: reference stays text"
        (let [{id :entry} (k/write! (:nb b) {:actor "claude" :key (:key b) :title "Opaque"
                                             :body (str "kajero:alpha/" alpha-id) :labels {"kind" "note"}})
              html (:body (page s (str "/n/beta/e/" id)))]
          (is (str/includes? html (str "kajero:alpha/" alpha-id)))
          (is (not (str/includes? html "href=\"/n/alpha"))))))))

(deftest a-markdown-reference-is-resolved-only-when-asked
  (is (= "<p>see [[abcd1234]]</p>\n" (str (web/markdown "see [[abcd1234]]"))))
  (binding [web/*references* {"abcd" "abcd1234-0000-0000-0000-000000000000"}]
    (is (= "<p>see <a rel=\"nofollow\" href=\"/e/abcd1234-0000-0000-0000-000000000000\">[[abcd]]</a> and [[ffff]] <em>(unavailable)</em></p>\n"
           (str (web/markdown "see [[abcd]] and [[ffff]]"))))))

(deftest the-metrics-of-a-notebook-need-the-token-before-anything-is-said
  (let [token (str/replace (str (random-uuid) (random-uuid)) "-" "")]
    (when-let [{:keys [a] :as s} (two {:metrics-token token} {:ops nil})]
      (tool s "/n/alpha/mcp" (:token a) "kajero_search" {:selector ""})
      (let [bearer {"authorization" (str "Bearer " token)}
            get-m (fn [path & [headers]] (route s {:path path :headers (or headers {})}))]
        (is (= 401 (:status (get-m "/n/alpha/metrics"))))
        (is (= (select-keys (get-m "/n/alpha/metrics") [:status :body])
               (select-keys (get-m "/n/gamma/metrics") [:status :body]))
            "without the token a known and an unknown name answer alike")
        (is (= 200 (:status (get-m "/n/alpha/metrics" bearer))))
        (is (str/includes? (:body (get-m "/n/alpha/metrics" bearer)) "kajero_mcp_requests_total{actor=\"claude\"}"))
        (is (not (str/includes? (:body (get-m "/n/beta/metrics" bearer)) "kajero_mcp_requests_total{actor=\"claude\"}"))
            "alpha's agent is counted in alpha's registry only")
        (is (nil? (get-m "/n/gamma/metrics" bearer)))
        (is (= 200 (:status (get-m "/metrics" bearer))))
        (is (not (re-find #"(?m)^kajero_entries \d" (:body (get-m "/metrics" bearer))))
            "the server's registry has no notebook's gauges")))
    (when-let [s (two)]
      (is (nil? (route s {:path "/n/alpha/metrics"})) "no metrics token: not served, whatever the name"))))

(deftest readiness-names-no-notebook
  (when-let [s (two)]
    (let [r (route s {:path "/readyz"})]
      (is (= ["notebook" "skills" "tokens"] (map #(first (str/split % #" ")) (str/split-lines (:body r))))
          "one line per check, whatever the number of notebooks")
      (is (not (str/includes? (:body r) "alpha"))))))

(deftest rate-limits-are-kept-per-notebook
  (let [one-an-hour {:limiter (limits/limiter (limits/budgets {"KAJERO_RATE_MCP_REQUESTS" "1/h,burst=1"}))}]
    (when-let [a (notebook-of "alpha")]
      (let [b (notebook-of "beta")
            s (served [(assoc a :ops (assoc one-an-hour :metrics (metrics/registry (constantly {}))))
                       (assoc b :ops {:limiter (limits/limiter (limits/budgets {"KAJERO_RATE_MCP_REQUESTS" "1/h,burst=1"}))
                                      :metrics (metrics/registry (constantly {}))})])
            ping {:jsonrpc "2.0" :id 1 :method "initialize" :params {:protocolVersion "2025-11-25"}}]
        (is (= 200 (:status (mcp s "/n/alpha/mcp" (:token a) ping))))
        (is (= 429 (:status (mcp s "/n/alpha/mcp" (:token a) ping))) "alpha's claude spent its budget")
        (is (= 200 (:status (mcp s "/n/beta/mcp" (:token b) ping)))
            "beta's claude has a budget of its own, though it bears the same name")))))

;; ------------------------------------------------------------ logins

(defn- users-file!
  [rows]
  (let [p (str (temp/temp-dir) "/users.edn")]
    (spit p (pr-str {:users (mapv (fn [[sub actor]] {:subject sub :actor actor}) rows)}))
    (set-mode! p "rw-------")
    p))

(defn- logged-in
  "Two notebooks behind a login whose sessions store and users files the
   test controls: alice may read alpha, as ali; nobody names her in
   beta's. Returns the served server, the auth map and alice's session."
  []
  (when-let [a (notebook-of "alpha")]
    (let [b (notebook-of "beta")
          st (sessions/store {})
          auth {:settings {:public-url "https://kajero.example.org"}
                :sessions st :users (users/source (users-file! [["alice" "alice"] ["bob" "bob"]]))}
          a (assoc a :users (users/source (users-file! [["alice" "ali"]])))
          b (assoc b :users (users/source (users-file! [["bob" "bob"]])))
          {:keys [services server]} (web/notebooks-server [a b] 7270 true nil {:auth auth})
          alice (sessions/create! st {:sub "alice" :actor "alice"})]
      {:services services :server server :a a :b b :auth auth :alice alice})))

(defn- as
  [session request]
  (merge {:method "GET" :headers {"cookie" (str auth/session-cookie "=" (:id session))}} request))

(deftest a-person-reads-only-the-notebooks-that-name-them
  (when-let [{:keys [services server a alice] :as _s} (logged-in)]
    (let [{id :entry} (k/write! (:nb a) {:actor "claude" :key (:key a) :title "Alpha vault" :labels {"kind" "fact"}})
          go (fn [request] (web/notebooks-route services server request))]
      (testing "the notebooks she may read"
        (let [r (go (as alice {:path "/"}))]
          (is (= 200 (:status r)))
          (is (str/includes? (:body r) "/n/alpha/"))
          (is (not (str/includes? (:body r) "beta")))))
      (testing "alpha, as the actor alpha's users file names"
        (let [r (go (as alice {:path (str "/n/alpha/e/" id)}))]
          (is (= 200 (:status r)))
          (is (= "ali" (:kajero/actor r)))
          (is (str/includes? (:body r) "Alpha vault"))))
      (testing "beta answers as a notebook that does not exist"
        (let [denied (go (as alice {:path "/n/beta/"}))
              absent (go (as alice {:path "/n/gamma/"}))]
          (is (= 404 (:status denied)))
          (is (= (:body denied) (:body absent)))
          (is (= (:body (go (as alice {:path (str "/n/beta/e/" id ".edn")})))
                 (:body (go (as alice {:path (str "/n/gamma/e/" id ".edn")})))))))
      (testing "she cannot write into beta"
        (let [r (go (as alice {:method "POST" :path "/n/beta/new"
                               :form {"token" (:csrf alice) "title" "smuggled" "labels" "kind=fact"}}))]
          (is (= 404 (:status r)))
          (is (empty? (k/search (:nb (get services "beta")) ""))))))
    (testing "without a session every notebook path goes to the login, known or not"
      (let [go (fn [path] (web/notebooks-route services server {:method "GET" :path path :headers {}}))]
        (is (= 303 (:status (go "/n/beta/"))))
        (is (= (str/replace (get-in (go "/n/beta/") [:headers "Location"]) "beta" "X")
               (str/replace (get-in (go "/n/gamma/") [:headers "Location"]) "gamma" "X")))))))

(deftest taking-a-person-out-of-a-notebooks-users-file-ends-their-access-there
  (when-let [{:keys [services server a alice]} (logged-in)]
    (let [go (fn [request] (web/notebooks-route services server request))]
      (is (= 200 (:status (go (as alice {:path "/n/alpha/"})))))
      (let [p (get-in a [:users :path])]
        (spit p (pr-str {:users [{:subject "carol" :actor "carol"}]}))
        (set-mode! p "rw-------")
        ;; a file status that differs in nothing but its contents would
        ;; keep the cached reading; touch the time so the re-read is sure
        (Files/setLastModifiedTime (path-of p) (java.nio.file.attribute.FileTime/fromMillis 0)))
      (is (= 404 (:status (go (as alice {:path "/n/alpha/"})))))
      (is (= 200 (:status (go (as alice {:path "/"})))) "she is still logged in"))))

(deftest every-notebook-behind-a-login-needs-its-readers-and-writer
  (let [env {"KAJERO_OIDC_ISSUER" "https://id.example.org" "KAJERO_OIDC_CLIENT_ID" "kajero"
             "KAJERO_OIDC_USERS" (users-file! [["alice" "alice"]]) "KAJERO_PUBLIC_URL" "https://kajero.example.org"}
        ok {"KAJERO_ACTOR" "kajero-pages" "KAJERO_KEY" "/k" "KAJERO_OIDC_USERS" "/u"}]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"every notebook needs :oidc-users"
                          (web/site #(get env %) [#(get ok %) #(get (dissoc ok "KAJERO_OIDC_USERS") %)])))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"KAJERO_ACTOR and KAJERO_KEY"
                          (web/site #(get env %) [#(get (dissoc ok "KAJERO_KEY") %)])))
    (is (some? (:auth (web/site #(get env %) [#(get ok %)]))))))

;; ------------------------------------------------- guard and routes

(deftest mcp-paths-are-the-root-and-each-notebooks
  (is (web/mcp-path? "/mcp"))
  (is (web/mcp-path? "/n/alpha/mcp"))
  (is (not (web/mcp-path? "/n/alpha/mcp/x")))
  (is (not (web/mcp-path? "/n/Alpha/mcp")))
  (is (not (web/mcp-path? "/n/alpha/new")))
  (let [cfg (web/guard-config 7270)]
    (is (nil? (web/request-guard cfg {:method "POST" :path "/n/alpha/mcp" :headers {"host" "127.0.0.1:7270"}}))
        "an agent's POST needs no Origin")
    (is (= 403 (:status (web/request-guard cfg {:method "POST" :path "/n/alpha/new" :headers {"host" "127.0.0.1:7270"}})))
        "a form post to a notebook's pages needs this server's Origin")))

(deftest a-notebook-path-without-its-slash-is-sent-to-it
  (when-let [s (two)]
    (is (= {:status 303 :headers {"Location" "/n/alpha/"}} (select-keys (page s "/n/alpha") [:status :headers])))
    (is (= 303 (:status (page s "/n/gamma"))) "the same answer whether the name exists")
    (is (nil? (page s "/e/x")) "a single-notebook path names nothing on a server of several")
    (is (nil? (page s "/labels")))))

;; ---------------------------------------------------- through a real server

(defn- free-port []
  (with-open [s (java.net.ServerSocket. 0)] (.getLocalPort s)))

(defn- http
  [port method path & [body headers]]
  (let [^java.net.http.HttpRequest$Builder start
        (.method (java.net.http.HttpRequest/newBuilder (java.net.URI. (str "http://127.0.0.1:" port path)))
                 ^String method
                 (if body
                   (java.net.http.HttpRequest$BodyPublishers/ofString body)
                   (java.net.http.HttpRequest$BodyPublishers/noBody)))
        ^java.net.http.HttpRequest$Builder b (reduce (fn [^java.net.http.HttpRequest$Builder b [^String k ^String v]] (.header b k v))
                                                     start headers)
        ^java.net.http.HttpResponse r (.send (java.net.http.HttpClient/newHttpClient) (.build b)
                                             (java.net.http.HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode r) :body (.body r)}))

(deftest one-process-serves-several-notebooks-over-http
  (when-let [a (notebook-of "alpha")]
    (let [b (notebook-of "beta")
          port (free-port)
          server (web/start-notebooks! [a b] port true nil nil)
          init (json/generate-string {:jsonrpc "2.0" :id 0 :method "initialize" :params {:protocolVersion "2025-11-25"}})
          json-h [["Content-Type" "application/json"]]]
      (try
        (k/write! (:nb a) {:actor "claude" :key (:key a) :title "Alpha over HTTP" :labels {"kind" "fact"}})
        (is (= 200 (:status (http port "GET" "/"))))
        (is (str/includes? (:body (http port "GET" "/")) "/n/beta/"))
        (is (str/includes? (:body (http port "GET" "/n/alpha/")) "Alpha over HTTP"))
        (is (not (str/includes? (:body (http port "GET" "/n/beta/")) "Alpha over HTTP")))
        (is (= 404 (:status (http port "GET" "/n/gamma/"))))
        (is (= 404 (:status (http port "POST" "/mcp" init (conj json-h ["Authorization" (str "Bearer " (:token a))])))))
        (is (= 200 (:status (http port "POST" "/n/alpha/mcp" init (conj json-h ["Authorization" (str "Bearer " (:token a))])))))
        (is (= 401 (:status (http port "POST" "/n/beta/mcp" init (conj json-h ["Authorization" (str "Bearer " (:token a))])))))
        (is (= 200 (:status (http port "GET" "/healthz"))))
        (finally (.stop server 0))))))

(deftest the-operator-listener-serves-each-notebooks-metrics
  (let [token (str/replace (str (random-uuid) (random-uuid)) "-" "")]
    (when-let [a (notebook-of "alpha")]
      (let [served (web/notebooks-server [a] 7270 true {:metrics-token token} nil)
            bearer {"authorization" (str "Bearer " token)}]
        (is (= 200 (:status (web/ops-notebooks-route served {:method "GET" :path "/n/alpha/metrics" :headers bearer}))))
        (is (= 404 (:status (web/ops-notebooks-route served {:method "GET" :path "/n/alpha/" :headers bearer}))))
        (is (= 404 (:status (web/ops-notebooks-route served {:method "GET" :path "/n/gamma/metrics" :headers bearer}))))
        (is (= 200 (:status (web/ops-notebooks-route served {:method "GET" :path "/readyz" :headers {}}))))
        (is (not-any? #(contains? (web/ops-notebooks-route served {:method "GET" :path "/n/alpha/metrics" :headers bearer}) %)
                      [:kajero/registry :kajero/route-path]))))))

(deftest ops-route-names-strip-nothing-a-notebook-path-carries
  (is (= "other" (ops/route "/n/alpha/e/x")) "the server passes the path within the notebook for its routes")
  (is (= "entry" (ops/route "/e/x"))))

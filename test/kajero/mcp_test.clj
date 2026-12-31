;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.mcp-test
  (:require [briko.mcp.session :as session]
            [briko.skill-catalog :as sc]
            [briko.skill-manifest :as sm]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.mcp :as mcp]
            [briko.skill-catalog.tree :as tree]
            [kajero.skills :as skills]
            [kajero.test-keys :as tk]
            [kajero.test-mcp :as tm]
            [kajero.scans :as scans]
            [kajero.test-temp :as temp])
  (:import (java.net URLClassLoader)
           (java.util.concurrent Semaphore)))

(use-fixtures :each temp/each)

(defn- notebook
  "A fresh SQLite notebook in a temporary directory."
  []
  (k/notebook {:path (str (temp/temp-dir) "/notes.db")}))

(defn- call
  "The result of tool called with args on nb as claude: whether it is a tool error, and its parsed text."
  [nb tool args]
  (let [response (mcp/handle nb {:actor "claude"}
                             (json/generate-string {:jsonrpc "2.0" :id 1 :method "tools/call"
                                                    :params {:name tool :arguments args}}))
        result (:result response)]
    {:error? (:isError result)
     :value (json/parse-string (get-in result [:content 0 :text]))}))

(deftest the-server-introduces-itself-and-lists-its-tools
  (let [nb (notebook)]
    (is (= "kajero" (get-in (mcp/handle nb {} "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}")
                            [:result :serverInfo :name])))
    (is (= (count mcp/tools)
           (count (get-in (mcp/handle nb {} "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}")
                          [:result :tools]))))
    (is (nil? (mcp/handle nb {} "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")))))

(deftest an-agent-writes-observes-and-finds-an-entry
  (let [nb (notebook)
        {{:strs [entry revision]} :value} (call nb "kajero_write" {:title "CoreDNS caches for 30s"
                                                                   :labels {"kind" "fact" "system" "dns"}
                                                                   :evidence ["kubectl get cm coredns"]})]
    (is (string? entry))
    (is (false? (:error? (call nb "kajero_observe" {:entry entry :outcome "held" :evidence ["dig twice"]}))))
    (is (= [entry] (map #(get % "entry") (get (:value (call nb "kajero_search" {:selector "label:system=dns"})) "entries"))))
    (is (= "claude" (get (:value (call nb "kajero_get" {:entry entry})) "actor")))
    (testing "a stale base is refused with the current revision"
      (call nb "kajero_revise" {:entry entry :base revision :body "60s since the upgrade"})
      (let [{:keys [error? value]} (call nb "kajero_revise" {:entry entry :base revision :body "lost"})]
        (is (true? error?))
        (is (= "stale-base" (get value "refused")))
        (is (string? (get value "current")))))))

(deftest a-broken-line-answers-with-an-error-and-the-session-goes-on
  (is (= -32700 (get-in (mcp/handle (notebook) {} "not json") [:error :code]))))

(deftest data-travels-as-edn
  (let [nb (notebook)
        {{:strs [entry]} :value} (call nb "kajero_write" {:title "Nodes" :labels {"kind" "fact"}
                                                          :data_edn "[{:name \"w-1\" :cpus 8}]"})]
    (is (= "[{:name \"w-1\", :cpus 8}]" (get (:value (call nb "kajero_get" {:entry entry})) "data_edn")))
    (is (= "bad-edn" (get-in (call nb "kajero_write" {:title "x" :labels {"kind" "fact"} :data_edn "[unclosed"})
                             [:value "refused"])))))

(deftest migrations-run-over-mcp
  (let [nb (notebook)
        write (fn [args] (get-in (call nb "kajero_write" args) [:value "entry"]))
        s1 (write {:title "v1" :labels {"kind" "schema"} :data_edn "[:vector [:map [:name :string]]]"})
        s2 (write {:title "v2" :labels {"kind" "schema"} :data_edn "[:vector [:map [:host :string]]]"})
        e (write {:title "nodes" :labels {"kind" "fact" "schema" s1} :data_edn "[{:name \"w-1\"}]"})
        m (write {:title "v1 to v2" :labels {"kind" "migration"}
                  :data_edn (pr-str {:from s1 :to s2 :steps [[:rename :name :host]]})})]
    (is (= [e] (map #(get % "entry") (get-in (call nb "kajero_get" {:entry s1}) [:value "used_by"]))))
    (is (= "[{:host \"w-1\"}]" (do (call nb "kajero_migrate" {:migration m})
                                   (get-in (call nb "kajero_get" {:entry e}) [:value "data_edn"]))))))

(deftest an-unambiguous-id-prefix-reads-the-entry
  (let [nb (notebook)
        {{:strs [entry revision]} :value} (call nb "kajero_write" {:title "Short ids" :labels {"kind" "fact"}})
        short (subs entry 0 8)]
    (testing "every tool that takes an entry resolves the eight characters prose quotes"
      (is (= entry (get (:value (call nb "kajero_get" {:entry short})) "entry")))
      (is (seq (get (:value (call nb "kajero_history" {:entry short})) "records")))
      (is (false? (:error? (call nb "kajero_revise" {:entry short :base revision :body "b"}))))
      (is (false? (:error? (call nb "kajero_observe" {:entry short :outcome "held"})))))
    (testing "a prefix below four characters is not an id"
      (is (= "no-entry" (get-in (call nb "kajero_get" {:entry (subs entry 0 3)}) [:value "refused"]))))))

(deftest an-id-resolves-among-the-entries
  (let [ids ["e8da4903-1111-4000-8000-000000000000"
             "e8da4903-2222-4000-8000-000000000000"
             "f0ff7bc3-54d4-4a0e-a7bc-466b6a7b141e"]]
    (is (= (nth ids 2) (k/resolve-among ids "f0ff7bc3")) "a unique prefix")
    (is (= (nth ids 2) (k/resolve-among ids (nth ids 2))) "the full id")
    (is (nil? (k/resolve-among ids "0123abcd")) "a prefix nobody has")
    (is (nil? (k/resolve-among ids "f0f")) "fewer than four characters")
    (let [e (try (k/resolve-among ids "e8da4903") (catch clojure.lang.ExceptionInfo e e))]
      (is (= :kajero/ambiguous-id (:reason (ex-data e))))
      (is (= (set (take 2 ids)) (set (:candidates (ex-data e)))))
      (is (re-find #"e8da4903-1111" (ex-message e))))))

(deftest a-refused-call-names-the-parameter
  (let [nb (notebook)
        a (get-in (call nb "kajero_write" {:title "a" :labels {"kind" "fact"}}) [:value "entry"])
        b (get-in (call nb "kajero_write" {:title "b" :labels {"kind" "fact"}}) [:value "entry"])]
    (testing "an unexpected parameter is named, with the ones the tool takes"
      (let [{:keys [error? value]} (call nb "kajero_link" {:source a :kind "see-also" :target b})]
        (is error?)
        (is (= "unknown-parameter" (get value "refused")))
        (is (re-find #"\bkind\b" (get value "message")))
        (is (re-find #"source, target, type" (get value "message")))))
    (testing "a missing required parameter is named"
      (let [{:keys [error? value]} (call nb "kajero_link" {:source a :target b})]
        (is error?)
        (is (= "missing-parameter" (get value "refused")))
        (is (re-find #"\btype\b" (get value "message")))))
    (testing "a well-formed call still links"
      (is (false? (:error? (call nb "kajero_link" {:source a :type "see-also" :target b})))))))

(deftest several-entries-are-observed-in-one-call-over-mcp
  (let [nb (notebook)
        ids (vec (for [t ["one" "two" "three"]]
                   (get-in (call nb "kajero_write" {:title t :labels {"kind" "fact"}}) [:value "entry"])))
        {:keys [error? value]} (call nb "kajero_observe_many"
                                     {:observations [{:entry (subs (ids 0) 0 8) :outcome "held" :evidence ["book"]}
                                                     {:entry (ids 1) :outcome "held"}
                                                     {:entry (ids 2) :outcome "failed"}]})]
    (is (false? error?))
    (is (= ids (map #(get % "entry") value)))
    (is (= [1 1 nil] (map #(get-in % ["standing" "held"]) value)))
    (is (= "no-evidence" (get (nth value 2) "refused")))
    (testing "an observation naming a parameter it does not take is refused alone"
      (let [{[r] :value} (call nb "kajero_observe_many" {:observations [{:entry (ids 0) :outcom "held"}]})]
        (is (= "unknown-parameter" (get r "refused")))
        (is (re-find #"outcom" (get r "message")))))))

(deftest an-observation-is-corrected-over-mcp
  (let [nb (notebook)
        entry (get-in (call nb "kajero_write" {:title "Issuer" :labels {"kind" "fact"}}) [:value "entry"])
        wrong (get-in (call nb "kajero_observe" {:entry entry :outcome "held" :evidence ["ConfigMap missing"]})
                      [:value "observation"])
        {:keys [error?]} (call nb "kajero_observe" {:entry entry :outcome "withdrawn" :corrects wrong
                                                    :evidence ["the cause was environment=prod"]})
        got (:value (call nb "kajero_get" {:entry entry}))]
    (is (false? error?))
    (is (zero? (get-in got ["standing" "held"])))
    (is (= [[wrong "withdrawn"]] (map (juxt #(get % "observation") #(get % "correction")) (get got "corrections"))))))

(deftest a-missed-search-is-observed-over-mcp
  (let [nb (notebook)
        entry (get-in (call nb "kajero_write" {:title "45.92.49.20 is our own HAProxy" :labels {"kind" "fact"}}) [:value "entry"])
        other (get-in (call nb "kajero_write" {:title "CoreDNS caches" :labels {"kind" "fact"}}) [:value "entry"])]
    (testing "missed needs the selector"
      (let [{:keys [error? value]} (call nb "kajero_observe" {:entry entry :outcome "missed"})]
        (is (true? error?))
        (is (= "no-selector" (get value "refused")))))
    (is (false? (:error? (call nb "kajero_observe" {:entry entry :outcome "missed" :selector "etherpad lernraum"}))))
    (let [{[r] :value} (call nb "kajero_observe_many" {:observations [{:entry other :outcome "missed" :selector "~wildcard"}]})]
      (is (string? (get r "observation"))))
    (let [got (:value (call nb "kajero_get" {:entry entry}))]
      (is (zero? (get-in got ["standing" "held"])))
      (is (false? (get-in got ["standing" "disputed?"])))
      (is (= ["etherpad lernraum"] (map #(get % "selector") (get got "missed")))))
    (is (= #{entry other} (set (map #(get % "entry") (get (:value (call nb "kajero_search" {:selector "missed"})) "entries")))))))

;; ------------------------------------------------------------ paging

(defn- pages
  "Every page of kajero_search for selector at limit, following each
   next_cursor: the entry ids of each page, in order."
  [nb selector limit]
  (loop [args {:selector selector :limit limit} acc []]
    (let [{:keys [error? value]} (call nb "kajero_search" args)
          _ (is (false? error?) (pr-str value))
          acc (conj acc (mapv #(get % "entry") (get value "entries")))]
      (if-let [c (get value "next_cursor")]
        (recur (assoc args :cursor c) acc)
        acc))))

(deftest a-search-pages-its-results-in-the-order-of-one-answer
  (let [nb (notebook)
        ;; one instant for every write, so that the order of equal ranks
        ;; rests on the entry id alone
        ids (binding [k/*now* (java.time.Instant/parse "2026-12-11T10:00:00Z")]
              (mapv #(get-in (call nb "kajero_write" {:title (str "Paging fact " %) :labels {"kind" "fact"}
                                                      :body (if (even? %) "zebra zebra" "zebra")})
                             [:value "entry"])
                    (range 7)))]
    (doseq [selector ["label:kind=fact" "zebra" "zebra|paging"]]
      (testing selector
        (let [whole (mapv :entry (k/search nb selector))
              paged (pages nb selector 3)]
          (is (= (set ids) (set whole)))
          (is (= [3 3 1] (map count paged)))
          (is (= whole (vec (apply concat paged))) "the pages in turn are the one answer"))))
    (testing "a page that ends with the last result names no cursor"
      (is (= [7] (map count (pages nb "label:kind=fact" 7)))))
    (testing "an entry written between two pages neither repeats nor pushes out a result"
      (let [first-page (call nb "kajero_search" {:selector "label:kind=fact" :limit 3})
            seen (map #(get % "entry") (get-in first-page [:value "entries"]))
            _ (binding [k/*now* (java.time.Instant/parse "2026-12-11T11:00:00Z")]
                (call nb "kajero_write" {:title "Paging fact late" :labels {"kind" "fact"}}))
            rest-pages (loop [c (get-in first-page [:value "next_cursor"]) acc []]
                         (let [v (:value (call nb "kajero_search" {:selector "label:kind=fact" :limit 3 :cursor c}))
                               acc (into acc (map #(get % "entry")) (get v "entries"))]
                           (if-let [n (get v "next_cursor")] (recur n acc) acc)))]
        (is (= (set ids) (into (set seen) rest-pages)))
        (is (= 7 (+ (count seen) (count rest-pages))))))))

(deftest a-search-without-limit-answers-the-default-page
  (let [nb (notebook)]
    (dotimes [i 4] (call nb "kajero_write" {:title (str "Fact " i) :labels {"kind" "fact"}}))
    (with-redefs [mcp/page-limits {:default 3 :max 4}]
      (let [{:strs [entries next_cursor]} (:value (call nb "kajero_search" {:selector "label:kind=fact"}))]
        (is (= 3 (count entries)))
        (is (string? next_cursor)))
      (is (= 4 (count (get (:value (call nb "kajero_search" {:selector "label:kind=fact" :limit 4})) "entries"))))
      (is (= "bad-limit" (get (:value (call nb "kajero_search" {:selector "" :limit 5})) "refused"))))
    (is (= 100 (:default mcp/page-limits)))
    (is (= 500 (:max mcp/page-limits)))))

(deftest a-search-refuses-a-limit-or-cursor-it-cannot-take
  (let [nb (notebook)]
    (dotimes [i 3] (call nb "kajero_write" {:title (str "Fact " i) :labels {"kind" "fact"}}))
    (doseq [limit [0 -1 501]]
      (let [{:keys [error? value]} (call nb "kajero_search" {:selector "" :limit limit})]
        (is (true? error?) (str limit))
        (is (= "bad-limit" (get value "refused")))))
    (let [c (get-in (call nb "kajero_search" {:selector "label:kind=fact" :limit 1}) [:value "next_cursor"])]
      (is (string? c))
      (testing "with another selector"
        (let [{:keys [error? value]} (call nb "kajero_search" {:selector "" :limit 1 :cursor c})]
          (is (true? error?))
          (is (= "bad-cursor" (get value "refused")))))
      (testing "made up or damaged"
        (doseq [bad ["" "!!" "bm90IGEgY3Vyc29y"]]
          (let [{:keys [error? value]} (call nb "kajero_search" {:selector "label:kind=fact" :cursor bad})]
            (is (true? error?) bad)
            (is (= "bad-cursor" (get value "refused")) bad)))))))

(defn- every-page
  "Every page of `tool` called with `args` at `limit`, following each
   next_cursor: the value `of` reads from each page, in order."
  [nb tool args limit of]
  (loop [args (assoc args :limit limit) acc []]
    (let [{:keys [error? value]} (call nb tool args)
          _ (is (false? error?) (pr-str value))
          acc (conj acc (of value))]
      (if-let [c (get value "next_cursor")]
        (recur (assoc args :cursor c) acc)
        acc))))

(deftest a-history-pages-its-records-oldest-first
  (let [nb (notebook)
        {{:strs [entry revision]} :value} (call nb "kajero_write" {:title "Paged history" :labels {"kind" "fact"}})
        other (get-in (call nb "kajero_write" {:title "Other" :labels {"kind" "fact"}}) [:value "entry"])]
    (is (string? (reduce (fn [base i]
                           (get-in (call nb "kajero_revise" {:entry entry :base base :body (str "body " i)}) [:value "revision"]))
                         revision (range 3)))
        "every revision lands on the one before")
    (dotimes [i 2] (call nb "kajero_observe" {:entry entry :outcome "held" :evidence [(str "check " i)]}))
    (call nb "kajero_link" {:source other :type "see-also" :target entry})
    (let [whole (mapv :hash (k/history nb entry))
          paged (every-page nb "kajero_history" {:entry entry} 3 #(mapv (fn [r] (get r "hash")) (get % "records")))]
      (is (= 7 (count whole)) "four revisions, two observations and a link")
      (is (= [3 3 1] (map count paged)))
      (is (= whole (vec (apply concat paged))) "the pages in turn are the whole history"))
    (is (= 7 (count (get (:value (call nb "kajero_history" {:entry entry})) "records")))
        "a call without limit answers the default page")
    (let [c (get-in (call nb "kajero_history" {:entry entry :limit 1}) [:value "next_cursor"])]
      (is (string? c))
      (testing "a cursor belongs to its entry and its tool"
        (is (= "bad-cursor" (get-in (call nb "kajero_history" {:entry other :cursor c}) [:value "refused"])))
        (is (= "bad-cursor" (get-in (call nb "kajero_labels" {:cursor c}) [:value "refused"])))
        (is (= "bad-cursor" (get-in (call nb "kajero_search" {:selector "" :cursor c}) [:value "refused"]))))
      (testing "the eight-character id takes the cursor of the full id"
        (is (false? (:error? (call nb "kajero_history" {:entry (subs entry 0 8) :cursor c}))))))
    (doseq [limit [0 501]]
      (is (= "bad-limit" (get-in (call nb "kajero_history" {:entry entry :limit limit}) [:value "refused"]))))))

(deftest labels-page-by-key-and-value
  (let [nb (notebook)]
    (doseq [[i labels] (map-indexed vector [{"kind" "fact" "system" "dns"}
                                            {"kind" "fact" "system" "calico"}
                                            {"kind" "gotcha" "system" "dns" "a|b" "c.d"}])]
      (call nb "kajero_write" {:title (str "Label " i) :labels labels}))
    (let [paged (every-page nb "kajero_labels" {} 2 #(get % "labels"))
          merged (apply merge-with merge paged)]
      (is (= [2 2 1] (map #(reduce + (map count (vals %))) paged)) "a page counts label pairs")
      (is (= {"a|b" {"c.d" 1} "kind" {"fact" 2 "gotcha" 1} "system" {"calico" 1 "dns" 2}} merged))
      (is (= (k/labels nb) (into (sorted-map) (update-vals merged #(into (sorted-map) %))))))
    (is (= "bad-limit" (get-in (call nb "kajero_labels" {:limit 501}) [:value "refused"])))
    (is (= "bad-cursor" (get-in (call nb "kajero_labels" {:cursor "bm90IGEgY3Vyc29y"}) [:value "refused"])))))

(deftest a-migration-dry-run-pages-its-entries
  (let [nb (notebook)
        write (fn [args] (get-in (call nb "kajero_write" args) [:value "entry"]))
        s1 (write {:title "v1" :labels {"kind" "schema"} :data_edn "[:vector [:map [:name :string]]]"})
        s2 (write {:title "v2" :labels {"kind" "schema"} :data_edn "[:vector [:map [:host [:string {:min 3}]]]]"})
        es (mapv #(write {:title (str "nodes " %) :labels {"kind" "fact" "schema" s1 "n" (str %)}
                          :data_edn (pr-str [{:name (if (= 2 %) "w" (str "w-" %))}])})
                 (range 5))
        m (write {:title "v1 to v2" :labels {"kind" "migration"}
                  :data_edn (pr-str {:from s1 :to s2 :steps [[:rename :name :host]]})})
        answers (every-page nb "kajero_migrate" {:migration m :dry_run true} 2 identity)]
    (is (= [2 2 1] (map #(count (get % "entries")) answers)))
    (is (= (sort es) (mapcat #(map (fn [e] (get e "entry")) (get % "entries")) answers))
        "the pages hold every entry once, in the order of their ids")
    (is (every? #(= [5 1] [(get % "total") (get % "failed")]) answers))
    (is (= 1 (count (filter #(get % "error") (mapcat #(get % "entries") answers)))))
    (testing "a cursor belongs to its migration"
      (let [c (get (first answers) "next_cursor")]
        (is (= "bad-cursor" (get-in (call nb "kajero_migrate" {:migration s1 :dry_run true :cursor c}) [:value "refused"])))))
    (testing "a refused migration names its failures"
      (with-redefs [k/failures-named 0]
        (let [{:keys [error? value]} (call nb "kajero_migrate" {:migration m})]
          (is error?)
          (is (= "migration-failed" (get value "refused")))
          (is (str/includes? (get value "message") "1 of 5 entries do not convert: [] and 1 more")))))))

(deftest a-get-bounds-the-lists-that-grow-and-names-where-the-rest-is
  (let [nb (notebook)
        write (fn [args] (get-in (call nb "kajero_write" args) [:value "entry"]))
        target (write {:title "Linked a lot" :labels {"kind" "fact"}})
        schema (write {:title "schema" :labels {"kind" "schema"} :data_edn "[:vector :int]"})]
    (dotimes [i 3]
      (let [e (write {:title (str "Linker " i) :labels {"kind" "fact" "schema" schema} :data_edn "[1]"})]
        (call nb "kajero_link" {:source e :type "see-also" :target target})))
    (with-redefs [mcp/list-max 2]
      (let [got (:value (call nb "kajero_get" {:entry target}))]
        (is (= 2 (count (get got "links"))))
        (is (= {"total" 3 "shown" 2} (select-keys (get-in got ["truncated" "links"]) ["total" "shown"])))
        (is (str/includes? (get-in got ["truncated" "links" "more"]) "kajero_history")))
      (let [got (:value (call nb "kajero_get" {:entry schema}))]
        (is (= 2 (count (get got "used_by"))))
        (is (= 3 (get-in got ["truncated" "used_by" "total"])))
        (is (str/includes? (get-in got ["truncated" "used_by" "more"]) (str "label:schema=" schema)))))
    (testing "a list within the bound is whole and nothing is truncated"
      (let [got (:value (call nb "kajero_get" {:entry target}))]
        (is (= 3 (count (get got "links"))))
        (is (not (contains? got "truncated")))))))

(deftest a-write-bounds-its-similar-entries-and-label-warnings
  (let [nb (notebook)]
    (dotimes [i 3] (call nb "kajero_write" {:title (str "Same " i) :labels {"kind" "fact" "system" (str "s" i)}}))
    (dotimes [i 3] (call nb "kajero_write" {:title (str "Twin " i) :labels {"kind" "twin"}}))
    (with-redefs [mcp/list-max 2
                  k/warned-labels 2]
      (let [{:strs [similar truncated warnings]} (:value (call nb "kajero_write" {:title "Twin 3" :labels {"kind" "twin" "system" "new"}}))]
        (is (empty? similar) "other labels and title are not similar")
        (is (nil? truncated))
        (is (some #(str/includes? % "in use: system=s0 (1), system=s1 (1) and 1 more") warnings) (pr-str warnings)))
      (let [{:strs [similar truncated]} (:value (call nb "kajero_write" {:title "Twin 4" :labels {"kind" "twin"}}))]
        (is (= 2 (count similar)))
        (is (= 3 (get-in truncated ["similar" "total"])))))))

;; ------------------------------------------------------------ skills

(defn- staged-catalog
  "The catalog a build stages, read through a class loader as the jar is."
  []
  (let [classes (temp/temp-dir)]
    (tree/stage! "skills" classes skills/resource-root)
    (skills/from-classpath (URLClassLoader. (into-array java.net.URL [(.toURL (.toURI (io/file classes)))]) nil))))

(defn- http-transport
  "A JSON-RPC call through the streamable HTTP endpoint on /mcp, serving
   `catalog`, in a session of the handshake era."
  [nb writer catalog]
  (let [post! (tm/client (tm/endpoint nb writer {:catalog catalog}))]
    (fn [msg]
      (let [{:keys [status body]} (post! (json/generate-string msg))]
        (when (= 200 status) (json/parse-string body true))))))

(defn- keywordized
  "response as a client reads it from JSON, with keyword keys."
  [response]
  (json/parse-string (json/generate-string response) true))

(defn- with-actors-for-manifests
  "A key for claude and an actors file admitting it for manifests, or nil
   without ssh-keygen."
  []
  (when-let [{:keys [key actors]} (tk/keypair "claude")]
    (spit actors (str/replace (slurp actors) "namespaces=\"kajero\"" "namespaces=\"kajero,kajero-skill-manifest\""))
    {:key key :actors actors}))

(defn- check-skills-protocol
  "The skill as a client of one era sees it through `rpc`; the modern era
   starts with server/discover instead of initialize."
  [rpc actors & [era]]
  (let [call (fn [id method & [params]]
               (keywordized (rpc (cond-> {:jsonrpc "2.0" :id id :method method} params (assoc :params params)))))
        init (if (= :modern era)
               (:result (call 1 "server/discover" {}))
               (:result (call 1 "initialize" {:protocolVersion "2025-06-18" :capabilities {}})))]
    (when (= :modern era)
      (testing "server/discover names the revision and the server"
        (is (some #{"2026-07-28"} (:supportedVersions init)))
        (is (= "complete" (:resultType init)))
        (is (= "kajero" (get-in init [:_meta :io.modelcontextprotocol/serverInfo :name])))))
    (testing "the server declares resources and the extension next to them, and names the SKILL.md URI"
      (is (= {} (get-in init [:capabilities :resources])))
      (is (= {} (get-in init [:capabilities :extensions (keyword sc/extension-id)])))
      (is (str/includes? (:instructions init) "skill://kajero/SKILL.md")))
    (let [listed (:result (call 2 "skills/list" {}))
          [entry & more] (:skills listed)]
      (testing "skills/list"
        (is (= (when (= :modern era) "complete") (:resultType listed)) "only the modern era names the result type")
        (is (pos-int? (:ttlMs listed)))
        (is (= "public" (:cacheScope listed)))
        (is (empty? more))
        (is (= "skill://kajero/SKILL.md" (:uri entry)))
        (is (= "kajero" (get-in entry [:frontmatter :name])))
        (is (seq (get-in entry [:frontmatter :description])))
        (is (some #(= "skill://kajero/SKILL.md" (:uri %)) (:resources entry))))
      (testing "skills/get answers the same entry"
        (let [got (:result (call 3 "skills/get" {:uri "skill://kajero/SKILL.md"}))]
          (is (= (when (= :modern era) "complete") (:resultType got)))
          (is (= entry (:skill got)))))
      (testing "every manifest file reads with its digest and size"
        (doseq [{:keys [uri digest size]} (:resources entry)
                :let [read (:result (call 4 "resources/read" {:uri uri}))
                      [{:keys [text mimeType] :as c}] (:contents read)
                      b (.getBytes ^String text "UTF-8")]]
          (is (= (when (= :modern era) "complete") (:resultType read)))
          (is (= uri (:uri c)))
          (is (= "text/markdown" mimeType))
          (is (= size (alength b)))
          (is (= digest (sm/digest b)))))
      (testing "the manifest signature verifies against the actors file"
        (if actors
          (is (= {:verified? true :actor "claude"} (skills/verify-entry actors entry)))
          (is (false? (get-in entry [:_meta (keyword skills/meta-key) :signed]))))))
    (testing "an unknown skill or file is invalid params"
      (doseq [[method uri] [["skills/get" "skill://unknown/SKILL.md"]
                            ["skills/get" "skill://kajero/missing.md"]
                            ["resources/read" "skill://kajero/missing.md"]
                            ["resources/read" "skill://kajero/../kajero/SKILL.md"]
                            ["resources/read" "skill://kajero/%2e%2e/SKILL.md"]
                            ["resources/read" "skill://kajero/..%2fSKILL.md"]
                            ["resources/read" "file:///etc/passwd"]]]
        (is (= -32602 (get-in (call 5 method {:uri uri}) [:error :code])) (str method " " uri))))))

(deftest skills-are-served-over-stdio
  (let [nb (notebook)
        catalog (staged-catalog)
        {:keys [key actors]} (with-actors-for-manifests)
        writer {:actor "claude" :key key}]
    (check-skills-protocol (fn [msg] (mcp/handle nb writer nil (json/generate-string msg) {:skills catalog}))
                           actors)))

(deftest skills-are-served-over-http
  (let [nb (notebook)
        catalog (staged-catalog)
        {:keys [key actors]} (with-actors-for-manifests)]
    (check-skills-protocol (http-transport nb {:actor "claude" :key key} catalog) actors)))

(deftest a-server-without-a-key-marks-its-manifest-unsigned
  (let [nb (notebook)
        catalog (staged-catalog)]
    (doseq [rpc [(fn [msg] (mcp/handle nb {:actor "claude"} nil (json/generate-string msg) {:skills catalog}))
                 (http-transport nb {:actor "claude"} catalog)]]
      (let [m (get-in (keywordized (rpc {:jsonrpc "2.0" :id 1 :method "skills/list"}))
                      [:result :skills 0 :_meta (keyword skills/meta-key)])]
        (is (= {:format "skill-manifest-v1" :signed false :reason "the server has no signing key"} m))))))

(deftest a-client-without-the-extension-reads-the-skill-as-a-resource
  (let [nb (notebook)
        catalog (staged-catalog)
        call (fn [msg] (keywordized (mcp/handle nb {:actor "claude"} nil (json/generate-string msg) {:skills catalog})))
        listed (get-in (call {:jsonrpc "2.0" :id 1 :method "resources/list"}) [:result :resources])
        skill-md (some #(when (= "skill://kajero/SKILL.md" (:uri %)) %) listed)]
    (is (= "text/markdown" (:mimeType skill-md)))
    (is (= (alength (java.nio.file.Files/readAllBytes (.toPath (io/file "skills/kajero/SKILL.md")))) (:size skill-md)))
    (is (= (slurp "skills/kajero/SKILL.md")
           (get-in (call {:jsonrpc "2.0" :id 2 :method "resources/read" :params {:uri "skill://kajero/SKILL.md"}})
                   [:result :contents 0 :text])))
    (is (= [] (get-in (call {:jsonrpc "2.0" :id 3 :method "resources/templates/list"}) [:result :resourceTemplates])))
    (testing "the tools work as before"
      (is (= (count mcp/tools) (count (get-in (call {:jsonrpc "2.0" :id 4 :method "tools/list"}) [:result :tools]))))
      (is (false? (get-in (call {:jsonrpc "2.0" :id 5 :method "tools/call"
                                 :params {:name "kajero_labels" :arguments {}}})
                          [:result :isError]))))))

(deftest a-build-without-skills-declares-no-extension
  (let [nb (notebook)
        call (fn [msg] (keywordized (mcp/handle nb {} nil (json/generate-string msg) {:skills nil})))
        init (:result (call {:jsonrpc "2.0" :id 1 :method "initialize" :params {:protocolVersion "2025-06-18"}}))]
    (is (= {:tools {} :logging {}} (:capabilities init)))
    (is (nil? (:instructions init)))
    (doseq [[id method params] [[2 "skills/list" nil] [3 "resources/list" nil]
                                [4 "resources/read" {:uri "skill://kajero/SKILL.md"}]]]
      (is (= -32601 (get-in (call (cond-> {:jsonrpc "2.0" :id id :method method} params (assoc :params params))) [:error :code]))
          method))))

;; ---------------------------------------------------- modern revisions

(def ^:private modern-meta
  {"io.modelcontextprotocol/protocolVersion" "2026-07-28"
   "io.modelcontextprotocol/clientInfo" {"name" "test" "version" "1"}
   "io.modelcontextprotocol/clientCapabilities" {}})

(defn- modern-message
  "msg as a request of revision 2026-07-28, its _meta naming the revision, the client and its capabilities."
  [msg]
  (update msg :params #(assoc (or % {}) :_meta modern-meta)))

(defn- mirrored-headers
  "The headers a modern client sends for `msg`."
  [{:keys [method params]}]
  (cond-> {"mcp-protocol-version" ["2026-07-28"] "mcp-method" [method]}
    (#{"tools/call"} method) (assoc "mcp-name" [(:name params)])
    (#{"resources/read"} method) (assoc "mcp-name" [(:uri params)])))

(defn- http-response
  "The HTTP response of /mcp to `msg` with `headers`, serving `catalog`
   (none unless given), with its body parsed as :json. A request of the
   handshake era is sent in the session of a fresh client."
  ([nb writer msg headers] (http-response nb writer msg headers nil))
  ([nb writer msg headers catalog]
   (let [r ((tm/client (tm/endpoint nb writer {:catalog catalog})) (json/generate-string msg) headers)]
     (assoc r :json (some-> (:body r) not-empty (json/parse-string true))))))

(deftest skills-are-served-over-stdio-to-a-modern-client
  (let [nb (notebook)
        catalog (staged-catalog)
        {:keys [key actors]} (with-actors-for-manifests)
        writer {:actor "claude" :key key}]
    (check-skills-protocol (fn [msg] (mcp/handle nb writer nil (json/generate-string (modern-message msg)) {:skills catalog}))
                           actors :modern)))

(deftest skills-are-served-over-http-to-a-modern-client
  (let [nb (notebook)
        catalog (staged-catalog)
        {:keys [key actors]} (with-actors-for-manifests)
        writer {:actor "claude" :key key}]
    (check-skills-protocol (fn [msg]
                             (let [m (modern-message msg)
                                   {:keys [status json headers]} (http-response nb writer m (mirrored-headers m) catalog)]
                               (is (nil? (get headers "Mcp-Session-Id")) "a modern request mints no session")
                               (when (:error json)
                                 (is (= 200 status) "an invalid skill URI answers 200 with the error"))
                               json))
                           actors :modern)))

(deftest a-modern-request-is-checked-before-it-is-answered
  (let [nb (notebook)
        catalog (staged-catalog)
        writer {:actor "claude"}
        tools-list (modern-message {:jsonrpc "2.0" :id 1 :method "tools/list"})
        read-skill (modern-message {:jsonrpc "2.0" :id 2 :method "resources/read" :params {:uri "skill://kajero/SKILL.md"}})
        http-response (fn [nb writer msg headers] (http-response nb writer msg headers catalog))]
    (testing "the tools answer a modern client"
      (let [{:keys [status json]} (http-response nb writer tools-list (mirrored-headers tools-list))]
        (is (= 200 status))
        (is (= (count mcp/tools) (count (get-in json [:result :tools]))))
        (is (= "complete" (get-in json [:result :resultType])))))
    (testing "an unsupported revision is refused with the supported ones"
      (let [m (assoc-in tools-list [:params :_meta "io.modelcontextprotocol/protocolVersion"] "2099-01-01")
            {:keys [status json]} (http-response nb writer m (assoc (mirrored-headers m) "mcp-protocol-version" ["2099-01-01"]))]
        (is (= 400 status))
        (is (= -32022 (get-in json [:error :code])))
        (is (= "2099-01-01" (get-in json [:error :data :requested])))))
    (testing "a request without the client's capabilities is malformed"
      (let [m (update-in tools-list [:params :_meta] dissoc "io.modelcontextprotocol/clientCapabilities")
            {:keys [status json]} (http-response nb writer m (mirrored-headers m))]
        (is (= 400 status))
        (is (= -32602 (get-in json [:error :code])))))
    (testing "server/discover without a revision is malformed"
      (let [{:keys [status json]} (http-response nb writer {:jsonrpc "2.0" :id 3 :method "server/discover" :params {}}
                                                 {"mcp-method" ["server/discover"]})]
        (is (= 400 status))
        (is (= -32602 (get-in json [:error :code])))))
    (testing "headers that differ from the body are refused"
      (doseq [[why headers] [["no version header" (dissoc (mirrored-headers read-skill) "mcp-protocol-version")]
                             ["another version" (assoc (mirrored-headers read-skill) "mcp-protocol-version" ["2025-06-18"])]
                             ["another method" (assoc (mirrored-headers read-skill) "mcp-method" ["tools/list"])]
                             ["no name" (dissoc (mirrored-headers read-skill) "mcp-name")]
                             ["another name" (assoc (mirrored-headers read-skill) "mcp-name" ["skill://kajero/other.md"])]
                             ["a name sent twice" (assoc (mirrored-headers read-skill) "mcp-name" ["skill://kajero/SKILL.md" "skill://kajero/SKILL.md"])]
                             ["a bad base64 name" (assoc (mirrored-headers read-skill) "mcp-name" ["=?base64?!!!?="])]]]
        (let [{:keys [status json]} (http-response nb writer read-skill headers)]
          (is (= 400 status) why)
          (is (= -32020 (get-in json [:error :code])) why))))
    (testing "a name in the Base64 sentinel form is decoded before it is compared"
      (let [encoded (str "=?base64?" (.encodeToString (java.util.Base64/getEncoder) (.getBytes "skill://kajero/SKILL.md" "UTF-8")) "?=")
            {:keys [status json]} (http-response nb writer read-skill (assoc (mirrored-headers read-skill) "mcp-name" [encoded]))]
        (is (= 200 status))
        (is (string? (get-in json [:result :contents 0 :text])))))
    (testing "an unknown method is not found"
      (let [m (modern-message {:jsonrpc "2.0" :id 4 :method "prompts/list"})
            {:keys [status json]} (http-response nb writer m (mirrored-headers m))]
        (is (= 404 status))
        (is (= -32601 (get-in json [:error :code])))))
    (testing "a legacy client on the same endpoint is unaffected"
      (let [{:keys [status json headers]} (http-response nb writer {:jsonrpc "2.0" :id 5 :method "initialize"
                                                                    :params {:protocolVersion "2025-06-18"}} {})]
        (is (= 200 status))
        (is (= "kajero" (get-in json [:result :serverInfo :name])))
        (is (string? (get headers "Mcp-Session-Id")) "the handshake still mints a session")))))

(deftest a-modern-search-over-http-counts-for-no-session
  (let [nb (notebook)
        seen (atom [])
        sessions (atom [])
        post! (tm/client (tm/endpoint nb {:actor "claude"}
                                      {:sessions (session/registry {:new-id #(peek (swap! sessions conj (k/start-session! nb)))})}))
        legacy {:jsonrpc "2.0" :id 1 :method "tools/call" :params {:name "kajero_search" :arguments {:selector "~x"}}}
        modern (modern-message legacy)
        search (fn [m headers]
                 (with-redefs [k/search-page! (fn [_ s _ _] (swap! seen conj s) {:entries []})]
                   (post! (json/generate-string m) headers)))]
    (is (= 200 (:status (search legacy {}))))
    (is (= 200 (:status (search modern (mirrored-headers modern)))))
    (is (= [(first @sessions) nil] @seen) "the handshake session counts; a modern request carrying the header counts for none")))

(deftest a-modern-header-without-meta-is-malformed
  (let [nb (notebook)
        m {:jsonrpc "2.0" :id 1 :method "tools/list"}
        {:keys [status json]} (http-response nb {:actor "claude"} m (mirrored-headers m))]
    (is (= 400 status))
    (is (= -32602 (get-in json [:error :code])))
    (testing "without the header the same request is the handshake era"
      (let [{:keys [status json]} (http-response nb {:actor "claude"} m {})]
        (is (= 200 status))
        (is (= (count mcp/tools) (count (get-in json [:result :tools]))))))))

(deftest a-notification-runs-nothing
  (let [nb (notebook)
        write {:jsonrpc "2.0" :method "tools/call"
               :params {:name "kajero_write" :arguments {:title "written by a notification" :labels {"kind" "fact"}}}}]
    (testing "over stdio"
      (is (nil? (mcp/handle nb {:actor "claude"} (json/generate-string write)))))
    (testing "over HTTP, accepted with 202"
      (let [{:keys [status body]} (http-response nb {:actor "claude"} write {})]
        (is (= 202 status))
        (is (= "" body))))
    (testing "a modern notification that fails its checks carries the refusal's status"
      (let [m (modern-message write)]
        (is (= 400 (:status (http-response nb {:actor "claude"} m (dissoc (mirrored-headers m) "mcp-name")))))))
    (is (empty? (k/search nb "")) "no notification wrote an entry")))

(deftest a-call-the-protocol-cannot-route-is-an-invalid-params-error
  (let [nb (notebook)
        answer (fn [params] (mcp/handle nb {:actor "claude"}
                                        (json/generate-string {:jsonrpc "2.0" :id 7 :method "tools/call" :params params})))]
    (testing "an unknown tool"
      (let [r (answer {:name "kajero_delete" :arguments {}})]
        (is (= -32602 (get-in r [:error :code])))
        (is (= 7 (:id r)))
        (is (nil? (:result r)))))
    (testing "arguments that are not an object"
      (is (= -32602 (get-in (answer {:name "kajero_search" :arguments ["~x"]}) [:error :code]))))
    (testing "absent arguments are an empty object, which the tool judges"
      (is (false? (get-in (answer {:name "kajero_labels"}) [:result :isError]))))
    (testing "a refusal of a known tool is still a tool error"
      (let [r (answer {:name "kajero_get" :arguments {:entry "nope"}})]
        (is (true? (get-in r [:result :isError])))
        (is (= "no-entry" (get (json/parse-string (get-in r [:result :content 0 :text])) "refused")))))))

(deftest an-unknown-legacy-method-is-not-found
  (let [nb (notebook)
        r (mcp/handle nb {} "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"prompts/list\"}")]
    (is (= -32601 (get-in r [:error :code])))
    (is (= 3 (:id r)))))

(deftest modern-clients-may-send-the-same-id-at-once-over-http
  (let [nb (notebook)
        handler (tm/endpoint nb {:actor "claude"})
        msg (modern-message {:jsonrpc "2.0" :id 1 :method "tools/call" :params {:name "kajero_labels" :arguments {}}})
        headers (update-vals (mirrored-headers msg) first)
        calls (doall (repeatedly 8 #(future (tm/post handler (json/generate-string msg) headers))))]
    (doseq [f calls]
      (let [{:keys [status body]} (deref f 10000 {:status ::timeout})
            answer (json/parse-string body true)]
        (is (= 200 status))
        (is (= 1 (:id answer)))
        (is (contains? answer :result) "no request is refused as a duplicate of another client's")))))

(deftest a-revision-carries-a-partial-change
  (let [nb (notebook)
        {{:strs [entry revision]} :value} (call nb "kajero_write" {:title "Hub" :labels {"kind" "fact"}
                                                                   :body "intro\n\nold line\n"
                                                                   :data_edn "{:hosts [{:name \"w-1\" :cpus 8}] :note \"x\"}"})
        revise (fn [args] (call nb "kajero_revise" (merge {:entry entry} args)))
        current #(get-in (call nb "kajero_get" {:entry entry}) [:value "revision"])
        r1 (revise {:base revision
                    :data_patch_edn "[[:assoc [:hosts 0 :cpus] 16] [:append [:hosts] {:name \"w-2\"}] [:dissoc [:note]]]"
                    :body_edits [{:old_text "old line" :new_text "new line"}]
                    :body_append "appended\n"})]
    (is (false? (:error? r1)))
    (let [got (:value (call nb "kajero_get" {:entry entry}))]
      (is (= "{:hosts [{:name \"w-1\", :cpus 16} {:name \"w-2\"}]}" (get got "data_edn")))
      (is (= "intro\n\nnew line\nappended\n" (get got "body"))))
    (testing "a stale base is still refused"
      (is (= "stale-base" (get-in (revise {:base revision :body_append "y"}) [:value "refused"]))))
    (testing "an edit whose old text does not occur once changes nothing"
      (let [before (current)]
        (is (= "bad-edit" (get-in (revise {:base before :body_edits [{:old_text "absent" :new_text "z"}]}) [:value "refused"])))
        (is (= "bad-edit" (get-in (revise {:base before :body_edits [{:old_text "n" :new_text "z"}]}) [:value "refused"])))
        (is (= before (current)))))
    (testing "a patch and whole data together are refused"
      (is (= "bad-patch" (get-in (revise {:base (current) :data_edn "{}" :data_patch_edn "[]"}) [:value "refused"]))))
    (testing "a patch outside the data is refused"
      (is (= "bad-patch" (get-in (revise {:base (current) :data_patch_edn "[[:dissoc [:hosts 9]]]"}) [:value "refused"])))
      (is (= "bad-patch" (get-in (revise {:base (current) :data_patch_edn "[[:append [:hosts 0] 1]]"}) [:value "refused"])))
      (is (= "bad-patch" (get-in (revise {:base (current) :data_patch_edn "[[:frob [:a] 1]]"}) [:value "refused"]))))))

(deftest rows-are-patched-by-what-a-search-returned
  (let [nb (notebook)
        {{:strs [entry]} :value} (call nb "kajero_write" {:title "Hub" :labels {"kind" "fact"}
                                                          :data_edn "[{:id \"q1\" :status \"open\"} {:id \"q2\" :status \"open\"}]"})
        found (fn [selector] (get-in (call nb "kajero_search" {:selector selector}) [:value "entries" 0]))
        patch (fn [base ops] (call nb "kajero_revise" {:entry entry :base base :data_patch_edn (pr-str ops)}))
        data #(get-in (call nb "kajero_get" {:entry entry}) [:value "data_edn"])
        {:strs [revision rows]} (found "data:id=q2")
        id (get (first rows) "id")]
    (is (= "q2" id))
    (is (false? (:error? (patch revision [[:assoc [{:id id} :status] "done"] [:append [] {:id "q3"}]]))))
    (is (= "[{:id \"q1\", :status \"open\"} {:id \"q2\", :status \"done\"} {:id \"q3\"}]" (data)))
    (is (false? (:error? (patch (get (found "data:id=q1") "revision") [[:dissoc [{:id "q1"}]]]))))
    (is (= "[{:id \"q2\", :status \"done\"} {:id \"q3\"}]" (data)))
    (testing "a patch that does not fit is a refusal and writes nothing"
      (let [current (get (found "data:id=q2") "revision")]
        (doseq [op [[:assoc [{:id "q9"} :status] "x"] [:assoc [7 :status] "x"] [:assoc [:id :status] "x"]]]
          (is (= "bad-patch" (get-in (patch current [op]) [:value "refused"])) (pr-str op)))
        (is (= current (get (found "data:id=q2") "revision")))))))

(deftest a-row-is-named-with-the-types-the-data-holds
  (let [nb (notebook)
        {{:strs [entry revision]} :value} (call nb "kajero_write" {:title "Hub" :labels {"kind" "fact"}
                                                                   :data_edn "[{:id \"q7\" :status :open}]"})
        patch (fn [ops] (:value (call nb "kajero_revise" {:entry entry :base revision :data_patch_edn (pr-str ops)})))
        row (get-in (call nb "kajero_search" {:selector "data:id=q7"}) [:value "entries" 0 "rows" 0])]
    (is (= "open" (get row "status")) "a search shows the keyword as a string")
    (is (= "bad-patch" (get (patch [[:dissoc [{:status "open"}]]]) "refused")))
    (is (nil? (get (patch [[:assoc [{:status :open} :status] :done]]) "refused")))
    (is (= "[{:id \"q7\", :status :done}]" (get-in (call nb "kajero_get" {:entry entry}) [:value "data_edn"])))))

(deftest a-busy-notebook-refuses-with-retry-after
  (let [budget (scans/budget {:permits 1 :wait-ms 0})
        nb (assoc (notebook) :scans budget)]
    (.acquire ^Semaphore (:semaphore budget))
    (let [{:keys [error? value]} (call nb "kajero_search" {:selector ""})]
      (is (true? error?))
      (is (= "busy" (get value "refused")))
      (is (= 2 (get value "retry_after_seconds"))))
    (is (= "busy" (get-in (call nb "kajero_write" {:title "t" :labels {"kind" "fact"}}) [:value "refused"])))
    (.release ^Semaphore (:semaphore budget))
    (is (= [] (get (:value (call nb "kajero_search" {:selector ""})) "entries")) "the refused write wrote nothing")))

(deftest retiring-a-supersedes-source-warns-naming-the-target
  (let [nb (notebook)
        w #(get (:value (call nb "kajero_write" {:title % :labels {"kind" "fact"} :evidence ["echo ok"]})) "entry")
        old (w "CoreDNS caches for 30s")
        new (w "CoreDNS caches for 60s")]
    (call nb "kajero_link" {:source new :type "supersedes" :target old})
    (let [{:keys [error? value]} (call nb "kajero_retire" {:entry new :base (:revision (k/entry nb new))
                                                           :reason "a link set by mistake"})]
      (is (false? error?))
      (is (some #(str/includes? % old) (get value "warnings"))))
    (is (true? (get-in (:value (call nb "kajero_get" {:entry old})) ["links" 0 "source-retired?"])))))

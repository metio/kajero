;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.provenance-test
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.mcp :as mcp]
            [kajero.provenance :as provenance]
            [kajero.record :as record]
            [kajero.store :as store]
            [kajero.test-keys :as tk]
            [kajero.test-temp :as temp]
            [kajero.web :as web]))

(def ^:private ^:dynamic *backend* :sqlite)

(use-fixtures :each temp/each (fn [run-test] (doseq [backend [:sqlite :files]]
                                               (binding [*backend* backend]
                                                 (testing (name backend) (run-test))))))

(defn- notebook
  ([] (notebook {}))
  ([opts]
   (k/notebook (merge (if (= :files *backend*)
                        {:dir (str (temp/temp-dir) "/notes")}
                        {:path (str (temp/temp-dir) "/notes.db")})
                      opts))))

(def ^:private secret-body
  "A marker no answer of a check may carry, since a check returns no body."
  "the-body-text-only-kajero_get-returns")

(def ^:private fact
  {:title "CoreDNS caches for 30s" :body secret-body
   :labels {"kind" "fact" "system" "dns"} :data {:ttl 30} :actor "claude"})

(defn- cite [entry revision] (str entry "@" revision))

(defn- one
  "The answer of checking the single citation `c`."
  [nb c]
  (first (:citations (k/verify-citations nb [c]))))

(defn- refusal [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(defn- forged!
  "Appends a first revision with id `id` to the store directly, signed by
   `key` when given, as a git pull or a hand copy would place it."
  [nb id key r]
  (let [rec (merge {:entry id :seq 1 :base nil :title "forged" :body secret-body :labels {"kind" "fact"}
                    :evidence [] :actor "claude" :at "2026-12-01T00:00:00Z"}
                   r)]
    (store/append! (:store nb) :revision rec (when key (record/sign key rec)))
    (record/hash-of rec)))

;; ------------------------------------------------------------- grammar

(deftest the-grammar-takes-a-full-id-or-an-eight-character-prefix-and-a-full-hash
  (let [id "0d3606b0-37d9-407d-aebd-1f4872b7df05"
        h (str "sha256-" (str/join (repeat 64 "a")))]
    (is (= {:entry-ref id :revision h} (provenance/parse (cite id h))))
    (is (= {:entry-ref "0d3606b0" :revision h} (provenance/parse (cite "0d3606b0" h))))
    (is (= {:entry-ref "0d3606b0" :revision h} (provenance/parse (str "  " (str/upper-case (cite "0d3606b0" h)) "\n")))
        "surrounding whitespace is ignored and case does not matter")
    (testing "malformed citations"
      (doseq [bad [""
                   "0d3606b0"
                   (str "0d3606b" "@" h)
                   (cite id "sha256-abc")
                   (cite id (subs h 7))
                   (cite id (str h "0"))
                   (cite id (str/replace h "sha256" "sha512"))
                   (str id " @" h)
                   (str id "@" h "@" h)
                   (cite "zzzzzzzz" h)
                   (cite "-0d3606b0" h)
                   (str "[[" id "]]")
                   (str (str/join (repeat 200 " ")) (cite id h))]]
        (is (contains? (provenance/parse bad) :malformed) (pr-str bad))))
    (is (contains? (provenance/parse 42) :malformed))
    (is (contains? (provenance/parse nil) :malformed))))

(deftest a-list-splits-on-whitespace-and-commas
  (is (= ["a@b" "c@d" "e@f"] (provenance/split-list " a@b,c@d\n\te@f , ")))
  (is (= [] (provenance/split-list nil)))
  (is (= [] (provenance/split-list " , "))))

(deftest successors-name-every-revision-built-on-the-cited-one
  (let [revs [{:h "r1" :base nil} {:h "r2" :base "r1"} {:h "r3" :base "r1"} {:h "r4" :bases ["r2" "r3"]}]]
    (is (= ["r2" "r3"] (provenance/successors revs :h "r1")) "a fork shows both heads")
    (is (= ["r4"] (provenance/successors revs :h "r2")) "a revision naming several bases resolves a fork")
    (is (= [] (provenance/successors revs :h "r4")))))

;; ------------------------------------------------------- the notebook

(deftest a-current-revision-checks-as-current
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        r (k/verify-citations nb [(cite entry revision)])
        c (first (:citations r))]
    (is (= :current (:status c)))
    (is (= entry (:entry c)))
    (is (= revision (:revision c) (:current-revision c)))
    (is (= [] (:superseded-by c)))
    (is (= "claude" (:actor c)))
    (is (string? (:at c)))
    (is (= :unsigned (:signature c)) "a notebook without keys holds unsigned revisions")
    (is (false? (:signed? c)))
    (is (false? (:retired? c)))
    (is (= [] (:superseded-by-entries c)))
    (is (= {:held 0 :failed 0 :disputed? false} (select-keys (:standing c) [:held :failed :disputed?])))
    (is (false? (:intact? r)) "unsigned is not intact")
    (is (= {:current 1} (:counts r)))
    (is (string? (:checked-at r)))))

(deftest a-prefix-names-the-one-entry-it-fits
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        c (one nb (cite (subs entry 0 8) revision))]
    (is (= :current (:status c)))
    (is (= entry (:entry c)) "the answer names the full id")))

(deftest a-prefix-that-fits-several-entries-is-not-guessed
  (let [nb (notebook)
        a "abcdef01-0000-4000-8000-000000000001"
        b "abcdef01-0000-4000-8000-000000000002"
        ha (forged! nb a nil {})
        _ (forged! nb b nil {})
        c (one nb (cite "abcdef01" ha))]
    (is (= :ambiguous-entry (:status c)))
    (is (nil? (:entry c)))
    (is (not (str/includes? (pr-str c) b)) "the candidates are not listed")
    (is (= :current (:status (one nb (cite a ha)))) "the full id still checks")))

(deftest a-superseded-revision-names-what-replaced-it
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        r2 (:revision (k/revise! nb entry {:base revision :body "60s" :actor "seb"}))
        r3 (:revision (k/revise! nb entry {:base r2 :body "90s" :actor "seb"}))
        c (one nb (cite entry revision))]
    (is (= :superseded (:status c)))
    (is (= [r2] (:superseded-by c)) "the revision built directly on it")
    (is (= r3 (:current-revision c)))
    (is (= "claude" (:actor c)) "the author of the cited revision, not of the current one")
    (is (= :superseded (:status (one nb (cite entry r2)))))
    (is (= :current (:status (one nb (cite entry r3)))))))

(deftest standing-is-that-of-the-cited-revision
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        _ (k/observe! nb entry {:outcome "failed" :evidence ["dig shows 60s"] :actor "seb"})
        r2 (:revision (k/revise! nb entry {:base revision :body "60s" :actor "seb"}))
        _ (k/observe! nb entry {:outcome "held" :evidence ["dig twice"] :actor "seb"})
        old (one nb (cite entry revision))
        new (one nb (cite entry r2))]
    (is (= {:held 0 :failed 1 :disputed? true} (select-keys (:standing old) [:held :failed :disputed?])))
    (is (= {:held 1 :failed 0 :disputed? false} (select-keys (:standing new) [:held :failed :disputed?])))))

(deftest standing-is-derived-for-the-instant-asked
  (let [nb (notebook)
        {:keys [entry revision]} (binding [k/*now* (java.time.Instant/parse "2026-01-01T00:00:00Z")]
                                   (k/write! nb fact))]
    (binding [k/*now* (java.time.Instant/parse "2026-02-01T00:00:00Z")]
      (let [r (k/verify-citations nb [(cite entry revision)])]
        (is (= "2026-02-01T00:00:00Z" (:checked-at r)))
        (is (false? (get-in r [:citations 0 :standing :stale?])))))
    (binding [k/*now* (java.time.Instant/parse "2026-06-01T00:00:00Z")]
      (is (true? (get-in (one nb (cite entry revision)) [:standing :stale?]))
          "a fact unconfirmed for more than 90 days reads stale when asked later"))))

(deftest an-unknown-revision-of-a-known-entry
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        {other :entry other-rev :revision} (k/write! nb (assoc fact :title "another"))
        bogus (str "sha256-" (str/join (repeat 64 "0")))]
    (doseq [[c why] [[(cite entry bogus) "a hash no record has"]
                     [(cite entry other-rev) "the hash of another entry's revision"]]]
      (let [a (one nb c)]
        (is (= :unknown-revision (:status a)) why)
        (is (= entry (:entry a)))
        (is (= revision (:current-revision a)))
        (is (not (contains? a :signature)))
        (is (not (contains? a :standing)))))
    (is (= :current (:status (one nb (cite other other-rev)))))))

(deftest an-unknown-entry
  (let [nb (notebook)
        {:keys [revision]} (k/write! nb fact)]
    (doseq [c [(cite "11111111-2222-4333-8444-555555555555" revision)
               (cite "99999999" revision)]]
      (let [a (one nb c)]
        (is (= :unknown-entry (:status a)))
        (is (nil? (:entry a)))
        (is (= revision (:revision a)))))))

(deftest a-retired-entry-says-so
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        retirement (:revision (k/retire! nb entry {:base revision :reason "a duplicate of 0d3606b0" :actor "seb"}))
        old (one nb (cite entry revision))
        cur (k/verify-citations nb [(cite entry retirement)])]
    (is (= :superseded (:status old)) "retiring writes a revision on top")
    (is (= [retirement] (:superseded-by old)))
    (is (true? (:retired? old)))
    (is (= {:reason "a duplicate of 0d3606b0"} (:retired old)))
    (is (= :current (get-in cur [:citations 0 :status])))
    (is (true? (get-in cur [:citations 0 :retired?])))
    (is (false? (:intact? cur)))))

(deftest an-entry-another-supersedes-names-its-replacement
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        {better :entry} (k/write! nb (assoc fact :title "CoreDNS caches for 60s"))]
    (k/link! nb {:source better :type "supersedes" :target entry :actor "seb"})
    (k/link! nb {:source better :type "see-also" :target entry :actor "seb"})
    (let [c (one nb (cite entry revision))]
      (is (= :current (:status c)))
      (is (= [better] (:superseded-by-entries c)) "a see-also link supersedes nothing")
      (is (false? (provenance/intact? (assoc c :signature :verified)))))))

(deftest signature-verdicts-of-the-cited-revision
  (when-let [{:keys [key actors]} (tk/keypair "claude")]
    (let [nb (notebook {:actors actors})
          {good :entry good-rev :revision} (k/write! nb (assoc fact :key key))
          foreign-id (str (random-uuid))
          foreign-rev (forged! nb foreign-id (tk/key-file) {:title "a key the actors file does not name"})
          tampered-id (str (random-uuid))
          tampered-rec {:entry tampered-id :seq 1 :base nil :title "tampered" :body "as signed"
                        :labels {"kind" "fact"} :evidence [] :actor "claude" :at "2026-12-01T00:00:00Z"}
          changed (assoc tampered-rec :body "changed after signing")
          _ (store/append! (:store nb) :revision changed (record/sign key tampered-rec))
          r (k/verify-citations nb [(cite good good-rev)
                                    (cite foreign-id foreign-rev)
                                    (cite tampered-id (record/hash-of changed))])
          [g f t] (:citations r)]
      (is (= [:verified true] ((juxt :signature :signed?) g)))
      (is (= [:bad-signature false] ((juxt :signature :signed?) f)))
      (is (= [:bad-signature false] ((juxt :signature :signed?) t)))
      (is (= [:current :current :current] (map :status [g f t])) "a bad signature is a verdict, not an unknown revision")
      (is (true? (provenance/intact? g)))
      (is (false? (:intact? r)))
      (testing "a list of verified current citations is intact"
        (is (true? (:intact? (k/verify-citations nb [(cite good good-rev)])))))
      (testing "removing the actor turns the verdict"
        (spit actors "")
        (is (= :bad-signature (:signature (one nb (cite good good-rev)))))))))

(deftest every-citation-is-answered-in-order-on-its-own
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        r (k/verify-citations nb ["nonsense" (cite entry revision) (cite entry revision)])]
    (is (= [:malformed :current :current] (map :status (:citations r))))
    (is (= "nonsense" (get-in r [:citations 0 :citation])))
    (is (string? (get-in r [:citations 0 :message])))
    (is (= {:malformed 1 :current 2} (:counts r)))
    (testing "an over-long citation is not echoed"
      (let [c (one nb (str/join (repeat 500 "a")))]
        (is (= :malformed (:status c)))
        (is (nil? (:citation c)))))))

(deftest the-list-is-bounded
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        c (cite entry revision)]
    (is (= provenance/max-citations (count (:citations (k/verify-citations nb (vec (repeat provenance/max-citations c)))))))
    (is (= :kajero/too-many-citations (refusal #(k/verify-citations nb (vec (repeat (inc provenance/max-citations) c))))))
    (is (= :kajero/no-citations (refusal #(k/verify-citations nb []))))
    (is (= :kajero/bad-citations (refusal #(k/verify-citations nb c))) "one string is not a list")
    (is (= :kajero/bad-citations (refusal #(k/verify-citations nb [c 42]))))
    (is (= :kajero/bad-citations (refusal #(k/verify-citations nb nil))))))

(deftest a-check-returns-no-content
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        {other :entry} (k/write! nb (assoc fact :title "the other entry's title"))
        _ (k/link! nb {:source other :type "supersedes" :target entry :actor "seb"})
        r (k/verify-citations nb [(cite entry revision)])
        text (pr-str r)]
    (is (not (str/includes? text secret-body)))
    (is (not (str/includes? text "CoreDNS")))
    (is (not (str/includes? text "the other entry's title")))
    (is (not (str/includes? text "dns")) "no label")
    (is (not (str/includes? text ":ttl")) "no data")
    (is (empty? (filter #{:title :body :labels :data :evidence} (mapcat keys (:citations r)))))))

;; ------------------------------------------------------------ surfaces

(defn- call
  "The result of a tools/call of kajero_verify_citations over MCP, parsed."
  [nb args]
  (let [result (:result (mcp/handle nb {:actor "claude"}
                                    (json/generate-string {:jsonrpc "2.0" :id 1 :method "tools/call"
                                                           :params {:name "kajero_verify_citations" :arguments args}})))]
    {:error? (:isError result) :value (json/parse-string (get-in result [:content 0 :text]))}))

(deftest the-mcp-tool-answers-json
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        {:keys [error? value]} (call nb {:citations [(cite (subs entry 0 8) revision) "x@y"]})]
    (is (false? error?))
    (is (= ["current" "malformed"] (map #(get % "status") (get value "citations"))))
    (is (= entry (get-in value ["citations" 0 "entry"])))
    (is (= "unsigned" (get-in value ["citations" 0 "signature"])))
    (is (false? (get value "intact?")))
    (is (= {"current" 1 "malformed" 1} (get value "counts")))
    (testing "refusals"
      (is (= "too-many-citations" (get-in (call nb {:citations (repeat 101 "x@y")}) [:value "refused"])))
      (is (= "no-citations" (get-in (call nb {:citations []}) [:value "refused"])))
      (is (true? (:error? (call nb {}))) "citations is required")
      (is (true? (:error? (call nb {:citations "x@y"}))) "the schema takes a list only"))
    (testing "the tool is read-only"
      (let [tools (get-in (mcp/handle nb {} "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}") [:result :tools])
            t (first (filter #(= "kajero_verify_citations" (:name %)) tools))]
        (is (= {:readOnlyHint true} (:annotations t)))))))

(deftest the-http-endpoint-answers-edn
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        fetch #(web/respond nb {:actor "seb"} "t0ken" {:method "GET" :path "/citations.edn" :query %})
        ok (fetch (str "cite=" entry "%40" revision "+nonsense"))]
    (is (= 200 (:status ok)))
    (is (= [:current :malformed] (map :status (:citations (edn/read-string (:body ok))))))
    (let [refused (fetch (str "cite=" (str/join "," (repeat 101 "x@y"))))]
      (is (= 400 (:status refused)))
      (is (= "too-many-citations" (:refused (edn/read-string (:body refused))))))
    (is (= "no-citations" (:refused (edn/read-string (:body (fetch nil))))))))

(deftest the-command-line-exits-1-unless-every-citation-is-intact
  (when-let [{:keys [key actors]} (tk/keypair "claude")]
    (let [nb (notebook {:actors actors})
          {:keys [entry revision]} (k/write! nb (assoc fact :key key))
          {r2 :revision} (k/revise! nb entry {:base revision :body "60s" :actor "claude" :key key})
          ok (#'cli/run-command nb ["verify-citations" (cite entry r2)])
          stale (#'cli/run-command nb ["verify-citations" (str (cite entry r2) "," (cite entry revision))])]
      (is (true? (:intact? ok)))
      (is (zero? (:kajero/exit (meta ok))))
      (is (= [:current :superseded] (map :status (:citations stale))))
      (is (= 1 (:kajero/exit (meta stale)))))))

(deftest a-retired-superseder-no-longer-breaks-a-citation
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb fact)
        {better :entry better-rev :revision} (k/write! nb (assoc fact :title "CoreDNS caches for 60s"))
        verified #(assoc (one nb (cite entry revision)) :signature :verified)]
    (k/link! nb {:source better :type "supersedes" :target entry :actor "seb"})
    (is (= [better] (:superseded-by-entries (verified))))
    (is (false? (provenance/intact? (verified))))
    (let [{retired :revision} (k/retire! nb better {:base better-rev :reason "a link set by mistake" :actor "seb"})]
      (is (= [] (:superseded-by-entries (verified))))
      (is (true? (provenance/intact? (verified))))
      (k/restore! nb better {:base retired :actor "seb"}))
    (is (= [better] (:superseded-by-entries (verified))))
    (is (false? (provenance/intact? (verified))))))

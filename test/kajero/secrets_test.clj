;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.secrets-test
  "Every fake secret here is assembled when the test runs, from split
   prefixes and seeded random characters, so the repository holds no text
   a secret scanner would flag."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.mcp :as mcp]
            [kajero.secrets :as secrets]
            [kajero.test-temp :as temp]
            [kajero.web :as web])
  (:import (java.util Random)))

(def ^:private ^:dynamic *backend* :sqlite)

(use-fixtures :each temp/each)

(defn- notebook []
  (k/notebook (if (= :files *backend*)
                {:dir (str (temp/temp-dir) "/notes")}
                {:path (str (temp/temp-dir) "/notes.db")})))

(def ^:private upper "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
(def ^:private lower "abcdefghijklmnopqrstuvwxyz")
(def ^:private digits "0123456789")
(def ^:private alnum (str upper lower digits))
(def ^:private hex "0123456789abcdef")

(defn- chars-of
  "n characters drawn from alphabet by rng."
  [^Random rng alphabet n]
  (str/join (repeatedly n #(nth alphabet (.nextInt rng (count alphabet))))))

(defn- fakes
  "A fake secret per rule id, built from rng, each in the context its rule
   needs."
  [^Random rng]
  (let [c (partial chars-of rng)]
    {"private-key" (str "-----BEGIN OPENSSH " "PRIVATE KEY-----\n"
                        (str/join "\n" (repeatedly 4 #(c (str alnum "+/") 70)))
                        "\n-----END OPENSSH " "PRIVATE KEY-----")
     "age-secret-key" (str "AGE-SECRET" "-KEY-1" (c "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" 58))
     "aws-access-key-id" (str "AK" "IA" (c "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" 16))
     "github-token" (str "gh" "p_" (c alnum 36))
     "github-fine-grained-pat" (str "github" "_pat_" (c (str alnum "_") 82))
     "gitlab-token" (str "gl" "pat-" (c alnum 20))
     "cloudflare-origin-ca-key" (str "v1" ".0-" (c hex 24) "-" (c hex 146))
     "cloudflare-api-key" (str "CLOUDFLARE_API_TOKEN=" (c alnum 40))
     "slack-token" (str "xo" "xb-" (c digits 12) "-" (c digits 12) "-" (c alnum 24))
     "slack-webhook" (str "https://hooks" ".slack.com/services/T" (c upper 8) "/B" (c upper 8) "/" (c alnum 24))
     "jwt" (str "ey" "J" (c alnum 30) ".ey" "J" (c alnum 40) "." (c alnum 43))
     "anthropic-api-key" (str "sk-" "ant-api03-" (c alnum 93) "AA")
     "openai-api-key" (str "sk-" "proj-" (c alnum 30) "T3Blbk" "FJ" (c alnum 30))
     "npm-token" (str "np" "m_" (c alnum 36))
     "pypi-token" (str "pypi-" "AgEIcHlwaS5vcmc" (c alnum 60))
     "stripe-key" (str "sk" "_live_" (c alnum 24))
     "google-api-key" (str "AI" "za" (c alnum 35))
     "vault-token" (str "hv" "s." (c alnum 95))
     "url-password" (str "postgres://kajero:" (c alnum 16) "@db.example.org:5432/notes")}))

(defn- the-fakes [] (fakes (Random. 7)))

(defn- secret-part
  "Text inside fake that a refusal must never hold: its last 16 characters,
   which every fake draws at random."
  [fake]
  (subs fake (- (count fake) 16)))

(defn- refusal
  "The ex-data and message of the refusal f throws, nil when it throws none."
  [f]
  (try (f) nil
       (catch clojure.lang.ExceptionInfo e (assoc (ex-data e) :message (ex-message e)))))

(defn- leaks?
  "Whether x, printed, holds the secret part of fake."
  [x fake]
  (str/includes? (pr-str x) (secret-part fake)))

;; ---------------------------------------------------------------- rules

(deftest every-rule-has-a-positive-control
  (is (= (set (map :id secrets/rules)) (set (keys (the-fakes))))))

(deftest every-rule-finds-its-fake-secret
  (doseq [seed (range 20)
          [rule fake] (fakes (Random. seed))]
    (testing (str rule " seed " seed)
      (is (= [rule] (secrets/scan-text fake)))
      (is (= [rule] (secrets/scan-text (str "the output was\n  " fake "\nand nothing else")))
          "inside other text"))))

(deftest rule-ids-are-unique-and-every-rule-is-complete
  (is (apply distinct? (map :id secrets/rules)))
  (doseq [{:keys [id description keywords pattern]} secrets/rules]
    (testing id
      (is (seq description))
      (is (seq keywords))
      (is (every? #(= % (str/lower-case %)) keywords) "keywords are compared with lower-case text")
      (is (instance? java.util.regex.Pattern pattern)))))

(deftest a-keyword-in-another-case-still-reaches-the-pattern
  (let [fake (get (the-fakes) "private-key")]
    (is (= ["private-key"] (secrets/scan-text (str/replace fake "PRIVATE KEY" "private key"))))))

(deftest placeholders-and-ordinary-text-are-not-secrets
  (doseq [text ["ghp_..." "ghp_XXXXXXXXXXXXXXXXXXXX" (str "gh" "p_" (str/join (repeat 35 "x")))
                (str "AKIA" "IOSFODNN7" "EXAMPLE")
                (str "-----BEGIN OPENSSH " "PRIVATE KEY-----")
                (str "-----BEGIN OPENSSH " "PRIVATE KEY-----\n...\n-----END OPENSSH " "PRIVATE KEY-----")
                "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0\n-----END PUBLIC KEY-----"
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGfakefakefakefakefakefakefakefakefakefake claude"
                "postgres://user:${PASSWORD}@db:5432/notes" "https://user:<password>@host.example.org"
                "https://kajero:********@db.example.org" "ssh://git@github.com/metio/kajero.git"
                "https://github.com/metio/kajero/pull/60" "git@github.com:metio/kajero.git"
                "sha256-12a20320119b884c33001d03e2bcec2a44e2a65b1b18d724ca5ad3454b056051"
                "0186d5ba-7f8c-4087-9f1c-66bf3fac07d6" "tik:0186d5ba-7f8c-4087-9f1c-66bf3fac07d6"
                "the gitleaks rule is ghp_[0-9a-zA-Z]{36} and xoxb-[0-9]{10,13}"
                "CLOUDFLARE_API_TOKEN=$(pasejo secret show api/cloudflare)"
                "CF_API_TOKEN=<token from the dashboard>"
                "eyJhbGciOiJIUzI1NiJ9 is the header of a JWT"
                "kubectl get secret -n flux-system -o jsonpath='{.data.token}'"
                "AGE-SECRET-KEY-1... is where age keeps the key"]]
    (testing text
      (is (= [] (secrets/scan-text text))))))

(deftest the-aws-documentation-key-is-allowed-and-a-real-shape-is-not
  (is (= [] (secrets/scan-text (str "AKIA" "IOSFODNN7" "EXAMPLE"))))
  (is (= ["aws-access-key-id"] (secrets/scan-text (get (the-fakes) "aws-access-key-id")))))

(deftest a-low-entropy-assignment-is-not-a-cloudflare-key
  (is (= [] (secrets/scan-text (str "CLOUDFLARE_API_TOKEN=" (str/join (repeat 40 "a")))))))

(deftest a-key-header-without-key-material-is-no-key
  (let [header (str "-----BEGIN RSA " "PRIVATE KEY-----")]
    (is (= [] (secrets/scan-text (str header "\n" (str/join (repeat 20 "AB"))))))
    (is (= ["private-key"] (secrets/scan-text (str header "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n"
                                                   (chars-of (Random. 3) alnum 64))))
        "headers inside the block are skipped")
    (is (= ["private-key"] (secrets/scan-text (str header "\\n" (str/join "\\n" (repeatedly 3 #(chars-of (Random. 5) alnum 30))))))
        "escaped newlines of pasted JSON")))

(deftest every-rule-in-a-text-is-reported
  (let [fs (the-fakes)]
    (is (= ["github-token" "jwt"] (secrets/scan-text (str (get fs "jwt") " and " (get fs "github-token")))))))

;; ---------------------------------------------------------------- findings

(deftest findings-name-the-field-and-where-it-sits
  (let [fs (the-fakes)
        gh (get fs "github-token")]
    (is (= [{:field "body" :rule "github-token" :line 3}]
           (secrets/findings {"title" "fine" "body" (str "one\ntwo\nthe token " gh "\nfour")})))
    (is (= [{:field "evidence" :rule "github-token" :index 1}]
           (secrets/findings {"evidence" ["echo ok" (str "curl -H 'Authorization: token " gh "'")]})))
    (is (= [{:field "data" :rule "github-token" :path [0 :env "GH_TOKEN"]}]
           (secrets/findings {"data" [{:env {"GH_TOKEN" gh}} {:env {}}]})))
    (is (= [{:field "labels" :rule "github-token" :path ["token"]}]
           (secrets/findings {"labels" {"kind" "fact" "token" gh}})))
    (is (= [{:field "data" :rule "github-token" :path [:key]}
            {:field "data" :rule "github-token" :path [:ok]}]
           (secrets/findings {"data" {gh "x" :ok (keyword gh)}}))
        "a key that is a secret stands in its path as :key, and keywords are read by name")
    (is (= [{:field "data" :rule "github-token" :path [:key :nested]}]
           (secrets/findings {"data" {{:a 1} {:nested gh}}}))
        "so does a key that is not a plain value")
    (is (= [{:field "data" :rule "private-key" :path [:k]}]
           (secrets/findings {"data" {:k (get fs "private-key")}})))
    (is (= [] (secrets/findings {"title" nil "body" "" "data" [1 2.5 nil true #inst "2026-12-06" #uuid "0186d5ba-7f8c-4087-9f1c-66bf3fac07d6"]})))))

(deftest a-finding-and-a-refusal-never-hold-the-secret
  (doseq [[rule fake] (the-fakes)
          fields [{"body" fake} {"title" fake} {"evidence" ["ok" fake]} {"data" {:k [fake]}}
                  {"data" {fake 1}} {"labels" {"kind" fake}} {"labels" {fake "x"}}]]
    (testing (str rule " " (ffirst fields))
      (let [r (refusal #(secrets/check! fields))]
        (is (= :kajero/secret (:reason r)))
        (is (= rule (:rule r)))
        (is (= (ffirst fields) (:field r)))
        (is (not (leaks? r fake)))))))

(deftest a-refusal-names-at-most-twenty-findings
  (let [fake (get (the-fakes) "github-token")
        r (refusal #(secrets/check! {"evidence" (vec (repeat 25 fake))}))]
    (is (= 20 (count (:findings r))))
    (is (str/includes? (:message r) "and 5 more"))))

;; ---------------------------------------------------------------- write paths

(def ^:private entry
  {:title "Velero runs at 02:00" :body "From the schedule." :labels {"kind" "fact" "system" "velero"}
   :actor "claude"})

(defn- write-unchecked!
  "An entry written as if before any rule existed."
  [nb opts]
  (with-redefs [secrets/check! (constantly nil)]
    (k/write! nb opts)))

(deftest every-write-path-refuses-a-secret-and-writes-nothing
  (doseq [backend [:sqlite :files]]
    (binding [*backend* backend]
      (testing (name backend)
        (let [nb (notebook)
              fake (get (the-fakes) "github-token")
              {id :entry rev :revision} (k/write! nb entry)
              records #(count (k/history nb id))
              before (records)
              refused (fn [label f]
                        (testing label
                          (let [r (refusal f)]
                            (is (= :kajero/secret (:reason r)))
                            (is (not (leaks? r fake))))))]
          (refused "write body" #(k/write! nb (assoc entry :body fake)))
          (refused "write title" #(k/write! nb (assoc entry :title fake)))
          (refused "write labels" #(k/write! nb (assoc-in entry [:labels "owner"] fake)))
          (refused "write data" #(k/write! nb (assoc entry :data {:token fake})))
          (refused "write evidence" #(k/write! nb (assoc entry :evidence ["ok" fake])))
          (refused "write evidence as one string" #(k/write! nb (assoc entry :evidence fake)))
          (refused "revise body" #(k/revise! nb id {:base rev :body fake :actor "claude"}))
          (refused "revise data" #(k/revise! nb id {:base rev :data [fake] :actor "claude"}))
          (refused "revise evidence" #(k/revise! nb id {:base rev :evidence [fake] :actor "claude"}))
          (refused "observe evidence" #(k/observe! nb id {:outcome "failed" :evidence [fake] :actor "claude"}))
          (refused "observe selector" #(k/observe! nb id {:outcome "missed" :selector fake :actor "claude"}))
          (refused "retire reason" #(k/retire! nb id {:base rev :reason (str "leaked " fake) :actor "claude"}))
          (refused "retire evidence" #(k/retire! nb id {:base rev :reason "a probe" :evidence [fake] :actor "claude"}))
          (refused "save page intro" #(k/save-page! nb {:name "velero" :intro fake :selector "" :actor "claude"}))
          (refused "save page selector" #(k/save-page! nb {:name "velero" :selector (str "~" fake) :actor "claude"}))
          (is (= before (records)) "nothing was written for the entry")
          (is (= 1 (count (k/search nb ""))) "and no other entry")
          (is (empty? (k/pages nb)))
          (testing "restore checks its evidence"
            (let [{r2 :revision} (k/retire! nb id {:base rev :reason "a probe" :actor "claude"})]
              (refused "restore evidence" #(k/restore! nb id {:base r2 :evidence [fake] :actor "claude"})))))))))

(deftest observe-many-refuses-the-item-carrying-a-secret-alone
  (let [nb (notebook)
        fake (get (the-fakes) "slack-token")
        {a :entry} (k/write! nb entry)
        {b :entry} (k/write! nb (assoc entry :title "Velero keeps 30 days"))
        [ra rb] (k/observe-many! nb {:actor "claude"
                                     :observations [{:entry a :outcome "held" :evidence ["velero get schedules"]}
                                                    {:entry b :outcome "held" :evidence [fake]}]})]
    (is (:observation ra))
    (is (= "secret" (:refused rb)))
    (is (= {:field "evidence" :rule "slack-token"} (select-keys rb [:field :rule])))
    (is (not (leaks? rb fake)))
    (is (zero? (get-in (k/entry nb b) [:standing :held])))))

(deftest a-revision-is-judged-on-what-it-adds
  (let [nb (notebook)
        fake (get (the-fakes) "aws-access-key-id")
        {id :entry rev :revision} (write-unchecked! nb (assoc entry :body (str "key " fake) :data {:k fake}))]
    (testing "a revision that leaves the body and data alone is written"
      (let [{r2 :revision} (k/revise! nb id {:base rev :labels {"kind" "gotcha" "system" "velero"} :actor "claude"})]
        (is (string? r2))
        (testing "and so is one replacing the secret with a placeholder"
          (is (string? (:revision (k/revise! nb id {:base r2 :body "key <redacted>" :data {:k "<redacted>"}
                                                    :actor "claude"})))))))
    (testing "retiring it is not refused for what it carries"
      (let [{id2 :entry rev2 :revision} (write-unchecked! nb (assoc entry :title "second" :body fake))]
        (is (string? (:revision (k/retire! nb id2 {:base rev2 :reason "it carries a leaked key" :actor "claude"}))))))
    (testing "reads return it unchanged"
      (is (str/includes? (:body (first (k/history nb id))) fake)))))

(deftest a-migration-refuses-to-copy-a-secret-into-new-revisions
  (let [nb (notebook)
        fake (get (the-fakes) "npm-token")
        s1 (:entry (k/write! nb {:title "v1" :labels {"kind" "schema"} :data [:map [:name :string]] :actor "claude"}))
        s2 (:entry (k/write! nb {:title "v2" :labels {"kind" "schema"} :data [:map [:host :string]] :actor "claude"}))
        clean (:entry (k/write! nb {:title "clean" :labels {"kind" "fact" "schema" s1} :data {:name "w-1"} :actor "claude"}))
        leaky (:entry (write-unchecked! nb {:title "leaky" :labels {"kind" "fact" "schema" s1} :data {:name fake}
                                            :actor "claude"}))
        m (:entry (k/write! nb {:title "v1 to v2" :labels {"kind" "migration"}
                                :data {:from s1 :to s2 :steps [[:rename :name :host]]} :actor "claude"}))
        r (refusal #(k/migrate! nb m {:actor "claude"}))]
    (is (= :kajero/migration-failed (:reason r)))
    (is (= [leaky] (map :entry (:failed r))))
    (is (not (leaks? r fake)))
    (is (= 1 (count (k/history nb clean))) "nothing was written")
    (testing "a migration whose own steps carry a secret is refused when it is written"
      (is (= :kajero/secret (:reason (refusal #(k/write! nb {:title "set" :labels {"kind" "migration"}
                                                             :data {:from s1 :to s2 :steps [[:set :token fake]]}
                                                             :actor "claude"}))))))))

(deftest a-clean-write-passes-untouched
  (let [nb (notebook)
        {id :entry} (k/write! nb (assoc entry :evidence ["https://github.com/metio/kajero/pull/60"]
                                        :data [{:host "w-1" :url "postgres://kajero:${PGPASSWORD}@db/notes"}]))]
    (is (= "Velero runs at 02:00" (:title (k/entry nb id))))))

;; ---------------------------------------------------------------- surfaces

(defn- call
  [nb tool args]
  (let [result (:result (mcp/handle nb {:actor "claude"}
                                    (json/generate-string {:jsonrpc "2.0" :id 1 :method "tools/call"
                                                           :params {:name tool :arguments args}})))]
    {:error? (:isError result) :text (get-in result [:content 0 :text])}))

(deftest mcp-refuses-a-secret-with-the-field-and-rule-and-never-the-value
  (let [nb (notebook)
        fake (get (the-fakes) "jwt")
        {:keys [error? text]} (call nb "kajero_write" {:title "a token" :labels {"kind" "fact"}
                                                       :data_edn (pr-str [{:auth fake}])})
        value (json/parse-string text)]
    (is (true? error?))
    (is (= "secret" (get value "refused")))
    (is (= "data" (get value "field")))
    (is (= "jwt" (get value "rule")))
    (is (= [{"field" "data" "rule" "jwt" "path" [0 "auth"]}] (get value "findings")))
    (is (not (str/includes? text (secret-part fake))))
    (is (empty? (k/search nb "")))
    (testing "observe_many reports the item"
      (let [id (:entry (k/write! nb {:title "Velero runs at 02:00" :labels {"kind" "fact"} :actor "claude"}))
            {:keys [text]} (call nb "kajero_observe_many" {:observations [{:entry id :outcome "failed"
                                                                           :evidence [fake]}]})]
        (is (= "secret" (get (first (json/parse-string text)) "refused")) (str "the answer was " text))
        (is (not (str/includes? text (secret-part fake))))))))

(deftest a-form-carrying-a-secret-is-refused-without-echoing-it
  (let [nb (notebook)
        fake (get (the-fakes) "age-secret-key")
        {:keys [status body]} (web/respond nb {:actor "seb"} "t0ken"
                                           {:method "POST" :path "/new"
                                            :form {"token" "t0ken" "title" "age" "labels" "kind=fact"
                                                   "body" (str "the key is " fake)}})]
    (is (= 400 status))
    (is (str/includes? (str body) "age-secret-key"))
    (is (not (str/includes? (str body) (secret-part fake))))
    (is (empty? (k/search nb "")))))

(deftest the-command-line-refuses-a-secret
  (let [nb (notebook)
        fake (get (the-fakes) "url-password")
        r (refusal #(with-redefs [cli/writer (constantly {:actor "claude"})]
                      (#'cli/run-command nb ["write" "db" "--label" "kind=fact" "--evidence" fake])))]
    (is (= :kajero/secret (:reason r)))
    (is (not (leaks? r fake)))))

(deftest a-crafted-text-scans-in-linear-time
  (let [header (str "-----BEGIN RSA " "PRIVATE KEY-----\n")
        texts {"colons after a key header" (str header (str/join (repeat 200000 "a: ")))
               "a long run before the OpenAI marker" (str (str/join (repeat 300000 "sk-")) "T3Blbk" "FJ")
               "a URL user part without a host" (str/join (repeat 100000 "ab://user:passw0rdX"))
               "every keyword, over and over" (str/join (repeat 2000 (str/join " " (mapcat :keywords secrets/rules))))}]
    (doseq [[label text] texts]
      (testing label
        (let [start (System/nanoTime)]
          (secrets/scan-text text)
          (is (< (/ (- (System/nanoTime) start) 1e9) 5.0)))))))

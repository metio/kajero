;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.cli-test
  (:require [briko.composite.signers :as signers]
            [cheshire.core :as json]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.checkpoint :as checkpoint]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.skills :as skills]
            [kajero.test-keys :as tk]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(defn- notebook
  "A fresh SQLite notebook in a temporary directory."
  []
  (k/notebook {:path (str (temp/temp-dir) "/notes.db")}))

(deftest observe-many-reads-its-observations-as-edn-from-stdin
  (let [nb (notebook)
        a (:entry (k/write! nb {:title "one" :labels {"kind" "fact"} :actor "seb"}))
        b (:entry (k/write! nb {:title "two" :labels {"kind" "fact"} :actor "seb"}))
        results (with-redefs [cli/writer (constantly {:actor "claude"})]
                  (with-in-str (pr-str [{:entry a :outcome "held" :evidence ["book"]}
                                        {:entry b :outcome "held"}])
                    (#'cli/run-command nb ["observe-many" "-"])))]
    (is (= [a b] (mapv :entry results)))
    (is (= [1 1] (mapv #(get-in (k/entry nb %) [:standing :held]) [a b])))))

(deftest observe-records-a-missed-search-with-its-selector
  (let [nb (notebook)
        a (:entry (k/write! nb {:title "45.92.49.20 is our own HAProxy" :labels {"kind" "fact"} :actor "seb"}))]
    (with-redefs [cli/writer (constantly {:actor "claude"})]
      (#'cli/run-command nb ["observe" a "missed" "--selector" "etherpad lernraum"]))
    (is (= [a] (map :entry (k/search nb "missed"))))
    (is (= ["etherpad lernraum"] (map :selector (:missed (k/entry nb a)))))
    (is (zero? (get-in (k/entry nb a) [:standing :held])))))

(deftest skill-verify-checks-the-signature-and-the-files
  (if-let [{:keys [key actors]} (tk/keypair "claude")]
    (let [_ (spit actors (str/replace (slurp actors) "namespaces=\"kajero\"" "namespaces=\"kajero,kajero-skill-manifest\""))
          catalog (skills/from-directory "skills")
          signed {:skills (skills/signed-entries catalog {:actor "claude" :key key})}
          response-file (str (temp/temp-dir) "/list.json")
          env {"KAJERO_ACTORS" actors}
          verify (fn [& args] (#'cli/skill-command env (into ["verify"] args)))]
      (spit response-file (json/generate-string {:jsonrpc "2.0" :id 1 :result signed}))
      (testing "a skills/list response verifies, and so do the repository's files"
        (let [r (verify response-file "--root" "skills")]
          (is (= [{:verified? true :actor "claude" :uri "skill://kajero/SKILL.md" :files-differ []}] r))
          (is (zero? (:kajero/exit (meta r))))))
      (testing "files that differ from the manifest fail"
        (let [root (temp/temp-dir)]
          (.mkdirs (java.io.File. ^String root "kajero"))
          (spit (str root "/kajero/SKILL.md") "changed")
          (let [r (verify response-file "--root" root)]
            (is (= [{:uri "skill://kajero/SKILL.md" :reason :mismatch}] (:files-differ (first r))))
            (is (= 1 (:kajero/exit (meta r)))))))
      (testing "a tampered manifest fails"
        (spit response-file (json/generate-string (update-in signed [:skills 0 :resources 0 :size] inc)))
        (let [r (verify response-file)]
          (is (= :bad-signature (:reason (first r))))
          (is (= 1 (:kajero/exit (meta r))))))
      (testing "an unsigned manifest fails"
        (spit response-file (json/generate-string {:skills (skills/signed-entries catalog {})}))
        (is (= :unsigned (:reason (first (verify response-file))))))
      (testing "stdin, as EDN"
        (let [r (with-in-str (pr-str (first (:skills signed))) (verify "-"))]
          (is (:verified? (first r))))))
    (println "skipped: no ssh-keygen")))

(deftest skill-manifest-prints-the-served-entries-marked-unsigned-without-a-key
  (let [[entry] (#'cli/skill-command {} (delay (skills/from-directory "skills")) ["manifest"])]
    (is (= "skill://kajero/SKILL.md" (:uri entry)))
    (is (false? (get-in entry [:_meta skills/meta-key :signed])))))

(deftest skill-manifest-refuses-a-build-without-skills
  (is (= :kajero/no-skills
         (try (#'cli/skill-command {} (delay nil) ["manifest"])
              (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))))

(deftest skill-verify-reads-a-listing-as-strict-json
  (let [verify (fn [text] (with-in-str text (#'cli/skill-command {} ["verify" "-"])))]
    (testing "control: an empty listing reads"
      (is (= [] (verify "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"skills\":[]}}"))))
    (testing "a listing naming a key twice is neither JSON nor EDN"
      (is (= :kajero/bad-edn
             (try (verify "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"skills\":[]},\"result\":{\"skills\":[]}}")
                  (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))))))

;; ------------------------------------------------------------ argv parsing

(defn- refusal
  "The message of the refusal (f), or nil when it returns."
  [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (ex-message e))))

(deftest repeated-label-and-evidence-are-collected
  (let [nb (notebook)
        {:keys [entry]} (with-redefs [cli/writer (constantly {:actor "seb"})]
                          (#'cli/run-command nb ["write" "two labels" "--label" "kind=fact" "--label=system=calico"
                                                 "--evidence" "one" "--evidence" "two"]))
        e (k/entry nb entry)]
    (is (= {"kind" "fact" "system" "calico"} (:labels e)))
    (is (= ["one" "two"] (:evidence e)))))

(deftest a-value-starting-with-a-dash-is-written-with-equals
  (let [nb (notebook)
        {:keys [entry]} (with-redefs [cli/writer (constantly {:actor "seb"})]
                          (#'cli/run-command nb ["write" "a list" "--body=- item" "--label" "kind=fact"]))]
    (is (= "- item" (:body (k/entry nb entry))))
    (testing "the next token is not taken as the value"
      (is (str/starts-with? (refusal #(#'cli/run-command nb ["write" "a list" "--body" "- item" "--label" "kind=fact"]))
                            "--body needs a value; write --body=VALUE")))))

(deftest a-positional-starting-with-a-dash-follows-the-double-dash
  (let [nb (notebook)
        title "-Dorg.sqlite.lib.path=/nonexistent"
        {:keys [entry]} (with-redefs [cli/writer (constantly {:actor "seb"})]
                          (#'cli/run-command nb ["write" "--label" "kind=fact" "--" title]))]
    (is (= title (:title (k/entry nb entry))))
    (is (str/starts-with? (refusal #(#'cli/run-command nb ["write" title "--label" "kind=fact"]))
                          "unknown option -Dorg.sqlite.lib.path"))))

(deftest a-lone-dash-reads-the-value-from-stdin
  (let [nb (notebook)
        {:keys [entry]} (with-redefs [cli/writer (constantly {:actor "seb"})]
                          (with-in-str "from stdin"
                            (#'cli/run-command nb ["write" "stdin" "--body" "-" "--label" "kind=fact"])))]
    (is (= "from stdin" (:body (k/entry nb entry))))))

(deftest the-command-line-refuses-what-no-command-reads
  (let [nb (notebook)
        run #(refusal (fn [] (#'cli/run-command nb %)))]
    (testing "an unknown option, naming the command's usage"
      (let [m (run ["write" "t" "--lable" "kind=fact"])]
        (is (str/starts-with? m "unknown option --lable; did you mean --label?"))
        (is (str/includes? m "usage: kajero write TITLE [--body B]"))))
    (testing "an option of another command"
      (is (str/starts-with? (run ["write" "t" "--base" "r" "--label" "kind=fact"]) "unknown option --base")))
    (testing "a repeated single option"
      (is (str/starts-with? (run ["revise" "x" "--base" "a" "--base" "b"]) "--base may be given only once")))
    (testing "a trailing option without a value"
      (is (str/starts-with? (run ["revise" "x" "--base"]) "--base needs a value")))
    (testing "more positionals than the command takes"
      (is (str/starts-with? (run ["get" "a" "b"]) "kajero get takes at most 1 argument"))
      (is (str/starts-with? (run ["labels" "x"]) "kajero labels takes at most 0 arguments")))
    (testing "an unknown command names the nearest and lists the usage"
      (let [m (run ["serch" "x"])]
        (is (str/starts-with? m "unknown command serch; did you mean search?"))
        (is (str/includes? m "Commands:"))))
    (testing "no command"
      (is (str/starts-with? (run []) "kajero needs a command")))
    (testing "an unknown or missing skill command"
      (is (str/starts-with? (refusal #(#'cli/skill-command {} ["verfy"])) "unknown command verfy; did you mean verify?"))
      (is (str/starts-with? (refusal #(#'cli/skill-command {} [])) "kajero skill needs a command")))
    (testing "an unknown word is shown printable"
      (is (not (str/includes? (run ["se\u001b[2Jrch"]) "\u001b"))))
    (testing "--since and --min are held to a day and a count, never selector text"
      (is (str/starts-with? (run ["usage" "--since" "2026-11-01 label:x"]) "--since does not accept the value"))
      (is (str/starts-with? (run ["usage" "--min" "0"]) "--min does not accept the value"))
      (is (str/starts-with? (run ["usage" "--min" "3 x"]) "--min does not accept the value")))
    (testing "no refusal echoes an option value"
      (is (not (str/includes? (run ["usage" "--since" "s3cret-value"]) "s3cret"))))))

(deftest a-refused-command-line-opens-no-notebook
  (let [dir (temp/temp-dir)
        {:keys [exit err]} (sh/sh "java" "-cp" (System/getProperty "java.class.path")
                                  "clojure.main" "-m" "kajero.cli" "write" "t" "--lable" "kind=fact"
                                  :env (assoc (into {} (System/getenv)) "KAJERO_DIR" (str dir "/nb")))]
    (is (= 1 exit))
    (is (str/includes? err "unknown option --lable"))
    (is (not (.exists (java.io.File. (str dir "/nb")))))))

(deftest the-usage-names-every-command-and-option-the-parser-reads
  (let [usage @#'cli/usage]
    (doseq [{:keys [path options]} @#'cli/commands]
      (is (str/includes? usage (str "  " (str/join " " path))) (pr-str path))
      (doseq [o options
              :let [switch? (= :boolean (:coerce (get @#'cli/option-specs o)))]]
        (is (str/includes? usage (str "[--" (name o) (if switch? "]" " "))) (pr-str [path o]))))))

(deftest get-takes-verify-as-a-switch
  (let [nb (notebook)
        {:keys [entry]} (with-redefs [cli/writer (constantly {:actor "seb"})]
                          (#'cli/run-command nb ["write" "t" "--label" "kind=fact"]))]
    (is (= entry (:entry (#'cli/run-command nb ["get" "--verify" entry]))))
    (is (= entry (:entry (#'cli/run-command nb ["get" entry]))))
    (is (= [true] (mapv #(get (nth (#'cli/parse %) 2) :verify) [["get" "--verify" "x"]])))
    (is (not (get (nth (#'cli/parse ["get" "x"]) 2) :verify)))))

(deftest key-generate-writes-an-owner-only-composite-key
  (let [d (temp/temp-dir)
        f (str d "/checkpoint.pem")
        {:keys [file public-key fingerprint] :as r} (#'cli/run-key (#'cli/parse ["key" "generate" f]))]
    (is (= f file))
    (is (= "rw-------" (java.nio.file.attribute.PosixFilePermissions/toString
                        (java.nio.file.Files/getPosixFilePermissions (.toPath (java.io.File. f))
                                                                     (make-array java.nio.file.LinkOption 0)))))
    (is (str/ends-with? public-key " kajero-checkpoint"))
    (is (= fingerprint (signers/fingerprint (signers/parse-public-key-line public-key))))
    (is (= #{:file :public-key :fingerprint} (set (keys r))) "no notebook is opened")
    (testing "the printed line pins the key that signs"
      (is (= "mldsa87-p384" (:key-type (:config (checkpoint/prepare {:dir d :key f :pubkey public-key} ""))))))
    (testing "an existing file and a symbolic link are refused"
      (is (= :kajero/key-exists (:reason (ex-data (try (cli/key-generate! f) nil (catch clojure.lang.ExceptionInfo e e))))))
      (let [link (str d "/link.pem")]
        (java.nio.file.Files/createSymbolicLink (.toPath (java.io.File. link)) (.toPath (java.io.File. (str d "/nowhere")))
                                                (make-array java.nio.file.attribute.FileAttribute 0))
        (is (= :kajero/key-exists (:reason (ex-data (try (cli/key-generate! link) nil (catch clojure.lang.ExceptionInfo e e))))))))))

;; ------------------------------------------------------- partial revisions

(deftest revise-takes-a-partial-change
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb {:title "hub" :labels {"kind" "fact"} :actor "seb" :body "three workers"
                                      :data [{:id "q1" :status "open"} {:id "q2"}]})
        current #(k/entry nb entry)
        revise (fn [& args]
                 (with-redefs [cli/writer (constantly {:actor "seb"})]
                   (#'cli/run-command nb (into ["revise" entry "--base" (:revision (current))] args))))]
    (testing "rows by key, and a new row"
      (revise "--data-patch" "[[:assoc [{:id \"q1\"} :status] \"done\"] [:dissoc [{:id \"q2\"}]] [:append [] {:id \"q3\"}]]")
      (is (= [{:id "q1" :status "done"} {:id "q3"}] (:data (current))))
      (is (= "three workers" (:body (current)))))
    (testing "body edits and appended text together"
      (revise "--body-edits" "[{:old \"three\" :new \"four\"}]" "--body-append" ", all up")
      (is (= "four workers, all up" (:body (current)))))
    (testing "text from stdin"
      (with-in-str "\nfrom stdin" (revise "--body-append" "-"))
      (is (= "four workers, all up\nfrom stdin" (:body (current))))
      (with-in-str "[{:old \"four\" :new \"five\"}]" (revise "--body-edits" "-"))
      (is (= "five workers, all up\nfrom stdin" (:body (current))))
      (with-in-str "[[:dissoc [{:id \"q3\"}]]]" (revise "--data-patch" "-"))
      (is (= [{:id "q1" :status "done"}] (:data (current)))))
    (testing "a refused change leaves the revision as it was"
      (let [before (:revision (current))]
        (doseq [[message args]
                {"a revision takes either whole data or a data patch" ["--data" "{}" "--data-patch" "[]"]
                 "a revision takes either a whole body or body edits" ["--body" "x" "--body-append" "y"]
                 "a data patch is a vector" ["--data-patch" "nil"]
                 "body edits are a vector" ["--body-edits" "nil"]
                 "data patch operation 0 (:assoc [{:id \"q9\"} :status])" ["--data-patch" "[[:assoc [{:id \"q9\"} :status] 1]]"]}]
          (is (str/starts-with? (str (refusal #(apply revise args))) message) (pr-str args)))
        (is (= before (:revision (current))))))))

(deftest only-one-option-reads-stdin
  (doseq [[options args] {"--body and --data" ["write" "t" "--body" "-" "--data" "-" "--label" "kind=fact"]
                          "--body-append and --data-patch" ["revise" "x" "--data-patch" "-" "--body-append" "-"]}
          :let [m (str (refusal #(#'cli/parse args)))]]
    (is (str/includes? m options))
    (is (str/includes? m (str "usage: kajero " (first args)))))
  (is (some? (#'cli/parse ["revise" "x" "--data-patch" "-" "--body-append" "y"]))))

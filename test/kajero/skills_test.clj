;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.skills-test
  (:require [briko.skill-catalog :as sc]
            [briko.skill-manifest :as sm]
            [briko.ssh-sign :as sign]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.mcp :as mcp]
            [briko.skill-catalog.tree :as tree]
            [kajero.skills :as skills]
            [kajero.test-keys :as tk]
            [kajero.test-temp :as temp])
  (:import (java.net URLClassLoader)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)))

(use-fixtures :each temp/each)

(defn- staged-loader
  "A class loader over a temporary directory the build's staging step
   filled from the repository's skills/."
  []
  (let [classes (temp/temp-dir)]
    (tree/stage! "skills" classes skills/resource-root)
    (URLClassLoader. (into-array java.net.URL [(.toURL (.toURI (io/file classes)))]) nil)))

(defn- repo-files
  "{relative path bytes} of the repository's skills/kajero."
  []
  (let [root (.toPath (io/file "skills/kajero"))]
    (into (sorted-map)
          (for [^java.io.File f (file-seq (io/file "skills/kajero"))
                :when (.isFile f)]
            [(str/replace (str (.relativize root (.toPath f))) java.io.File/separator "/")
             (vec (Files/readAllBytes (.toPath f)))]))))

(defn- served-files
  "{relative path bytes} of every file `catalog` serves."
  [catalog]
  (into (sorted-map)
        (for [[_ {:keys [path bytes]}] (:files catalog)]
          [path (vec bytes)])))

(defn- entry-of
  "The manifest entry of the skill `skill-name` of `catalog`."
  [catalog skill-name]
  (sc/entry (some #(when (= skill-name (:skill %)) %) (:skills catalog))))

(defn- signer
  "A function from a manifest entry to the entry carrying `writer`'s
   signature in _meta, as skills/list lists it."
  [writer]
  (fn [entry] (assoc entry :_meta {skills/meta-key (skills/sign-entry entry writer)})))

(deftest the-served-tree-is-the-repository-skill-byte-for-byte
  (let [catalog (skills/from-classpath (staged-loader))]
    (is (= ["kajero"] (map :skill (:skills catalog))))
    (is (= (repo-files) (served-files catalog)))
    (testing "the catalog of the checkout's directory is the same"
      (is (= (map sc/entry (:skills catalog)) (map sc/entry (:skills (skills/from-directory "skills"))))))))

(deftest a-classpath-without-staged-skills-serves-none
  (is (nil? (skills/from-classpath (URLClassLoader. (into-array java.net.URL []) nil)))))

(deftest the-native-image-registers-the-staged-resources
  (let [meta (json/parse-string (slurp "resources/META-INF/native-image/io.github.metio/kajero/reachability-metadata.json") true)]
    (is (= [{:glob (str skills/resource-root "/**")}] (:resources meta)))))

(deftest every-file-fits-claude-codes-limits
  (let [sizes (skills/sizes (skills/from-directory "skills"))]
    (println "skill sizes:" (pr-str sizes))
    (doseq [[skill {:keys [files total text?]}] sizes]
      (testing skill
        (is text? "Claude Code loads text files only")
        (doseq [[path size] files]
          (is (<= size skills/max-file-bytes) (str path " is " size " bytes")))
        (is (<= total skills/max-skill-bytes) (str skill " is " total " bytes"))))))

(deftest the-manifest-lists-every-file-with-digest-and-size
  (let [{:keys [files] :as catalog} (skills/from-directory "skills")
        entry (entry-of catalog "kajero")
        repo (repo-files)]
    (is (= "skill://kajero/SKILL.md" (:uri entry)))
    (is (= "kajero" (get-in entry [:frontmatter "name"])))
    (is (string? (get-in entry [:frontmatter "description"])))
    (is (= (set (map #(str "skill://kajero/" %) (keys repo))) (set (map :uri (:resources entry)))))
    (doseq [{:keys [uri digest size]} (:resources entry)
            :let [b (byte-array (get repo (subs uri (count "skill://kajero/"))))]]
      (is (= size (alength b)) uri)
      (is (re-matches #"sha256:[0-9a-f]{64}" digest))
      (is (= digest (sm/digest b)) uri)
      (is (= size (alength ^bytes (:bytes (get files uri))))))))

(deftest a-known-digest
  (is (= "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
         (sm/digest (byte-array 0)))))

(def ^:private md
  (.getBytes "---\nname: demo\ndescription: A demo skill.\n---\n\n# Demo\n\nRead `references/a.md`.\n" "UTF-8"))

(defn- demo-catalog
  "The catalog of a skill demo with a SKILL.md and references/a.md."
  []
  (skills/catalog {"demo" {"SKILL.md" md "references/a.md" (.getBytes "# A\n" "UTF-8")}}))

(deftest the-canonical-bytes-are-the-shared-format
  (let [entry (entry-of (demo-catalog) "demo")
        d (fn [s] (sm/digest (.getBytes ^String s "UTF-8")))]
    (is (= (str "skill-manifest v1\n"
                "skill skill://demo/SKILL.md\n"
                "file " (sm/digest md) " " (alength ^bytes md) " skill://demo/SKILL.md\n"
                "file " (d "# A\n") " 4 skill://demo/references/a.md\n")
           (String. (skills/canonical-bytes entry) "UTF-8")))
    (testing "the order of the resources does not change the bytes"
      (is (= (vec (skills/canonical-bytes entry))
             (vec (skills/canonical-bytes (update entry :resources reverse))))))
    (testing "an entry the format cannot write unambiguously is refused"
      (doseq [bad [(assoc entry :uri "skill://demo/SKILL.md\nfile x")
                   (assoc-in entry [:resources 0 :uri] "skill://demo/a b")
                   (assoc-in entry [:resources 0 :digest] "sha256:XYZ")
                   (assoc-in entry [:resources 0 :size] -1)
                   (assoc entry :resources [])
                   (update entry :resources #(conj % (first %)))]]
        (is (thrown? clojure.lang.ExceptionInfo (skills/canonical-bytes bad)))))))

(deftest a-frontmatter-outside-the-subset-is-refused-when-the-catalog-is-built
  (doseq [bad ["no frontmatter"
               "---\nname: demo\n"
               "---\nname: demo\ndescription: |\n  block\n---\n"
               "---\nname: demo\nname: again\n---\n"
               "---\nmeta:\n  nested: x\n---\n"]]
    (is (thrown? clojure.lang.ExceptionInfo (skills/catalog {"demo" {"SKILL.md" (.getBytes ^String bad "UTF-8")}})) bad)))

(deftest a-skill-md-must-name-its-directory
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"the frontmatter names"
                        (skills/catalog {"other" {"SKILL.md" md}})))
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"no SKILL.md"
                        (skills/catalog {"demo" {"README.md" md}}))))

(deftest the-signature-verifies-and-tampering-fails
  (if-let [{:keys [key actors]} (tk/keypair "claude")]
    (let [entry (entry-of (demo-catalog) "demo")
          ;; the actors line must admit the manifest namespace
          _ (spit actors (str/replace (slurp actors) "namespaces=\"kajero\"" "namespaces=\"kajero,kajero-skill-manifest\""))
          signed ((signer {:actor "claude" :key key}) entry)
          m (get-in signed [:_meta skills/meta-key])]
      (is (= {:format "skill-manifest-v1" :signed true :namespace "kajero-skill-manifest" :actor "claude"}
             (dissoc m :signature)))
      (is (str/starts-with? (:signature m) "-----BEGIN SSH SIGNATURE-----"))
      (is (= {:verified? true :actor "claude"} (skills/verify-entry actors signed)))
      (testing "it verifies after a JSON round trip, as a client reads it"
        (is (:verified? (skills/verify-entry actors (json/parse-string (json/generate-string signed))))))
      (testing "a changed digest, size or added file fails"
        (doseq [tampered [(assoc-in signed [:resources 0 :digest] (sm/digest (.getBytes "evil" "UTF-8")))
                          (update-in signed [:resources 0 :size] inc)
                          (update signed :resources conj {:uri "skill://demo/evil.md" :digest (sm/digest (byte-array 0)) :size 0})]]
          (is (= :bad-signature (:reason (skills/verify-entry actors tampered))))))
      (testing "a manifest the format refuses fails before its signature is read"
        (doseq [[why malformed] [["SKILL.md left out" (update signed :resources (comp vec rest))]
                                 ["the entry names another file than SKILL.md" (assoc signed :uri "skill://demo/references/a.md")]
                                 ["a .. segment" (update signed :resources conj {:uri "skill://demo/../x.md" :digest (sm/digest (byte-array 0)) :size 0})]
                                 ["a . segment" (update signed :resources conj {:uri "skill://demo/./x.md" :digest (sm/digest (byte-array 0)) :size 0})]
                                 ["a file of another skill" (update signed :resources conj {:uri "skill://other/x.md" :digest (sm/digest (byte-array 0)) :size 0})]
                                 ["a file beyond the size limit" (assoc-in signed [:resources 1 :size] (inc skills/max-file-bytes))]]]
          (is (= :bad-manifest (:reason (skills/verify-entry actors malformed))) why)))
      (testing "an unknown manifest format fails as such"
        (is (= :wrong-format (:reason (skills/verify-entry actors (assoc-in signed [:_meta skills/meta-key :format] "skill-manifest-v2"))))))
      (testing "a signed claim without an actor or a signature fails as a bad signature"
        (is (= :bad-signature (:reason (skills/verify-entry actors (update-in signed [:_meta skills/meta-key] dissoc :signature)))))
        (is (= :bad-signature (:reason (skills/verify-entry actors (update-in signed [:_meta skills/meta-key] dissoc :actor))))))
      (testing "another actor's claim fails"
        (is (= :bad-signature (:reason (skills/verify-entry actors (assoc-in signed [:_meta skills/meta-key :actor] "seb"))))))
      (testing "a key the actors file does not hold fails"
        (let [{other :key} (tk/keypair "claude")
              forged ((signer {:actor "claude" :key other}) entry)]
          (is (= :bad-signature (:reason (skills/verify-entry actors forged))))))
      (testing "a signature under another namespace fails, even with the namespace claim changed"
        (is (= :wrong-namespace (:reason (skills/verify-entry actors (assoc-in signed [:_meta skills/meta-key :namespace] "kajero")))))
        (let [record-sig (String. ^bytes (sign/sign-bytes key (skills/canonical-bytes entry) "kajero") "UTF-8")]
          (is (= :bad-signature (:reason (skills/verify-entry actors (assoc-in signed [:_meta skills/meta-key :signature] record-sig)))))))
      (testing "an actors line restricted to the record namespace does not admit a manifest signature"
        (spit actors (str/replace (slurp actors) "namespaces=\"kajero,kajero-skill-manifest\"" "namespaces=\"kajero\""))
        (is (= :bad-signature (:reason (skills/verify-entry actors signed)))))
      (testing "without an actors file nothing verifies"
        (is (= :no-actors (:reason (skills/verify-entry nil signed))))
        (is (= :no-actors (:reason (skills/verify-entry (str actors ".missing") signed))))))
    (println "skipped: no ssh-keygen")))

(deftest the-unsigned-mode-is-explicit
  (let [entry (entry-of (demo-catalog) "demo")]
    (doseq [[writer reason] [[{} #"no signing key"]
                             [{:actor "claude"} #"no signing key"]
                             [{:key "/nonexistent"} #"no actor"]
                             [{:actor "claude" :key "/nonexistent/key"} #"signing failed"]]]
      (let [m (get-in ((signer writer) entry) [:_meta skills/meta-key])]
        (is (= {:format "skill-manifest-v1" :signed false} (dissoc m :reason)) (pr-str writer))
        (is (re-find reason (:reason m)))
        (is (= :unsigned (:reason (skills/verify-entry "/dev/null" ((signer writer) entry)))))))
    (is (= :no-signature (:reason (skills/verify-entry "/dev/null" entry))))))

(defn- answer
  "The response of an MCP server of a fresh notebook serving `catalog`
   unsigned to `method` with `params`."
  [catalog method params]
  (mcp/handle (k/notebook {:path (str (temp/temp-dir) "/notes.db")}) {} nil
              (json/generate-string {:jsonrpc "2.0" :id 1 :method method :params params})
              {:skills catalog}))

(deftest a-skill-uri-names-only-a-served-file
  (let [catalog (demo-catalog)]
    (is (= "# A\n" (get-in (answer catalog "resources/read" {:uri "skill://demo/references/a.md"}) [:result :contents 0 :text])))
    (doseq [uri ["skill://demo/../demo/SKILL.md"
                 "skill://demo/references/../SKILL.md"
                 "skill://demo/./SKILL.md"
                 "skill://demo//SKILL.md"
                 "skill://demo/%2e%2e/SKILL.md"
                 "skill://demo/references%2fa.md"
                 "skill://demo/references%2Fa.md"
                 "skill://demo/references\\a.md"
                 "skill:///etc/passwd"
                 "skill://demo/etc/passwd"
                 "skill://demo//etc/passwd"
                 "file:///etc/passwd"
                 "/etc/passwd"
                 "skill://demo/SKILL.md/"
                 "skill://DEMO/SKILL.md"
                 "skill://unknown/SKILL.md"
                 "skill://demo/missing.md"
                 ""
                 nil]]
      (is (= -32602 (get-in (answer catalog "resources/read" {:uri uri}) [:error :code])) (pr-str uri)))))

(deftest skills-get-knows-only-the-skill-md-uris
  (let [catalog (demo-catalog)]
    (is (= "skill://demo/SKILL.md" (get-in (answer catalog "skills/get" {:uri "skill://demo/SKILL.md"}) [:result :skill :uri])))
    (doseq [uri ["skill://unknown/SKILL.md" "skill://demo/references/a.md" "skill://demo" "skill://demo/../demo/SKILL.md" nil]]
      (is (= -32602 (get-in (answer catalog "skills/get" {:uri uri}) [:error :code])) (pr-str uri)))))

(defn- dir!
  "A fresh temporary directory."
  [] (temp/temp-dir))

(defn- refusal
  "The :type of the refusal `f` throws, or nil when it returns."
  [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:type (ex-data e)))))

(deftest staging-refuses-a-symlink-and-unsafe-names
  (let [skills-dir (dir!)
        skill (io/file skills-dir "demo")]
    (.mkdirs (io/file skill "references"))
    (io/copy md (io/file skill "SKILL.md"))
    (is (= {"demo" ["SKILL.md"]} (tree/skills skills-dir)))
    (testing "a symbolic link to a file outside the skill"
      (let [link (.toPath (io/file skill "references" "passwd"))]
        (Files/createSymbolicLink link (.toPath (io/file "/etc/passwd")) (make-array FileAttribute 0))
        (is (= ::tree/symbolic-link (refusal #(tree/stage! skills-dir (dir!) skills/resource-root))))
        (is (= ::tree/symbolic-link (refusal #(skills/from-directory skills-dir))))
        (Files/delete link)))
    (testing "a symbolic link to a directory"
      (let [link (.toPath (io/file skill "linked"))]
        (Files/createSymbolicLink link (.toPath (io/file "/etc")) (make-array FileAttribute 0))
        (is (= ::tree/symbolic-link (refusal #(tree/skills skills-dir))))
        (Files/delete link)))
    (testing "a skill directory that is itself a symbolic link"
      (let [other (dir!)
            link (.toPath (io/file other "demo"))]
        (Files/createSymbolicLink link (.toPath skill) (make-array FileAttribute 0))
        (is (= ::tree/symbolic-link (refusal #(tree/skills other))))))
    (testing "a file name a URI would need to escape"
      (let [f (io/file skill "references" "a b.md")]
        (spit f "x")
        (is (= ::tree/unsafe-name (refusal #(tree/skills skills-dir))))
        (.delete f)))
    (testing "a file larger than a skill may serve"
      (let [f (io/file skill "references" "big.md")]
        (spit f (str/join (repeat (inc skills/max-file-bytes) "x")))
        (is (= ::tree/too-large (refusal #(skills/from-directory skills-dir))))
        (.delete f)))
    (is (= {"demo" ["SKILL.md"]} (tree/skills skills-dir)))))

(deftest an-index-naming-an-unsafe-path-is-refused
  (doseq [bad [{:skills {"demo" ["../etc/passwd" "SKILL.md"]}}
               {:skills {"demo" ["/etc/passwd" "SKILL.md"]}}
               {:skills {"demo" ["a//b" "SKILL.md"]}}
               {:skills {"../x" ["SKILL.md"]}}]]
    (is (= ::tree/invalid-index (refusal #(tree/read-index (pr-str bad)))) (pr-str bad))))

(deftest an-index-naming-a-file-the-classpath-lacks-is-refused
  (let [classes (temp/temp-dir)
        index (io/file classes skills/resource-root "index.edn")]
    (tree/stage! "skills" classes skills/resource-root)
    (spit index (pr-str (update-in (tree/read-index (slurp index)) [:skills "kajero"] conj "references/gone.md")))
    (is (= ::tree/missing
           (refusal #(skills/from-classpath (URLClassLoader. (into-array java.net.URL [(.toURL (.toURI (io/file classes)))]) nil)))))))

(deftest an-index-written-by-the-previous-staging-reads-back
  (let [text (pr-str {:skills {"kajero" ["SKILL.md" "references/a.md"]}})]
    (is (= {:skills {"kajero" ["SKILL.md" "references/a.md"]}} (tree/read-index text)))))

(deftest the-instructions-name-the-skill-md-uri
  (is (str/includes? (skills/instructions (skills/from-directory "skills")) "skill://kajero/SKILL.md")))

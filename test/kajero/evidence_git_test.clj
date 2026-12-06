;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence-git-test
  (:require [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.evidence :as ev]
            [kajero.evidence.git :as git]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(def ^:private git-env
  "An environment that keeps the host's git configuration out of the
   repositories the tests build: no signing, hooks or templates of the
   user's."
  (merge (into {} (System/getenv))
         {"GIT_CONFIG_GLOBAL" "/dev/null" "GIT_CONFIG_NOSYSTEM" "1"
          "GIT_AUTHOR_NAME" "t" "GIT_AUTHOR_EMAIL" "t@example.org"
          "GIT_COMMITTER_NAME" "t" "GIT_COMMITTER_EMAIL" "t@example.org"}))

(defn- git! [dir & args]
  (let [{:keys [exit out err]} (apply sh/sh "git" "-C" (str dir) (concat args [:env git-env]))]
    (when-not (zero? exit) (throw (ex-info (str "git " (str/join " " args) ": " err) {})))
    (str/trim out)))

(defn- git-available? []
  (try (zero? (:exit (sh/sh "git" "--version"))) (catch Exception _ false)))

(defn- repo
  "A repository with main: c1 <- c2, a side branch with s1 off c1, an
   annotated tag t1 on c1, and a clone of it whose origin/HEAD is main."
  []
  (let [dir (str (temp/temp-dir) "/origin")]
    (sh/sh "git" "init" "-q" "-b" "main" dir :env git-env)
    (git! dir "commit" "-q" "--allow-empty" "-m" "c1")
    (let [c1 (git! dir "rev-parse" "HEAD")]
      (git! dir "tag" "-a" "-m" "t" "t1")
      (git! dir "checkout" "-q" "-b" "side")
      (git! dir "commit" "-q" "--allow-empty" "-m" "s1")
      (let [s1 (git! dir "rev-parse" "HEAD")]
        (git! dir "checkout" "-q" "main")
        (git! dir "commit" "-q" "--allow-empty" "-m" "c2")
        (let [c2 (git! dir "rev-parse" "HEAD")
              clone (str (temp/temp-dir) "/clone")]
          (sh/sh "git" "clone" "-q" "--no-local" dir clone :env git-env)
          {:origin dir :clone clone :c1 c1 :c2 c2 :s1 s1
           :tag (git! dir "rev-parse" "t1")})))))

(def ^:private sha (str/join (repeat 40 "a")))

(deftest the-reader-takes-full-ids-in-configured-names-only
  (let [parse (git/reader ["metio/kajero"])]
    (is (= {:evidence (str "git:metio/kajero@" sha) :repository "metio/kajero" :commit sha}
           (parse (str "git:metio/kajero@" sha))))
    (testing "a prefixed item names any well-formed repository, configured or not"
      (is (= "other/repo" (:repository (parse (str "git:other/repo@" sha))))))
    (testing "the bare form is read only for a configured repository and as the whole item"
      (is (= "metio/kajero" (:repository (parse (str "metio/kajero@" sha)))))
      (is (nil? (parse (str "other/repo@" sha))))
      (is (nil? (parse (str "see metio/kajero@" sha)))))
    (testing "SHA-256 ids are read"
      (is (some? (parse (str "git:metio/kajero@" (str/join (repeat 64 "b")))))))
    (testing "abbreviated, upper-case and over-long ids are not"
      (is (nil? (parse "git:metio/kajero@6b5fe5e")))
      (is (nil? (parse (str "git:metio/kajero@" (str/upper-case sha)))))
      (is (nil? (parse (str "git:metio/kajero@" sha "a")))))
    (testing "a name cannot be a path"
      (doseq [n ["../etc" "/etc/passwd" "./x" "a/../b" "a//b" "-c" ".git" "a b" "~/x"]]
        (is (nil? (parse (str "git:" n "@" sha))) n)
        (is (not (git/valid-name? n)) n)))))

(deftest a-commit-reachable-from-the-branch-is-verified
  (when (git-available?)
    (let [{:keys [clone c1 c2]} (repo)
          repos {"metio/x" {:path clone}}]
      (doseq [c [c1 c2]]
        (is (= {:repository "metio/x" :commit c :branch "refs/remotes/origin/HEAD" :reachable true
                :signature "none" :verification :verified
                :reason "the commit is reachable from refs/remotes/origin/HEAD"}
               (git/check repos {:repository "metio/x" :commit c})))))))

(deftest a-configured-branch-decides-reachability
  (when (git-available?)
    (let [{:keys [origin s1 c2]} (repo)
          side {"x" {:path origin :branch "side"}}]
      (is (= :verified (:verification (git/check side {:repository "x" :commit s1}))))
      (is (= {:verification :failed :reason "the commit is not reachable from side" :reachable false}
             (select-keys (git/check side {:repository "x" :commit c2}) [:verification :reason :reachable]))))))

(deftest without-origin-head-reachability-is-from-head
  (when (git-available?)
    (let [{:keys [origin c2]} (repo)]
      (is (= ["HEAD" :verified]
             ((juxt :branch :verification) (git/check {"x" {:path origin}} {:repository "x" :commit c2})))))))

(deftest a-commit-off-the-branch-fails
  (when (git-available?)
    (let [{:keys [clone s1]} (repo)]
      (is (= {:verification :failed :reachable false}
             (select-keys (git/check {"x" {:path clone}} {:repository "x" :commit s1}) [:verification :reachable]))))))

(deftest an-unknown-commit-fails
  (when (git-available?)
    (let [{:keys [clone]} (repo)]
      (is (= {:repository "x" :commit sha :verification :failed :reason "the clone holds no such commit"}
             (git/check {"x" {:path clone}} {:repository "x" :commit sha}))))))

(deftest a-tag-id-is-no-commit
  (when (git-available?)
    (let [{:keys [clone tag]} (repo)]
      (is (= "the id names an object that is not a commit"
             (:reason (git/check {"x" {:path clone}} {:repository "x" :commit tag})))))))

(deftest a-repository-that-is-not-configured-or-not-a-clone-is-unverifiable
  (is (= {:repository "y" :commit sha :verification :unverifiable :reason "no clone of this repository is configured"}
         (git/check {} {:repository "y" :commit sha})))
  (when (git-available?)
    (let [dir (temp/temp-dir)
          r (git/check {"y" {:path dir}} {:repository "y" :commit sha})]
      (is (= :unverifiable (:verification r)))
      (testing "the reason names no local path"
        (is (not (str/includes? (:reason r) dir)))))))

(deftest a-replace-ref-cannot-make-a-commit-reachable
  (when (git-available?)
    (let [{:keys [origin s1 c2]} (repo)]
      ;; graft s1 under main's tip: with replace refs honoured, s1 would
      ;; count as an ancestor of main
      (git! origin "replace" "--graft" c2 s1)
      (testing "positive control: git itself honours the graft"
        (is (zero? (:exit (sh/sh "git" "-C" origin "merge-base" "--is-ancestor" s1 "main" :env git-env)))))
      (is (= :failed (:verification (git/check {"x" {:path origin :branch "main"}} {:repository "x" :commit s1})))))))

(deftest commits-show-on-an-entry-through-the-notebook
  (when (git-available?)
    (let [{:keys [clone c2 s1]} (repo)
          nb (k/notebook {:dir (str (temp/temp-dir) "/notes")
                          :evidence-config {:git {:repositories {"metio/x" {:path clone}}}}
                          :tik-verify :sync})
          {id :entry} (k/write! nb {:title "t" :labels {"kind" "fact"} :actor "claude"
                                    :evidence [(str "git:metio/x@" c2) (str "metio/x@" s1)
                                               (str "git:other/y@" sha) "6b5fe5e on main"]})]
      (is (= [[(str "git:metio/x@" c2) :verified]
              [(str "metio/x@" s1) :failed]
              [(str "git:other/y@" sha) :unverifiable]]
             (mapv (juxt :evidence :verification) (:evidence-checks (k/entry nb id))))))))

(deftest a-background-read-is-pending-first
  (when (git-available?)
    (let [{:keys [clone c2]} (repo)
          r (git/resolver {"x" {:path clone}})
          ref (first (ev/refs r [(str "git:x@" c2)]))]
      (is (#{:pending :verified} (:verification (ev/resolve-ref r ref))))
      (is (= :verified
             (loop [n 0]
               (let [v (:verification (ev/resolve-ref r ref))]
                 (if (and (= :pending v) (< n 500)) (do (Thread/sleep 10) (recur (inc n))) v))))))))

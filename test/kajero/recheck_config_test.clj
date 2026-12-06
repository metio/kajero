;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.recheck-config-test
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.recheck.config :as config]
            [kajero.test-temp :as temp])
  (:import (java.nio.file Files Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)))

(use-fixtures :each temp/each)

(def ^:private valid
  {:kajero/rechecks 1
   :actor "rechecker"
   :key "/keys/rechecker"
   :checks {"equals" {:argv ["/usr/bin/test" {:param "a"} "=" {:param "b"}]
                      :params {"a" {:re "[a-z]+"} "b" {:re "[a-z]+"}}}}})

(defn- set-mode!
  [path mode]
  (Files/setPosixFilePermissions (Path/of (str path) (make-array String 0)) (PosixFilePermissions/fromString mode)))

(defn- config-file
  [content]
  (let [dir (temp/temp-dir)
        f (str dir "/rechecks.edn")]
    (set-mode! dir "rwx------")
    (spit f content)
    (set-mode! f "rw-------")
    f))

(defn- refusal [f]
  (try (config/config f) nil
       (catch clojure.lang.ExceptionInfo e
         (is (= :kajero/bad-recheck-config (:reason (ex-data e))))
         (ex-message e))))

(deftest no-configuration-is-no-rechecks
  (is (nil? (config/config nil)))
  (is (nil? (config/from-env {}))))

(deftest a-trusted-file-is-read-and-prepared
  (let [c (config/config (config-file (pr-str valid)))]
    (is (= "rechecker" (:actor c)))
    (is (= "equals" (get-in c [:checks "equals" :id])))
    (is (= (get-in c [:checks "equals" :digest])
           (get-in (config/from-env {"KAJERO_RECHECKS" (config-file (pr-str valid))}) [:checks "equals" :digest])))))

(deftest a-file-others-may-write-is-refused
  (let [f (config-file (pr-str valid))]
    (set-mode! f "rw-rw-rw-")
    (is (str/includes? (refusal f) "cannot be trusted"))))

(deftest a-directory-others-may-write-is-refused
  (let [f (config-file (pr-str valid))]
    (set-mode! (.getParent (io/file f)) "rwxrwxrwx")
    (is (str/includes? (refusal f) "directory of the re-check configuration"))))

(deftest a-link-is-refused
  (let [f (config-file (pr-str valid))
        link (str (temp/temp-dir) "/link.edn")]
    (set-mode! (.getParent (io/file link)) "rwx------")
    (Files/createSymbolicLink (Path/of link (make-array String 0)) (Path/of f (make-array String 0))
                              (make-array FileAttribute 0))
    (is (str/includes? (refusal link) "cannot be trusted"))))

(deftest tags-and-broken-edn-are-refused
  (is (str/includes? (refusal (config-file "#=(java.lang.System/exit 1)")) "not EDN"))
  (is (str/includes? (refusal (config-file "#kajero/run \"x\"")) "not EDN"))
  (is (str/includes? (refusal (config-file "{:a")) "not EDN")))

(deftest an-invalid-configuration-names-every-problem
  (let [m (refusal (config-file (pr-str (-> valid
                                            (assoc-in [:checks "equals" :argv 0] "test")
                                            (assoc-in [:checks "equals" :params "c"] {:re "x"})))))]
    (is (str/includes? m "fixed absolute path"))
    (is (str/includes? m "parameter c is declared"))))

(deftest a-missing-file-is-refused
  (is (str/includes? (refusal (str (temp/temp-dir) "/none.edn")) "is not a file")))

(deftest the-command-line-lists-and-plans-rechecks
  (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :rechecks (config/config valid)})]
    (try
      (k/write! nb {:actor "w" :title "same words" :labels {"kind" "fact" "recheck" "equals"
                                                            "recheck.a" "x" "recheck.b" "x"}})
      (is (= ["equals"] (mapv :id (:checks (cli/run-command nb ["recheck" "list"])))))
      (let [{:keys [due skipped]} (cli/run-command nb ["recheck" "due"])]
        (is (empty? due))
        (is (= [:unsigned] (mapv :reason skipped)) "an unsigned revision starts nothing"))
      (finally (k/close! nb))))
  (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :rechecks (config/config (assoc valid :require-signed? false))})]
    (try
      (k/write! nb {:actor "w" :title "same words" :labels {"kind" "fact" "recheck" "equals"
                                                            "recheck.a" "x" "recheck.b" "x"}})
      (is (= [{:check "equals" :argv ["/usr/bin/test" "x" "=" "x"]}]
             (mapv #(select-keys % [:check :argv]) (:due (cli/run-command nb ["recheck" "due"])))))
      (finally (k/close! nb)))))

(deftest the-command-line-refuses-without-a-configuration
  (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db")})]
    (try
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"KAJERO_RECHECKS"
                            (cli/run-command nb ["recheck" "due"])))
      (is (false? (:enabled (cli/run-command nb ["recheck" "list"]))))
      (finally (k/close! nb)))))

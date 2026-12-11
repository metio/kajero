;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.store-test
  "The flat-file store builds a path from an entry id only when the id is
   a plain name, so no id reaches a file outside the notebook's entries/."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.store :as store]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(defn- reason
  "The :reason of the ex-info `f` throws, nil when it returns."
  [f]
  (try (f) nil
       (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(def ^:private revision
  {:entry "e-1" :actor "claude" :at "2026-12-11T00:00:00Z" :title "t" :labels {"kind" "fact"}})

(deftest an-entry-id-that-is-not-a-plain-name-is-refused
  (let [root (temp/temp-dir)
        s (store/files (str root "/notes"))
        outside (io/file root "outside")]
    (store/append! s :revision revision nil)
    (.mkdirs (io/file outside "revisions"))
    (.mkdirs (io/file outside "observations"))
    (doseq [id ["../outside" "../../x" "e-1/../../outside" "/etc" ".hidden" "" nil]]
      (testing (pr-str id)
        (is (= :kajero/bad-entry (reason #(store/revisions s id))))
        (is (= :kajero/bad-entry (reason #(store/observations s id))))
        (is (= :kajero/bad-entry (reason #(store/append! s :observation {:entry id :revision "r" :outcome "held"} nil))))
        (is (= :kajero/bad-entry (reason #(store/append! s :revision (assoc revision :entry id) nil))))
        (is (= :kajero/bad-entry (reason #(store/put! s :observation {:entry id :revision "r" :outcome "held"} nil))))))
    (is (empty? (.list (io/file outside "observations"))) "nothing was written outside entries/")
    (is (empty? (.list (io/file outside "revisions"))))
    (testing "a plain id still reads and writes"
      (is (= 1 (count (store/revisions s "e-1"))))
      (is (string? (store/append! s :observation {:entry "e-1" :revision "r" :outcome "held"} nil)))
      (is (= 1 (count (store/observations s "e-1"))))
      (is (= [] (store/revisions s "nobody"))))))

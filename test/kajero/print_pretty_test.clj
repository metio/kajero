;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.print-pretty-test
  "What kajero shows a person: EDN that reads back, the same under any
   print vars, with hidden code points visible."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [kajero.print :as kp]))

(def ^:private rlo
  "U+202E RIGHT-TO-LEFT OVERRIDE."
  (str (char 0x202e)))

(deftest pretty-text-reads-back-and-ends-in-a-newline
  (let [x {:entry "e1" :title "a fact" :labels {"kind" "fact"} :data [{:host "w-1" :cpus 8 :load 0.5 :share 1/3}]
           :at #inst "2026-11-30T00:00:00.000-00:00"}]
    (is (= x (edn/read-string (kp/pretty x))))
    (is (str/ends-with? (kp/pretty x) "\n"))))

(deftest pretty-text-ignores-the-print-vars
  (let [x {:entries (vec (range 20)) :nested {:a {:b {:c {:d 1}}}}}]
    (is (= (kp/pretty x)
           (binding [*print-length* 3 *print-level* 2 *print-namespace-maps* true *print-meta* true]
             (kp/pretty x))))))

(deftest pretty-text-shows-hidden-code-points
  (let [s (kp/pretty {:title (str "admin" rlo "txt.exe")})]
    (is (not (str/includes? s rlo)))
    (is (str/includes? s "\\u202E"))))

(deftest a-value-briko-edn-refuses-is-shown-on-one-printable-line
  (testing "a NaN"
    (let [s (kp/pretty {:x ##NaN :title (str "a" rlo "b")})]
      (is (str/includes? s "##NaN"))
      (is (not (str/includes? s rlo)))
      (is (= 1 (count (str/split-lines s))))
      (is (str/ends-with? s "\n"))))
  (testing "a symbol that does not read back"
    (is (str/includes? (kp/pretty {:s (symbol "a b")}) "a b"))))

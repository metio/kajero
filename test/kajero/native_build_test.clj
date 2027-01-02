;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.native-build-test
  "The options dev/build-native.sh hands native-image. The binary parses no
   runtime options, so its heap cap is fixed when it is built, and a search
   whose selector picks most of a notebook of 1500 entries needs more than
   128 MB of it."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [kajero.tls :as tls]))

(def ^:private script (slurp "dev/build-native.sh"))

(deftest the-binary-caps-its-heap-at-512-mb
  (is (= ["-R:MaxHeapSize=512m"] (re-seq #"-R:MaxHeapSize=\S*" script)))
  (is (str/includes? (slurp "README.md") "its heap is capped at 512 MB")))

(deftest the-binary-parses-no-runtime-options
  (is (str/includes? script "-H:-ParseRuntimeOptions"))
  (is (not (re-find #"-H:\+ParseRuntimeOptions" script))))

(deftest the-binary-exits-when-its-heap-runs-out
  ;; The request boundaries answer any Throwable as an internal error, so
  ;; without the option a process whose heap ran out stays up and fails
  ;; every request after it instead of being restarted.
  (is (= ["-R:+ExitOnOutOfMemoryError"] (re-seq #"-R:[+-]ExitOnOutOfMemoryError" script)))
  (is (str/includes? (slurp "README.md") "it exits with code 3 when that heap runs out")))

(deftest every-copy-of-the-tls-groups-is-the-list-of-kajero-tls
  (let [groups tls/named-groups
        ;; the lists of the -Djdk.tls.namedGroups options in `text`
        options (fn [text] (map #(str/split (second %) #",") (re-seq #"-Djdk\.tls\.namedGroups=([\w,]+)" text)))]
    (is (= [groups] (options script)))
    (doseq [alias [:run :web :mcp]
            :let [opts (get-in (edn/read-string (slurp "deps.edn")) [:aliases alias :jvm-opts])]]
      (is (= [groups] (options (str/join " " opts))) alias))
    (is (= [groups] (options (slurp "README.md"))))
    (is (= groups (map second (re-seq #"\[\"(\w+)\" 0x[0-9a-f]{4}\]" (slurp "dev/smoke.clj")))))))

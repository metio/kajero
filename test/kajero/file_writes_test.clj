;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.file-writes-test
  "The files kajero writes - records and signatures of a flat-file
   notebook, checkpoints and usage counts - appear whole and owner-only,
   and a step that fails leaves no partial or staged file behind."
  (:require [briko.fs :as bfs]
            [briko.fs.fake :as fake]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.checkpoint :as checkpoint]
            [kajero.merkle :as merkle]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.usage :as usage])
  (:import (java.io File)
           (java.nio.file Files LinkOption)
           (java.nio.file.attribute PosixFilePermissions)
           (java.time Instant)))

(use-fixtures :each temp/each)

(def ^:private revision
  {:entry "e-1" :seq 1 :actor "claude" :at "2026-11-29T00:00:00Z" :title "t" :labels {"kind" "fact"}})

(defn- files-below
  "The names of every file below dir, relative to it, sorted; the lock
   file writers hold, which holds nothing, is left out."
  [dir]
  (->> (file-seq (io/file dir))
       (filter #(and (.isFile ^File %) (not= store/lock-file (.getName ^File %))))
       (map #(str (.relativize (.toPath (io/file dir)) (.toPath ^File %))))
       sort
       vec))

(defn- mode
  "The POSIX permissions of the file at path, as rwx text."
  [path]
  (PosixFilePermissions/toString (Files/getPosixFilePermissions (.toPath (io/file path)) (make-array LinkOption 0))))

(defn- refusal-type
  "The :type of the ex-info (f) throws, or nil when it returns."
  [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:type (ex-data e)))))

(deftest records-and-signatures-are-written-whole-and-owner-only
  (let [dir (temp/temp-dir)
        s (store/files dir {:layout 1})]
    (store/append! s :revision revision (.getBytes "a signature" "UTF-8"))
    (is (= ["entries/e-1/revisions/00000001.edn" "entries/e-1/revisions/00000001.edn.sig"] (files-below dir))
        "no staged file is left beside them")
    (is (= "rw-------" (mode (io/file dir "entries/e-1/revisions/00000001.edn"))))
    (is (= "rw-------" (mode (io/file dir "entries/e-1/revisions/00000001.edn.sig"))))
    (is (= revision (dissoc (first (store/revisions s "e-1")) :sig)))))

(deftest a-content-addressed-revision-is-written-whole-and-owner-only
  (let [dir (temp/temp-dir)
        s (store/files dir)
        h (store/append! s :revision revision (.getBytes "a signature" "UTF-8"))
        f (str "entries/e-1/revisions/" h ".edn")]
    (is (= [f (str f ".sig") "layout.edn"] (files-below dir)) "no staged file is left beside them")
    (is (= "rw-------" (mode (io/file dir f))))
    (is (= "rw-------" (mode (io/file dir (str f ".sig")))))
    (is (= "rw-------" (mode (io/file dir "layout.edn"))))))

(deftest a-taken-revision-number-is-refused-as-a-stale-base
  (let [s (store/files (temp/temp-dir) {:layout 1})]
    (store/append! s :revision revision nil)
    (is (= :kajero/stale-base
           (try (store/append! s :revision (assoc revision :title "other") nil) nil
                (catch clojure.lang.ExceptionInfo e (:reason (ex-data e))))))))

(deftest a-record-whose-link-fails-is-not-written
  (doseq [step [:write :force :link :force-directory]]
    (testing (name step)
      (let [dir (temp/temp-dir)
            ops (fake/failing step 1)
            s (store/files dir {:ops ops :layout 1})]
        (is (= ::bfs/failed (refusal-type #(store/append! s :revision revision nil))))
        (if (= :force-directory step)
          (is (= ["entries/e-1/revisions/00000001.edn"] (files-below dir))
              "a directory that cannot be forced still holds the whole record")
          (is (= [] (files-below dir)) "neither the record nor a staged file is left"))
        (is (some #(= step (first %)) (fake/steps ops)))))))

(deftest a-signature-whose-rename-fails-leaves-the-record-to-wait-for-it
  (let [dir (temp/temp-dir)
        s (store/files dir {:ops (fake/failing :move 1) :layout 1})]
    (is (= ::bfs/failed (refusal-type #(store/append! s :revision revision (.getBytes "sig" "UTF-8")))))
    (is (= ["entries/e-1/revisions/00000001.edn"] (files-below dir))
        "no partial signature, which would read as one that does not verify")))

(defn- sign!
  "Signs a checkpoint of an empty tree into dir with key through ops."
  [dir key ops]
  (checkpoint/sign! (cond-> {:dir dir :key key :keep 8} ops (assoc :ops ops))
                    {:tree (merkle/build []) :actors "sha256-00" :missing-leaves [] :at (Instant/parse "2026-11-29T00:00:00Z")}))

(deftest checkpoints-are-written-whole-and-owner-only
  (when-let [key (keys/key-file)]
    (let [dir (temp/temp-dir)
          {:keys [file]} (sign! dir key nil)]
      (is (= [file (str file ".sig")] (files-below dir)))
      (is (= "rw-------" (mode (io/file dir file))))
      (is (= "rw-------" (mode (io/file dir (str file ".sig"))))))))

(deftest a-checkpoint-whose-rename-fails-leaves-no-partial-file
  (when-let [key (keys/key-file)]
    (let [dir (temp/temp-dir)]
      (is (= ::bfs/failed (refusal-type #(sign! dir key (fake/failing :move 2)))))
      (is (= 1 (count (files-below dir))) "the signature landed, the checkpoint did not")
      (is (re-find #"\.sig$" (first (files-below dir)))))))

(deftest usage-counts-are-replaced-whole-and-owner-only
  (let [f (io/file (temp/temp-dir) "notes.usage.edn")
        log (usage/file-log f)]
    (usage/add! log "2026-11-29" {"e-1" {:returned 1}})
    (is (= "rw-------" (mode f)))
    (is (= 1 (get-in (edn/read-string (slurp f)) [:days "e-1" "2026-11-29" :returned])))
    (testing "a failed rename keeps the counts as they were"
      (let [before (slurp f)
            failing (usage/file-log f {:ops (fake/failing :move 1)})]
        (is (= ::bfs/failed (refusal-type #(usage/add! failing "2026-11-29" {"e-1" {:returned 1}}))))
        (is (= before (slurp f)))
        (is (= ["notes.usage.edn" "notes.usage.edn.lock"] (sort (files-below (.getParentFile f))))
            "no staged file is left, only the lock the writers share")))))

(deftest usage-counts-spell-hidden-code-points-as-escapes
  (let [f (io/file (temp/temp-dir) "notes.usage.edn")
        entry "e‍1"]
    (usage/add! (usage/file-log f) "2026-11-29" {entry {:opened 2}})
    (is (re-find #"\\u200D" (slurp f)))
    (is (= 2 (get-in (edn/read-string (slurp f)) [:days entry "2026-11-29" :opened])))))

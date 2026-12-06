;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.blob
  "The small blob interface of ADR 0002, point 6: list the keys under a
   prefix, read a key, write a key. kajero.blob-store builds a notebook's
   flat-file layout on top of it, so any place that can hold named bytes
   - a directory, an S3 bucket, a map in a test - holds a notebook the
   same way. Keys are relative paths with `/` between their segments.

   `directory` implements it over a directory, for the checkpoints a
   sync carries beside a notebook; kajero.s3/bucket over S3."
  (:require [briko.fs :as bfs]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:import (java.io File)
           (java.nio.file Files)))

(set! *warn-on-reflection* true)

(defprotocol Blobs
  (keys-under [blobs prefix]
    "Every key that starts with `prefix` (\"\" for all), sorted.")
  (fetch [blobs key]
    "The bytes of `key`, or nil when there is none.")
  (present? [blobs key]
    "Whether `key` exists.")
  (put-blob! [blobs key bytes if-absent?]
    "Writes `bytes` under `key` whole: a reader sees the old bytes, none,
     or all of the new ones, never part. With `if-absent?` an existing key
     is left as it is. Returns :written or :exists.")
  (describe [blobs]
    "Where the blobs live, for reports: a path or a URL without
     credentials."))

(defn safe-key?
  "Whether `key` is a relative path of plain segments: no empty segment,
   no `.` or `..`, no backslash, no leading `/`. A key from a bucket that
   fails this never reaches a file system."
  [key]
  (and (string? key)
       (not (str/blank? key))
       (not (str/includes? key "\\"))
       (not (str/includes? key "\u0000"))
       (every? #(and (seq %) (not= "." %) (not= ".." %)) (str/split key #"/" -1))))

(defn- check-key!
  [key]
  (when-not (safe-key? key)
    (throw (ex-info "a blob key is not a plain relative path" {:reason :kajero/bad-blob-key}))))

(defrecord Directory [^File dir ops]
  Blobs
  (keys-under [_ prefix]
    (let [root (.toPath dir)]
      (if-not (.isDirectory dir)
        []
        (->> (file-seq dir)
             (filter #(.isFile ^File %))
             ;; briko.fs stages writes in hidden files beside their target
             (remove #(str/starts-with? (.getName ^File %) "."))
             (map #(str/replace (str (.relativize root (.toPath ^File %))) File/separator "/"))
             (filter #(str/starts-with? % prefix))
             (sort)
             (vec)))))
  (fetch [_ key]
    (check-key! key)
    (let [f (io/file dir key)]
      (when (.isFile f) (Files/readAllBytes (.toPath f)))))
  (present? [_ key]
    (check-key! key)
    (.isFile (io/file dir key)))
  (put-blob! [_ key bytes if-absent?]
    (check-key! key)
    (let [f (io/file dir key)]
      (io/make-parents f)
      (if if-absent?
        (try (bfs/atomic-create! f bytes {:ops ops}) :written
             (catch clojure.lang.ExceptionInfo e
               (if (= ::bfs/exists (:type (ex-data e))) :exists (throw e))))
        (do (bfs/atomic-write! f bytes {:private? true :ops ops}) :written))))
  (describe [_] (str dir)))

(defn directory
  "The blobs in directory `dir`, each key a file below it. Option :ops,
   the briko.fs/FileOps that write: briko.fs/real-ops."
  ([dir] (directory dir nil))
  ([dir {:keys [ops]}]
   (->Directory (io/file dir) (or ops bfs/real-ops))))

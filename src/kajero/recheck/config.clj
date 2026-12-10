;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.recheck.config
  "The operator's configuration of re-checks, read from the EDN file
   KAJERO_RECHECKS names. Without it nothing is re-checked.

     {:kajero/rechecks 1
      :actor \"rechecker\"
      :key \"/home/kajero/.config/kajero/keys/rechecker\"
      :tick-ms 60000 :max-per-tick 10
      :outputs \"/var/lib/kajero/recheck-outputs\"
      :checks
      {\"https-ok\" {:description \"the URL answers 2xx over https\"
                   :argv [\"/usr/local/libexec/kajero-checks/https-ok\" {:param \"url\"}]
                   :params {\"url\" {:re \"https://[a-z0-9.-]+(/[A-Za-z0-9._~/-]*)?\" :max-length 512}}
                   :env {\"PATH\" \"/usr/bin:/bin\"}
                   :timeout-ms 10000 :interval-ms 86400000}}}

   The file decides which programs the server runs, so it is trusted
   only as far as its owner is: it must be a regular file, not a link,
   owned by the user the server runs as, writable by nobody else, in a
   directory nobody else may write; anything else refuses the start.
   Every key is checked against kajero.recheck/config-schema, and an
   unknown one is refused, so a misspelt limit fails the start instead of
   being ignored."
  (:require [briko.fs :as bfs]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.recheck :as recheck]))

(def max-file-bytes
  "The largest configuration file read."
  262144)

(defn- refuse!
  [message]
  (throw (ex-info message {:reason :kajero/bad-recheck-config})))

(defn- check-trusted!
  [path]
  (when-let [problem (bfs/ownership-problem path {:type :file})]
    (refuse! (str "the re-check configuration " path " cannot be trusted: " (name problem))))
  (let [dir (.getParentFile (.getAbsoluteFile (io/file path)))]
    (when-let [problem (and dir (bfs/ownership-problem (str dir) {:type :directory}))]
      (refuse! (str "the directory of the re-check configuration " path " cannot be trusted: " (name problem))))))

(defn- read-file
  [path]
  (let [f (io/file path)]
    (when-not (.isFile f)
      (refuse! (str "the re-check configuration " path " is not a file")))
    (check-trusted! path)
    (when (< (long max-file-bytes) (.length f))
      (refuse! (str "the re-check configuration " path " exceeds " max-file-bytes " bytes")))
    (try (edn/read-string {:readers {} :default (fn [tag _] (throw (ex-info (str "unknown tag " tag) {})))}
                          (slurp f))
         (catch Exception e
           (refuse! (str "the re-check configuration " path " is not EDN: " (ex-message e)))))))

(defn config
  "The configuration `c` - a map, the path of an EDN file holding one, or
   nil for none - checked and prepared by kajero.recheck/prepare; nil
   for none. Refuses an untrusted file or an invalid configuration with
   :kajero/bad-recheck-config."
  [c]
  (let [m (if (string? c) (read-file c) c)]
    (when (some? m)
      (when-let [ps (seq (recheck/problems m))]
        (refuse! (str "the re-check configuration is invalid: " (str/join "; " ps))))
      (recheck/prepare m))))

(defn from-env
  "The configuration KAJERO_RECHECKS names in the environment `env`, a
   function of a variable's name, or nil when it is unset."
  [env]
  (config (env "KAJERO_RECHECKS")))

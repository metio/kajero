;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.s3.credentials
  "The S3 credentials and region, found the way the AWS tools find them,
   with the parts of that chain that reach the network or run programs
   left out:

     1. AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and
        AWS_SESSION_TOKEN) in the environment, both or neither;
     2. the profile AWS_PROFILE (default `default`) of the shared
        credentials file AWS_SHARED_CREDENTIALS_FILE (default
        ~/.aws/credentials).

   The instance metadata service, SSO, web identity and credential_process
   are not read: the first three are network calls a backup should not
   depend on silently, and the last runs a program named in a file.

   A credentials file that its group or others may read or write is
   refused before it is read, where the file system keeps POSIX
   permissions. Credentials never come from the command line.

   The credentials are held in a `Credentials` value that prints as
   #kajero.s3/credentials[redacted], so neither a log line, a REPL echo
   nor an exception's data can show the secret; `secret` hands it to the
   signer and nobody else."
  (:require [clojure.java.io :as io]
            [clojure.string :as str])
  (:import (java.nio.file Files LinkOption Path)
           (java.nio.file.attribute PosixFilePermissions)))

(set! *warn-on-reflection* true)

(deftype Credentials [access-key-id secret token source]
  Object
  (toString [_] "#kajero.s3/credentials[redacted]"))

(defmethod print-method Credentials [_ ^java.io.Writer w]
  (.write w "#kajero.s3/credentials[redacted]"))

(defn credentials?
  "Whether `x` is a Credentials value."
  [x]
  (instance? Credentials x))

(defn for-signing
  "The map kajero.s3.sigv4/sign takes, built at the moment of signing and
   dropped after."
  [^Credentials c]
  {:access-key-id (.-access-key-id c) :secret (.-secret c) :token (.-token c)})

(defn source
  "Where the credentials came from: :env, or the path and profile of the
   credentials file."
  [^Credentials c]
  (.-source c))

(defn- refuse!
  [message data]
  (throw (ex-info message (assoc data :reason :kajero/s3-credentials))))

(defn- home
  [getenv]
  (or (getenv "HOME") (System/getProperty "user.home")))

(defn parse-ini
  "The sections of the INI text `text` as {section {key value}}: `[name]`
   opens a section, `key = value` sets a key in it, and lines starting
   with # or ; are comments. Names and keys are trimmed; a later key of
   the same name wins, as in the AWS tools."
  [text]
  (loop [[line & more] (str/split-lines (str text)) section nil acc {}]
    (if (nil? line)
      acc
      (let [l (str/trim line)]
        (cond
          (or (str/blank? l) (str/starts-with? l "#") (str/starts-with? l ";"))
          (recur more section acc)

          (re-matches #"\[(.+)\]" l)
          (recur more (str/trim (second (re-matches #"\[(.+)\]" l))) acc)

          (and section (str/includes? l "="))
          (let [[k v] (str/split l #"=" 2)]
            (recur more section (assoc-in acc [section (str/trim k)] (str/trim v))))

          :else (recur more section acc))))))

(defn- path-of ^Path [p] (.toPath (io/file (str p))))

(defn- check-private!
  "Refuses the file at `p` when its group or others may access it."
  [p what]
  (when-let [perms (try (PosixFilePermissions/toString
                         (Files/getPosixFilePermissions (path-of p) (make-array LinkOption 0)))
                        (catch UnsupportedOperationException _ nil))]
    (when-not (str/ends-with? perms "------")
      (refuse! (str what " " p " is " perms "; it must be accessible to its owner only")
               {:path (str p)}))))

(def ^:private max-file-bytes
  "The largest credentials or config file read."
  (* 256 1024))

(defn- read-ini-file
  "The sections of the INI file at `p`, or nil when there is none; refused
   when it is larger than any such file needs to be, or, with
   `private?`, readable by others."
  [p what private?]
  (when (Files/isRegularFile (path-of p) (make-array LinkOption 0))
    (when private? (check-private! p what))
    (when (< (long max-file-bytes) (Files/size (path-of p)))
      (refuse! (str what " " p " is larger than " max-file-bytes " bytes") {:path (str p)}))
    (parse-ini (slurp (io/file (str p))))))

(defn resolve-credentials
  "The Credentials of the environment `getenv` (a function of a variable's
   name) - see the namespace doc - or a refusal naming where it looked."
  [getenv]
  (let [ak (getenv "AWS_ACCESS_KEY_ID")
        sk (getenv "AWS_SECRET_ACCESS_KEY")
        token (not-empty (getenv "AWS_SESSION_TOKEN"))]
    (cond
      (and (not-empty ak) (not-empty sk)) (->Credentials ak sk token :env)
      (or (not-empty ak) (not-empty sk))
      (refuse! "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together" {})
      :else
      (let [file (or (not-empty (getenv "AWS_SHARED_CREDENTIALS_FILE")) (str (home getenv) "/.aws/credentials"))
            profile (or (not-empty (getenv "AWS_PROFILE")) "default")
            section (get (read-ini-file file "credentials file" true) profile)
            ak (get section "aws_access_key_id")
            sk (get section "aws_secret_access_key")]
        (if (and (not-empty ak) (not-empty sk))
          (->Credentials ak sk (not-empty (get section "aws_session_token")) {:file file :profile profile})
          (refuse! (str "no S3 credentials: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or give profile "
                        profile " aws_access_key_id and aws_secret_access_key in " file)
                   {:path file :profile profile}))))))

(defn profile-region
  "The region the AWS config file (AWS_CONFIG_FILE, default ~/.aws/config)
   names for the profile AWS_PROFILE, or nil."
  [getenv]
  (let [file (or (not-empty (getenv "AWS_CONFIG_FILE")) (str (home getenv) "/.aws/config"))
        profile (or (not-empty (getenv "AWS_PROFILE")) "default")
        sections (read-ini-file file "config file" false)]
    (not-empty (get-in sections [(if (= "default" profile) "default" (str "profile " profile)) "region"]))))

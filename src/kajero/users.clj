;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.users
  "Who may log in to the pages: the file KAJERO_OIDC_USERS names, mapping
   the subject of an OIDC ID token to the kajero actor its page writes
   are attributed to.

     {:users [{:subject \"8f1c2b9e-0c55-4d1b-a7a2-1b9f3c2e7d10\" :actor \"seb\"}]}

   A subject is the identifier the provider never reassigns, so the file
   names subjects, never email addresses, which a person or an
   administrator can change. A subject the file does not name is refused
   at login, and taking a subject out of the file ends that person's
   access at their next request, because every request maps its session's
   subject again. The file is re-read whenever its status changes; it
   must belong to this user and be writable by nobody else, since whoever
   can write it decides who reads the notebook."
  (:require [briko.fs :as bfs]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [kajero.verify :as verify]
            [malli.core :as m]
            [malli.error :as me])
  (:import (java.nio.file Files LinkOption Path)))

(set! *warn-on-reflection* true)

(def actor-pattern
  "What an actor name may be: what an ssh allowed-signers principal and a
   label value hold without quoting. Anchored, since malli's :re finds
   the pattern anywhere in the text."
  #"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

(def schema
  "The shape of the users file."
  [:map {:closed true}
   [:users [:vector [:map {:closed true}
                     [:subject [:and :string [:fn {:error/message "1 to 255 characters"} #(<= 1 (count %) 255)]]]
                     [:actor [:re actor-pattern]]]]]])

(defn- refuse!
  [message data]
  (throw (ex-info message (assoc data :reason :kajero/bad-users-file))))

(defn- path-of ^Path [p] (.toPath (java.io.File. (str p))))

(defn read-file
  "The users file at `path` as a map of subject to actor, checked: a
   regular file of this user that neither group nor others may write,
   EDN without tags, fitting `schema`, naming each subject once."
  [path]
  (let [p (str path)]
    (when-not (Files/exists (path-of p) (make-array LinkOption 0))
      (refuse! (str "users file " p " does not exist") {:path p}))
    (when-let [problem (bfs/ownership-problem p {:type :file})]
      (refuse! (str "users file " p " cannot be trusted: " (name problem)) {:path p}))
    (let [v (try (edn/read-string {:readers {} :default (fn [tag _] (throw (ex-info (str "unknown tag " tag) {})))}
                                  (slurp p :encoding "UTF-8"))
                 (catch Exception e
                   (refuse! (str "users file " p " is not readable EDN: " (ex-message e)) {:path p})))]
      (when-let [errors (some-> (m/explain schema v) me/humanize)]
        (refuse! (str "users file " p " does not fit its schema: " (pr-str errors)) {:path p}))
      (let [subjects (map :subject (:users v))]
        (when-not (= (count subjects) (count (set subjects)))
          (refuse! (str "users file " p " names a subject twice") {:path p})))
      (into {} (map (juxt :subject :actor)) (:users v)))))

(defn source
  "The users file at `path` as the server reads it: read now, so a
   missing or insecure file fails the start, and again whenever its
   status changes."
  [path]
  (let [src {:path (str path) :cache (atom nil)}]
    (reset! (:cache src) {:status (verify/file-status (path-of path)) :users (read-file path)})
    src))

(defn users
  "The map of subject to actor of `src` as its file is now. A file that
   can no longer be read admits nobody until it can, rather than keeping
   an allow-list its operator may have meant to change."
  [{:keys [path cache]}]
  (let [status (verify/file-status (path-of path))
        cur @cache]
    (if (and cur (some? status) (= status (:status cur)))
      (:users cur)
      (try (let [us (read-file path)]
             (reset! cache {:status status :users us})
             us)
           (catch clojure.lang.ExceptionInfo _
             (reset! cache nil)
             {})))))

(defn actor-of
  "The actor `subject` logs in as, or nil when the users file of `src`
   does not name it."
  [src subject]
  (when-not (str/blank? subject)
    (get (users src) subject)))

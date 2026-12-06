;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence.config
  "The operator's configuration of the evidence resolvers beyond tik, read
   from the EDN file KAJERO_EVIDENCE names:

     {:git {:repositories {\"metio/kajero\" {:path \"/srv/git/kajero\" :branch \"origin/main\"}}
            :ttl-ms 600000}
      :url {:fetch true
            :hosts #{\"github.com\" \"raw.githubusercontent.com\"}
            :max-bytes 4194304 :timeout-ms 10000 :connect-timeout-ms 5000
            :max-redirects 3 :ttl-ms 3600000}
      :github {:token-file \"/etc/kajero/github-token\"
               :owners #{\"metio\"}
               :max-bytes 1048576 :timeout-ms 10000 :connect-timeout-ms 5000
               :ttl-ms 600000 :min-interval-ms 1000 :reserve 100}}

   Without :git no commit is checked, without :fetch true no URL is
   fetched, and without :github no pull request or issue is asked about;
   their items stay opaque text. The GitHub token is never in this file:
   :token-file names the file holding it, which only its owner may read. Every key is checked and an
   unknown one is refused, so a misspelt limit fails the start instead of
   being ignored. Limits have ceilings (64 MiB, 60 s, 5 redirects, a day),
   and nothing here can turn off the public-address check, https or the
   pinning of the connection."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [kajero.evidence.git :as git]
            [kajero.evidence.github :as github]
            [kajero.evidence.url :as url]
            [malli.core :as m]
            [malli.error :as me]))

(def max-file-bytes
  "The largest configuration file read."
  65536)

(def ^:private revision-pattern #"^[A-Za-z0-9_][A-Za-z0-9._/{}^~-]{0,254}$")

(def schema
  "The configuration's malli schema."
  [:map {:closed true}
   [:git {:optional true}
    [:map {:closed true}
     [:repositories
      [:map-of {:max 1000}
       [:and :string [:fn {:error/message "a repository name is path-like segments of letters, digits, . _ and -"} git/valid-name?]]
       [:map {:closed true}
        [:path [:and :string [:fn {:error/message "the path of a clone must be absolute"}
                              #(.isAbsolute (io/file ^String %))]]]
        [:branch {:optional true} [:re revision-pattern]]]]]
     [:ttl-ms {:optional true} [:int {:min 1000 :max 86400000}]]]]
   [:url {:optional true}
    [:map {:closed true}
     [:fetch :boolean]
     [:hosts {:optional true} [:set {:max 1000} [:re #"^[a-z0-9.-]{1,253}$"]]]
     [:max-bytes {:optional true} [:int {:min 1 :max 67108864}]]
     [:timeout-ms {:optional true} [:int {:min 100 :max 60000}]]
     [:connect-timeout-ms {:optional true} [:int {:min 100 :max 60000}]]
     [:max-redirects {:optional true} [:int {:min 0 :max 5}]]
     [:ttl-ms {:optional true} [:int {:min 1000 :max 86400000}]]]]
   [:github {:optional true}
    [:map {:closed true}
     [:token-file [:and :string [:fn {:error/message "the path of the token file must be absolute"}
                                 #(.isAbsolute (io/file ^String %))]]]
     [:owners {:optional true} [:set {:min 1 :max 1000} [:re github/owner-pattern]]]
     [:max-bytes {:optional true} [:int {:min 1024 :max 4194304}]]
     [:timeout-ms {:optional true} [:int {:min 100 :max 60000}]]
     [:connect-timeout-ms {:optional true} [:int {:min 100 :max 60000}]]
     [:ttl-ms {:optional true} [:int {:min 60000 :max 86400000}]]
     [:min-interval-ms {:optional true} [:int {:min 100 :max 60000}]]
     [:reserve {:optional true} [:int {:min 0 :max 5000}]]]]])

(defn- refuse!
  [message data]
  (throw (ex-info message (assoc data :reason :kajero/bad-evidence-config))))

(defn- read-file
  [path]
  (let [f (io/file path)]
    (when-not (.isFile f)
      (refuse! (str "the evidence configuration " path " is not a file") {}))
    (when (< (long max-file-bytes) (.length f))
      (refuse! (str "the evidence configuration " path " exceeds " max-file-bytes " bytes") {}))
    (try (edn/read-string (slurp f))
         (catch Exception e
           (refuse! (str "the evidence configuration " path " is not EDN: " (ex-message e)) {})))))

(defn config
  "The configuration `c`, a map, the path of an EDN file holding one, or
   nil for none, after checking it against `schema`; refuses an invalid
   one with :kajero/bad-evidence-config."
  [c]
  (let [m (if (string? c) (read-file c) c)]
    (when (some? m)
      (when-not (m/validate schema m)
        (refuse! (str "the evidence configuration is invalid: " (pr-str (me/humanize (m/explain schema m))))
                 {}))
      m)))

(defn resolvers
  "The resolvers configuration `c` (already checked) turns on, in a fixed
   order: git, url, then github. `opts` go to each (:verify, :clock).
   Refuses a GitHub token file that cannot be read as a token, without
   the token, with :kajero/bad-evidence-config."
  [c opts]
  (cond-> []
    (seq (get-in c [:git :repositories]))
    (conj (git/resolver (get-in c [:git :repositories])
                        (merge opts (select-keys (:git c) [:ttl-ms]))))

    (true? (get-in c [:url :fetch]))
    (conj (url/resolver (dissoc (:url c) :fetch) opts))

    (:github c)
    (conj (try (github/resolver (:github c) opts)
               (catch clojure.lang.ExceptionInfo e
                 (refuse! (str "the GitHub token file cannot be used: " (ex-message e)) {}))))))

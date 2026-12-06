;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence-config-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.evidence :as ev]
            [kajero.evidence.config :as config]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(defn- refusal [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(def ^:private valid
  {:git {:repositories {"metio/kajero" {:path "/srv/git/kajero" :branch "origin/main"}} :ttl-ms 60000}
   :url {:fetch true :hosts #{"github.com"} :max-bytes 1000 :timeout-ms 1000 :max-redirects 1}})

(deftest a-valid-configuration-turns-on-git-and-url-in-order
  (is (= valid (config/config valid)))
  (is (= ["git" "url"] (mapv ev/kind (config/resolvers valid {:verify :sync}))))
  (testing "fetching stays off unless it is true"
    (is (= ["git"] (mapv ev/kind (config/resolvers (assoc-in valid [:url :fetch] false) {})))))
  (testing "no configuration, no resolvers"
    (is (nil? (config/config nil)))
    (is (= [] (config/resolvers nil {})))))

(deftest an-invalid-configuration-is-refused
  (doseq [[label c] {"an unknown top-level key" (assoc valid :gitlab {})
                     "an unknown url key, such as turning off the public-address check" (assoc-in valid [:url :public-only?] false)
                     "plain http" (assoc-in valid [:url :allow-insecure-http?] true)
                     "a relative clone path" (assoc-in valid [:git :repositories "metio/kajero" :path] "kajero")
                     "a repository name that is a path" {:git {:repositories {"../etc" {:path "/x"}}}}
                     "a branch that reads as an option" (assoc-in valid [:git :repositories "metio/kajero" :branch] "--output=/tmp/x")
                     "a body limit over 64 MiB" (assoc-in valid [:url :max-bytes] 67108865)
                     "a deadline over a minute" (assoc-in valid [:url :timeout-ms] 60001)
                     "more than five redirects" (assoc-in valid [:url :max-redirects] 6)
                     "fetch that is no boolean" (assoc-in valid [:url :fetch] "yes")
                     "a host with a scheme" (assoc-in valid [:url :hosts] #{"https://github.com"})}]
    (is (= :kajero/bad-evidence-config (refusal #(config/config c))) label)))

(def ^:private github {:token-file "/etc/kajero/github-token" :owners #{"metio"} :max-bytes 1048576 :reserve 100})

(deftest a-github-configuration-is-closed
  (is (= {:github github} (config/config {:github github})))
  (doseq [[label c] {"a relative token file" (assoc github :token-file "github-token")
                     "a token in the file itself" (assoc github :token "x")
                     "another API host" (assoc github :api "https://evil.example")
                     "turning off the public-address check" (assoc github :public-only? false)
                     "no token file" (dissoc github :token-file)
                     "an owner that is a path" (assoc github :owners #{"metio/kajero"})
                     "an empty owner set" (assoc github :owners #{})
                     "a body limit over 4 MiB" (assoc github :max-bytes 4194305)
                     "a lifetime under a minute" (assoc github :ttl-ms 59999)
                     "requests closer than 100 ms" (assoc github :min-interval-ms 99)
                     "a reserve over 5000" (assoc github :reserve 5001)}]
    (is (= :kajero/bad-evidence-config (refusal #(config/config {:github c}))) label)))

(deftest a-configuration-file-is-read-as-edn
  (let [dir (temp/temp-dir)
        f (str dir "/evidence.edn")]
    (spit f (pr-str valid))
    (is (= valid (config/config f)))
    (testing "a missing, oversized or malformed file is refused"
      (is (= :kajero/bad-evidence-config (refusal #(config/config (str dir "/missing.edn")))))
      (spit f (str/join (repeat 70000 " ")))
      (is (= :kajero/bad-evidence-config (refusal #(config/config f))))
      (spit f "{:git")
      (is (= :kajero/bad-evidence-config (refusal #(config/config f))))
      (spit f "#=(java.lang.System/exit 1)")
      (is (= :kajero/bad-evidence-config (refusal #(config/config f)))))))

(deftest a-notebook-with-an-invalid-configuration-does-not-open
  (is (= :kajero/bad-evidence-config
         (refusal #(k/notebook {:dir (str (temp/temp-dir) "/notes") :evidence-config {:nope 1}})))))

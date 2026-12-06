;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence-github-test
  "No test here reaches the network or GitHub: requests go to a scripted
   transport standing in for the GitHub API, whose unscripted hops are
   refused, api.github.com resolves through a scripted resolver, and the
   token is made up for each run."
  (:require [babashka.fs :as fs]
            [briko.clock :as clock]
            [briko.clock.fake :as cfake]
            [briko.http.fake :as hfake]
            [briko.json :as json]
            [briko.net.fake :as nfake]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.evidence :as ev]
            [kajero.evidence.config :as config]
            [kajero.evidence.github :as gh]
            [kajero.log :as log]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(def ^:private start-ms 1700000000000)
(def ^:private github-ip "140.82.112.6")
(def ^:private sha-a (str/join (repeat 40 "a")))
(def ^:private sha-b (str/join (repeat 40 "b")))
(def ^:private pull-api "https://api.github.com/repos/metio/kajero/pulls/67")
(def ^:private pull-item "https://github.com/metio/kajero/pull/67")
(def ^:private issue-api "https://api.github.com/repos/metio/kajero/issues/9")
(def ^:private issue-item "https://github.com/metio/kajero/issues/9")

(defn- made-up-token
  "A token shaped like a GitHub one, made at run time so the source holds
   no credential-shaped literal."
  []
  (str "gh" "p_" (str/join (repeatedly 36 #(rand-nth "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")))))

(defn- token-file!
  "A token file only its owner may read, holding `token`."
  [token]
  (let [f (str (temp/temp-dir) "/github-token")]
    (spit f (str token "\n"))
    (fs/set-posix-file-permissions f "rw-------")
    f))

(defn- json-body [m] (json/write-string m))

(defn- setup
  "A cfg, state and fake clock for `check` over the scripted `rules`, with
   the token file of `token`."
  [token rules & [cfg]]
  (let [transport (hfake/transport rules)
        c (cfake/clock {:wall-ms start-ms})]
    {:transport transport
     :clock c
     :state (atom {:blocked-until 0 :failures 0 :last-request 0})
     :cfg (merge gh/defaults
                 {:token-file (token-file! token)
                  :http {:transport transport :resolver (nfake/resolver {"api.github.com" [github-ip]})}}
                 cfg)}))

(defn- check [{:keys [cfg state clock]} item]
  (gh/check cfg state clock (gh/cites item)))

(deftest the-reader-takes-exactly-a-pull-request-or-issue-url
  (is (= {:evidence pull-item :url pull-item :owner "metio" :repo "kajero" :type :pull :number 67}
         (gh/cites pull-item)))
  (is (= {:evidence (str issue-item "/") :url issue-item :owner "metio" :repo "kajero" :type :issue :number 9}
         (gh/cites (str issue-item "/"))))
  (is (= "some.repo_x-1" (:repo (gh/cites "https://github.com/Some-Owner/some.repo_x-1/pull/1"))))
  (doseq [item [(str pull-item "#issuecomment-123")
                (str pull-item "#discussion_r1")
                (str pull-item "?w=1")
                (str pull-item "/files")
                (str pull-item "/commits/" sha-a)
                "http://github.com/metio/kajero/pull/67"
                "https://www.github.com/metio/kajero/pull/67"
                "https://GITHUB.com/metio/kajero/pull/67"
                "https://api.github.com/repos/metio/kajero/pulls/67"
                "https://github.com/metio/kajero/pull/067"
                "https://github.com/metio/kajero/pull/0"
                "https://github.com/metio/kajero/pull/1234567890"
                "https://github.com/metio/../pull/1"
                "https://github.com/metio/./pull/1"
                "https://github.com/-metio/kajero/pull/1"
                "https://github.com/metio/kajero/pulls/1"
                "https://github.com/metio/kajero/discussions/1"
                "https://github.com/metio/kajero/pull/67 merged"
                (str "see " pull-item)
                (str "url:" pull-item)
                "https://user@github.com/metio/kajero/pull/67"]]
    (is (nil? (gh/cites item)) item)))

(deftest a-merged-pull-request-is-verified-with-its-merge-commit
  (let [token (made-up-token)
        s (setup token [[[:get pull-api] {:status 200 :body (json-body {:number 67 :state "closed" :merged true
                                                                        :merged_at "2026-12-06T03:40:00Z"
                                                                        :merge_commit_sha sha-a
                                                                        :head {:sha sha-b}})}]])
        r (check s pull-item)]
    (is (= {:url pull-item :repository "metio/kajero" :number 67 :type "pull-request"
            :verification :verified :state "closed" :merged true :merge-commit sha-a :head sha-b
            :reason (str "the pull request was merged as " (subs sha-a 0 12))}
           r))
    (testing "the request goes to api.github.com with the token in the Authorization header only"
      (let [[hop & more] (hfake/calls (:transport s))]
        (is (nil? more))
        (is (= :get (:method hop)))
        (is (= pull-api (:url hop)))
        (is (= (str "Bearer " token) (get (:headers hop) "Authorization")))
        (is (= "application/vnd.github+json" (get (:headers hop) "Accept")))
        (is (not (str/includes? (:url hop) token)))))))

(deftest an-open-or-closed-unmerged-pull-request-is-verified-with-its-state
  (let [answer (fn [m] (check (setup (made-up-token) [[[:get pull-api] {:status 200 :body (json-body m)}]]) pull-item))]
    (is (= [:verified "open" false "the pull request exists and is open"]
           ((juxt :verification :state :merged :reason)
            (answer {:state "open" :merged false :merge_commit_sha sha-a :head {:sha sha-b}}))))
    (testing "an open pull request's test merge commit is not reported"
      (is (nil? (:merge-commit (answer {:state "open" :merged false :merge_commit_sha sha-a})))))
    (is (= [:verified "closed" false "the pull request exists and was closed without merging"]
           ((juxt :verification :state :merged :reason)
            (answer {:state "closed" :merged false :merged_at nil}))))
    (testing "values that are not what GitHub sends are dropped or refused"
      (let [r (answer {:state "open" :merged false :head {:sha "not-a-sha"}})]
        (is (= :verified (:verification r)))
        (is (not (contains? r :head))))
      (is (= :unverifiable (:verification (answer {:state "<script>"}))))
      (is (= :unverifiable (:verification (answer [1 2 3])))))))

(deftest issues-are-verified-with-their-state
  (let [answer (fn [m] (check (setup (made-up-token) [[[:get issue-api] {:status 200 :body (json-body m)}]]) issue-item))]
    (is (= {:url issue-item :repository "metio/kajero" :number 9 :type "issue"
            :verification :verified :state "closed" :state-reason "completed"
            :reason "the issue exists and is closed"}
           (answer {:state "closed" :state_reason "completed"})))
    (is (= "the issue exists and is open" (:reason (answer {:state "open" :state_reason nil}))))
    (testing "an issue number that is a pull request says so"
      (let [r (answer {:state "open" :pull_request {:url "x"}})]
        (is (= [:verified true "the issue is a pull request and is open"]
               ((juxt :verification :pull-request :reason) r)))))))

(deftest a-missing-pull-request-fails
  (let [s (setup (made-up-token) [[[:get pull-api] {:status 404 :body "{\"message\":\"Not Found\"}"}]])]
    (is (= {:verification :failed :status 404
            :reason "GitHub knows no such pull request, or the token cannot read the repository"}
           (select-keys (check s pull-item) [:verification :status :reason])))))

(deftest a-rate-limit-holds-every-request-back-until-github-allows-it
  (let [s (setup (made-up-token) [[[:get pull-api] (hfake/in-turn
                                                    {:status 429 :headers {"retry-after" "120"}}
                                                    {:status 200 :body (json-body {:state "open" :merged false})})]])
        start (clock/wall-ms (:clock s))
        r (check s pull-item)]
    (is (= :unverifiable (:verification r)))
    (is (= 429 (:status r)))
    (is (str/starts-with? (:reason r) "GitHub is not asked again before "))
    (is (= (str (java.time.Instant/ofEpochMilli (+ start 120000))) (:retry-at r)))
    (testing "meanwhile no request goes out, for any item"
      (cfake/advance! (:clock s) 60000)
      (is (= :unverifiable (:verification (check s pull-item))))
      (is (= :unverifiable (:verification (check s issue-item))))
      (is (= 1 (count (hfake/calls (:transport s))))))
    (testing "the cached refusal lives only until requests resume"
      (is (= 60000 (gh/ttl-of (:cfg s) (:state s) (:clock s) r))))
    (testing "afterwards GitHub is asked again"
      (cfake/advance! (:clock s) 60001)
      (is (= :verified (:verification (check s pull-item))))
      (is (= 2 (count (hfake/calls (:transport s))))))))

(deftest a-403-with-no-requests-left-waits-for-the-reset
  (let [reset-s (+ 3600 (quot start-ms 1000))
        s (setup (made-up-token) [[[:get pull-api] {:status 403 :headers {"x-ratelimit-remaining" "0"
                                                                          "x-ratelimit-reset" (str reset-s)}}]])
        r (check s pull-item)]
    (is (= :unverifiable (:verification r)))
    (is (= (* 1000 reset-s) (:blocked-until @(:state s))))
    (testing "a rate limit asking for less than a minute still waits a minute"
      (let [s (setup (made-up-token) [[[:get pull-api] {:status 429 :headers {"retry-after" "1"}}]])
            start (clock/wall-ms (:clock s))]
        (check s pull-item)
        (is (= (+ start 60000) (:blocked-until @(:state s))))))
    (testing "a wait past an hour is cut to an hour"
      (let [s (setup (made-up-token) [[[:get pull-api] {:status 429 :headers {"retry-after" "999999"}}]])
            start (clock/wall-ms (:clock s))]
        (check s pull-item)
        (is (= (+ start 3600000) (:blocked-until @(:state s))))))))

(deftest a-low-quota-keeps-the-reserve-for-other-users-of-the-token
  (let [reset-s (+ 1800 (quot start-ms 1000))
        s (setup (made-up-token) [[[:get pull-api] {:status 200 :headers {"x-ratelimit-remaining" "50"
                                                                          "x-ratelimit-reset" (str reset-s)}
                                                    :body (json-body {:state "open" :merged false})}]])]
    (is (= :verified (:verification (check s pull-item))))
    (is (= :unverifiable (:verification (check s issue-item))))
    (is (= 1 (count (hfake/calls (:transport s)))))
    (testing "with a smaller reserve the next request goes out"
      (let [s (setup (made-up-token) [[[:get pull-api] {:status 200 :headers {"x-ratelimit-remaining" "50"
                                                                              "x-ratelimit-reset" (str reset-s)}
                                                        :body (json-body {:state "open" :merged false})}]]
                     {:reserve 10})]
        (check s pull-item)
        (check s pull-item)
        (is (= 2 (count (hfake/calls (:transport s)))))))))

(deftest failures-back-off-doubling
  (let [s (setup (made-up-token) [[[:get pull-api] {:status 502}]])
        start (clock/wall-ms (:clock s))]
    (is (= {:verification :unverifiable :status 502 :reason "GitHub answered 502"}
           (select-keys (check s pull-item) [:verification :status :reason])))
    (is (= (+ start 30000) (:blocked-until @(:state s))))
    (cfake/advance! (:clock s) 30000)
    (check s pull-item)
    (is (= (+ start 30000 60000) (:blocked-until @(:state s))))
    (testing "a refused token backs off too"
      (let [s (setup (made-up-token) [[[:get pull-api] {:status 401 :body "{\"message\":\"Bad credentials\"}"}]])
            r (check s pull-item)]
        (is (= "GitHub refused the token (401)" (:reason r)))
        (is (pos? (long (:blocked-until @(:state s)))))))
    (testing "a connection failure gives a reason and backs off"
      (let [s (setup (made-up-token) [[[:get pull-api] (hfake/connect-failed)]])]
        (is (= "GitHub could not be reached" (:reason (check s pull-item))))
        (is (= 1 (:failures @(:state s))))))))

(deftest requests-are-spaced-by-the-minimum-interval
  (let [s (setup (made-up-token) [[[:get pull-api] {:status 200 :body (json-body {:state "open" :merged false})}]])]
    (check s pull-item)
    (check s pull-item)
    (is (= [1000] (cfake/sleeps (:clock s))))))

(deftest oversized-answers-are-refused
  (testing "declared over the limit"
    (let [s (setup (made-up-token) [[[:get pull-api] {:status 200 :headers {"content-length" "5000"}
                                                      :body (hfake/sized-body 5000)}]]
                   {:max-bytes 2048})]
      (is (= "GitHub's answer exceeds the size limit" (:reason (check s pull-item))))))
  (testing "without a length"
    (let [s (setup (made-up-token) [[[:get pull-api] {:status 200
                                                      :body (json-body {:state "open" :body (str/join (repeat 5000 "x"))})}]]
                   {:max-bytes 2048})]
      (is (= :unverifiable (:verification (check s pull-item)))))))

(deftest only-api-github-com-is-asked
  (testing "a redirect within api.github.com is followed, as for a renamed repository"
    (let [moved "https://api.github.com/repositories/1/pulls/67"
          s (setup (made-up-token) [[[:get pull-api] {:status 301 :headers {"location" moved}}]
                                    [[:get moved] {:status 200 :body (json-body {:state "open" :merged false})}]])]
      (is (= :verified (:verification (check s pull-item))))))
  (testing "a redirect to another host is refused and never sent"
    (let [s (setup (made-up-token) [[[:get pull-api] {:status 302 :headers {"location" "https://evil.example/x"}}]])]
      (is (= "GitHub redirected away from api.github.com" (:reason (check s pull-item))))
      (is (= [pull-api] (mapv :url (hfake/calls (:transport s)))))))
  (testing "api.github.com resolving to a private address is refused before any connection"
    (let [transport (hfake/transport [])
          s (assoc-in (setup (made-up-token) [])
                      [:cfg :http] {:transport transport :resolver (nfake/resolver {"api.github.com" ["10.0.0.1"]})})]
      (is (= "api.github.com resolves to an address that is not on the public internet" (:reason (check s pull-item))))
      (is (= [] (hfake/calls transport))))))

(deftest the-owner-allow-list-is-applied-before-any-request
  (let [s (setup (made-up-token) [] {:owners #{"metio"}})]
    (is (= "the owner is not in the allowed owners"
           (:reason (check s "https://github.com/someone/else/pull/1"))))
    (is (= [] (hfake/calls (:transport s))))))

(deftest the-token-file-is-checked-at-the-start-and-read-for-every-request
  (let [token (made-up-token)
        f (token-file! token)]
    (testing "a file others may read refuses the start, without the token in the refusal"
      (fs/set-posix-file-permissions f "rw-r--r--")
      (let [e (try (config/resolvers {:github {:token-file f}} {}) nil
                   (catch clojure.lang.ExceptionInfo e e))]
        (is (= :kajero/bad-evidence-config (:reason (ex-data e))))
        (is (not (str/includes? (str (ex-message e) (pr-str (ex-data e))) token)))))
    (testing "a missing file refuses the start"
      (is (thrown? clojure.lang.ExceptionInfo (config/resolvers {:github {:token-file (str f ".missing")}} {}))))
    (testing "a file that disappears later makes checks unverifiable"
      (let [s (setup token [])]
        (fs/delete (get-in s [:cfg :token-file]))
        (is (= "the GitHub token file cannot be read" (:reason (check s pull-item))))
        (is (= [] (hfake/calls (:transport s))))))))

(deftest the-token-never-reaches-a-result-a-log-or-an-error
  (let [token (made-up-token)
        scenarios [{:status 200 :body (json-body {:state "closed" :merged true :merge_commit_sha sha-a})}
                   {:status 404 :body (str "{\"message\":\"" token "\"}")}
                   {:status 401 :body (str "{\"message\":\"Bad credentials " token "\"}")}
                   {:status 429 :headers {"retry-after" "5"}}
                   {:status 500 :body token}
                   {:status 200 :body (str "not json " token)}
                   {:status 200 :headers {"content-length" "9999999"} :body (hfake/sized-body 10)}
                   (hfake/timed-out)
                   (hfake/tls-failed)]
        lines (atom [])
        err (java.io.StringWriter.)
        out (java.io.StringWriter.)]
    (with-redefs [log/write-line! #(swap! lines conj %)]
      (binding [*err* err *out* out]
        (doseq [answer scenarios]
          (let [transport (hfake/transport [[[:get pull-api] answer]])
                f (token-file! token)
                cfg {:token-file f :http {:transport transport :resolver (nfake/resolver {"api.github.com" [github-ip]})}}
                nb (k/notebook {:dir (str (temp/temp-dir) "/notes")
                                :resolvers [(gh/resolver cfg {:verify :sync})]})
                {id :entry} (k/write! nb {:title "t" :labels {"kind" "fact"} :actor "claude" :evidence [pull-item]})
                checks (:evidence-checks (k/entry nb id))]
            (is (= 1 (count checks)))
            (is (= "github" (:kind (first checks))))
            (is (not (str/includes? (pr-str checks) token)) (pr-str answer))
            (is (= (str "Bearer " token) (get-in (first (hfake/calls transport)) [:headers "Authorization"])))
            (k/close! nb)))))
    (is (not-any? #(str/includes? % token) @lines))
    (is (not (str/includes? (str err) token)))
    (is (not (str/includes? (str out) token)))))

(deftest a-notebook-asks-github-only-when-configured-and-never-on-a-write
  (let [entry {:title "t" :labels {"kind" "fact"} :actor "claude" :evidence [pull-item]}]
    (testing "without :github the item stays opaque"
      (let [nb (k/notebook {:dir (str (temp/temp-dir) "/notes") :evidence-config {}})
            {id :entry} (k/write! nb entry)]
        (is (not (contains? (k/entry nb id) :evidence-checks)))))
    (testing "with it, the entry carries the result, and results are reused"
      (let [transport (hfake/transport [[[:get pull-api] {:status 200 :body (json-body {:state "closed" :merged true
                                                                                        :merge_commit_sha sha-a})}]])
            nb (k/notebook {:dir (str (temp/temp-dir) "/notes")
                            :resolvers [(gh/resolver {:token-file (token-file! (made-up-token))
                                                      :http {:transport transport
                                                             :resolver (nfake/resolver {"api.github.com" [github-ip]})}}
                                                     {:verify :sync})]})
            {id :entry} (k/write! nb (assoc entry :evidence [pull-item (str pull-item "/")]))]
        (is (empty? (hfake/calls transport)) "a write never asks GitHub")
        (is (= [[pull-item "github" :verified sha-a] [(str pull-item "/") "github" :verified sha-a]]
               (mapv (juxt :evidence :kind :verification :merge-commit) (:evidence-checks (k/entry nb id)))))
        (dotimes [_ 3] (k/entry nb id))
        (is (= 1 (count (hfake/calls transport))) "both spellings and every read share one request")
        (k/close! nb)))))

(deftest a-background-resolver-answers-pending-first
  (let [transport (hfake/transport [[[:get pull-api] {:status 200 :body (json-body {:state "open" :merged false})}]])
        r (gh/resolver {:token-file (token-file! (made-up-token))
                        :min-interval-ms 100
                        :http {:transport transport :resolver (nfake/resolver {"api.github.com" [github-ip]})}})
        ref (gh/cites pull-item)]
    (is (= :pending (:verification (ev/resolve-ref r ref))))
    (is (= :verified (:verification (loop [n 0]
                                      (let [v (ev/resolve-ref r ref)]
                                        (if (and (= :pending (:verification v)) (< n 500))
                                          (do (Thread/sleep 10) (recur (inc n)))
                                          v))))))))

(deftest a-merged-result-is-reused-for-a-day
  (let [s (setup (made-up-token) [])]
    (is (= gh/merged-ttl-ms (gh/ttl-of (:cfg s) (:state s) (:clock s) {:verification :verified :merged true})))
    (is (= 600000 (gh/ttl-of (:cfg s) (:state s) (:clock s) {:verification :verified :merged false})))
    (is (= 30000 (gh/ttl-of (:cfg s) (:state s) (:clock s) {:verification :unverifiable})))))

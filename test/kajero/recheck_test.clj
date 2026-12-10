;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.recheck-test
  (:require [briko.digest :as digest]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [kajero.recheck :as recheck])
  (:import (java.time Instant)))

(def ^:private base-config
  {:kajero/rechecks 1
   :actor "rechecker"
   :key "/keys/rechecker"
   :checks {"https-ok" {:description "the URL answers 2xx"
                        :argv ["/usr/libexec/https-ok" {:param "url"}]
                        :params {"url" {:re "https://[a-z0-9.-]+(/[a-z0-9/]*)?" :max-length 64}}}
            "dns" {:argv ["/usr/bin/dig" "+short" {:param "name"} {:param "type"}
                          {:param "server" :prefix "@"}]
                   :params {"name" {:re "[a-z0-9.-]{1,253}"}
                            "type" {:enum #{"A" "AAAA"}}
                            "server" {:re "[0-9.]+" :optional? true}}
                   :interval-ms 3600000
                   :retry-ms 600000}
            "scan" {:argv ["/usr/bin/bb" "run" "runbooks/detectives/dns.clj" "--output" "json"]
                    :judge :gumshoe
                    :dir "/srv/casebook"}}})

(def ^:private cfg (recheck/prepare base-config))

(defn- check [id] (get-in cfg [:checks id]))

(defn- t ^Instant [s] (Instant/parse s))

;; -------------------------------------------------------- configuration

(deftest a-valid-configuration-has-no-problems
  (is (= [] (recheck/problems base-config))))

(deftest the-configuration-is-closed
  (is (seq (recheck/problems (assoc base-config :shell true))) "an unknown top-level key")
  (is (seq (recheck/problems (assoc-in base-config [:checks "dns" :shell] "/bin/sh")))
      "an unknown check key")
  (is (seq (recheck/problems (assoc-in base-config [:checks "dns" :params "name" :fn] 'eval)))
      "an unknown rule key")
  (is (seq (recheck/problems (dissoc base-config :kajero/rechecks))) "the format version is required")
  (is (seq (recheck/problems (assoc base-config :kajero/rechecks 2))) "an unknown format version"))

(deftest the-program-is-a-fixed-absolute-path
  (is (some #(str/includes? % "fixed absolute path")
            (recheck/problems (assoc-in base-config [:checks "https-ok" :argv] ["curl" {:param "url"}]))))
  (is (some #(str/includes? % "fixed absolute path")
            (recheck/problems (assoc-in base-config [:checks "https-ok" :argv] [{:param "url"}])))
      "an entry cannot choose the program"))

(deftest every-placeholder-is-declared-and-every-parameter-used
  (is (some #(str/includes? % "does not declare")
            (recheck/problems (assoc-in base-config [:checks "https-ok" :argv] ["/bin/x" {:param "host"}]))))
  (is (some #(str/includes? % "never uses it")
            (recheck/problems (assoc-in base-config [:checks "https-ok" :argv] ["/bin/x"])))))

(deftest a-rule-has-exactly-one-of-re-or-enum
  (is (some #(str/includes? % "exactly one of")
            (recheck/problems (assoc-in base-config [:checks "https-ok" :params "url"] {:max-length 9}))))
  (is (some #(str/includes? % "exactly one of")
            (recheck/problems (assoc-in base-config [:checks "https-ok" :params "url"] {:re "x" :enum #{"x"}})))))

(deftest an-invalid-pattern-is-a-problem
  (is (some #(str/includes? % "invalid :re")
            (recheck/problems (assoc-in base-config [:checks "https-ok" :params "url" :re] "(unclosed")))))

(deftest exits-that-say-nothing-about-the-entry-are-refused
  (doseq [code [124 126 127 128 137 255 -1]]
    (is (seq (recheck/problems (assoc-in base-config [:checks "dns" :held-exit] #{code}))) (str code)))
  (is (some #(str/includes? % "cannot both hold and fail")
            (recheck/problems (-> base-config
                                  (assoc-in [:checks "dns" :held-exit] #{0 3})
                                  (assoc-in [:checks "dns" :failed-exit] #{3}))))))

(deftest check-ids-parameter-names-and-limits-are-bounded
  (is (seq (recheck/problems (assoc-in base-config [:checks "Bad Id"] (check "dns")))))
  (is (seq (recheck/problems (assoc-in base-config [:checks "dns" :params "Name"] {:re "x"}))))
  (is (seq (recheck/problems (assoc-in base-config [:checks "dns" :timeout-ms] 3600000))) "a deadline past 10 min")
  (is (seq (recheck/problems (assoc-in base-config [:checks "dns" :interval-ms] 1000))) "an interval under a minute")
  (is (seq (recheck/problems (assoc-in base-config [:checks "dns" :dir] "relative/dir"))))
  (is (seq (recheck/problems (assoc base-config :key "relative/key"))))
  (is (seq (recheck/problems (assoc base-config :checks {}))) "re-checks configured with no check"))

(deftest prepare-fills-defaults-and-names-each-check
  (let [c (check "https-ok")]
    (is (= "https-ok" (:id c)))
    (is (= :exit (:judge c)))
    (is (= #{0} (:held-exit c)))
    (is (= #{1} (:failed-exit c)))
    (is (= {} (:env c)) "a check inherits no environment unless it names one")
    (is (= 60000 (:timeout-ms c)))
    (is (= 86400000 (:interval-ms c)))
    (is (re-matches #"sha256:[0-9a-f]{64}" (:digest c)))
    (is (= 10 (:max-per-tick cfg)))
    (is (true? (:require-signed? cfg)))))

(deftest the-definition-digest-changes-with-the-definition
  (is (not= (:digest (check "https-ok"))
            (:digest (get-in (recheck/prepare (assoc-in base-config [:checks "https-ok" :timeout-ms] 5000))
                             [:checks "https-ok"]))))
  (is (= (:digest (check "https-ok")) (:digest (get-in (recheck/prepare base-config) [:checks "https-ok"])))))

;; ----------------------------------------------------------------- labels

(deftest named-reads-the-check-and-its-parameters
  (is (nil? (recheck/named {"kind" "fact"})))
  (is (= {:check "dns" :params {"name" "example.org" "type" "A"}}
         (recheck/named {"kind" "fact" "recheck" "dns" "recheck.name" "example.org" "recheck.type" "A"})))
  (is (= {:check nil :params {"name" "x"}} (recheck/named {"recheck.name" "x"}))))

(deftest validate-params-applies-every-rule
  (let [dns (check "dns")]
    (is (= [] (recheck/validate-params dns {"name" "example.org" "type" "A"})))
    (is (= [] (recheck/validate-params dns {"name" "example.org" "type" "A" "server" "9.9.9.9"})))
    (testing "the whole value must match, not a part of it"
      (is (seq (recheck/validate-params dns {"name" "example.org; rm -rf /" "type" "A"})))
      (is (seq (recheck/validate-params dns {"name" "EXAMPLE.org" "type" "A"}))))
    (testing "an enum admits only its values"
      (is (seq (recheck/validate-params dns {"name" "example.org" "type" "MX"}))))
    (testing "missing, undeclared, empty"
      (is (some #(str/includes? % "needs parameter name") (recheck/validate-params dns {"type" "A"})))
      (is (some #(str/includes? % "takes no parameter cmd")
                (recheck/validate-params dns {"name" "a" "type" "A" "cmd" "x"})))
      (is (some #(str/includes? % "empty") (recheck/validate-params dns {"name" "" "type" "A"}))))))

(deftest a-value-never-becomes-an-option
  (let [c (recheck/prepare (assoc-in base-config [:checks "dns" :params "name" :re] ".*"))
        dns (get-in c [:checks "dns"])]
    (is (some #(str/includes? % "starts with -") (recheck/validate-params dns {"name" "-oProxyCommand=x" "type" "A"})))
    (let [allowed (get-in (recheck/prepare (assoc-in base-config [:checks "dns" :params "name"] {:re "-?[a-z]+" :allow-dash? true}))
                          [:checks "dns"])]
      (is (= [] (recheck/validate-params allowed {"name" "-abc" "type" "A"})) "unless the operator allows it"))))

(deftest control-characters-and-overlong-values-are-refused
  (let [dns (get-in (recheck/prepare (assoc-in base-config [:checks "dns" :params "name" :re] "(?s).*")) [:checks "dns"])]
    (is (some #(str/includes? % "control character") (recheck/validate-params dns {"name" "a\nb" "type" "A"})))
    (is (some #(str/includes? % "control character") (recheck/validate-params dns {"name" "a\u0000b" "type" "A"})))
    (is (some #(str/includes? % "longer than 256") (recheck/validate-params dns {"name" (str/join (repeat 257 "a")) "type" "A"}))))
  (is (some #(str/includes? % "longer than 64")
            (recheck/validate-params (check "https-ok") {"url" (str "https://" (str/join (repeat 60 "a")))}))))

(deftest argv-puts-each-value-in-one-element
  (let [dns (check "dns")]
    (is (= ["/usr/bin/dig" "+short" "example.org" "A"]
           (recheck/argv dns {"name" "example.org" "type" "A"}))
        "an absent optional parameter leaves its element out")
    (is (= ["/usr/bin/dig" "+short" "example.org" "AAAA" "@9.9.9.9"]
           (recheck/argv dns {"name" "example.org" "type" "AAAA" "server" "9.9.9.9"}))
        "behind its fixed prefix")))

(deftest request-says-why-a-check-cannot-run
  (is (nil? (recheck/request cfg {"kind" "fact"})))
  (is (= :no-check (:problem (recheck/request cfg {"recheck.name" "x"}))))
  (is (= :not-configured (:problem (recheck/request nil {"recheck" "dns"}))))
  (is (= :unknown-check (:problem (recheck/request cfg {"recheck" "rm"}))))
  (is (str/includes? (:message (recheck/request cfg {"recheck" "rm"})) "https-ok"))
  (is (= :bad-params (:problem (recheck/request cfg {"recheck" "dns" "recheck.name" "x"}))))
  (is (= ["/usr/bin/dig" "+short" "a.org" "A"]
         (:argv (recheck/request cfg {"recheck" "dns" "recheck.name" "a.org" "recheck.type" "A"})))))

(deftest advice-warns-about-a-check-that-would-not-run
  (is (nil? (recheck/advice cfg {"kind" "fact"})))
  (is (nil? (recheck/advice cfg {"recheck" "dns" "recheck.name" "a.org" "recheck.type" "A"})))
  (is (= 1 (count (recheck/advice cfg {"recheck" "dns"}))))
  (is (str/starts-with? (first (recheck/advice cfg {"recheck" "dns"})) "recheck: "))
  (is (str/includes? (first (recheck/advice nil {"recheck" "dns"})) "no re-checks are configured")))

(deftest param-label-recognises-parameter-keys
  (is (recheck/param-label? "recheck.name"))
  (is (not (recheck/param-label? "recheck")))
  (is (not (recheck/param-label? "kind"))))

(deftest listing-shows-rules-and-hides-the-program
  (let [l (recheck/listing cfg true)
        dns (first (filter #(= "dns" (:id %)) (:checks l)))]
    (is (true? (:enabled l)))
    (is (true? (:scheduled l)))
    (is (= "rechecker" (:actor l)))
    (is (= ["A" "AAAA"] (get-in dns [:params "type" :enum])))
    (is (= 256 (get-in dns [:params "name" :max-length])))
    (is (not (str/includes? (pr-str l) "/usr/bin/dig")) "no argv")
    (is (not (str/includes? (pr-str l) "/srv/casebook")) "no working directory")
    (is (not (str/includes? (pr-str l) "/keys/rechecker")) "no key path"))
  (is (= {:enabled false :scheduled false :actor nil :checks []} (recheck/listing nil true))))

;; -------------------------------------------------------------------- due

(def ^:private labels-ok {"kind" "fact" "recheck" "dns" "recheck.name" "a.org" "recheck.type" "A"})

(defn- candidate
  [& {:as over}]
  (merge {:entry "e1" :revision "sha256-r1" :labels labels-ok :signature :verified :observed nil} over))

(deftest an-entry-never-checked-on-its-revision-is-due
  (let [{:keys [due skipped]} (recheck/due {:cfg cfg :now (t "2026-12-06T10:00:00Z") :attempts {}} [(candidate)])]
    (is (= [] skipped))
    (is (= 1 (count due)))
    (is (= "dns" (get-in due [0 :check :id])))
    (is (= ["/usr/bin/dig" "+short" "a.org" "A"] (get-in due [0 :argv])))
    (is (= Long/MAX_VALUE (get-in due [0 :overdue-ms])))))

(deftest an-observation-holds-the-check-off-for-its-interval
  (let [now (t "2026-12-06T10:00:00Z")
        run (fn [observed] (:due (recheck/due {:cfg cfg :now now :attempts {}} [(candidate :observed (t observed))])))]
    (is (empty? (run "2026-12-06T09:30:00Z")) "half an hour ago, interval one hour")
    (is (= 1 (count (run "2026-12-06T09:00:00Z"))) "exactly one interval ago")
    (is (= 1800000 (:overdue-ms (first (run "2026-12-06T08:30:00Z")))))))

(deftest an-inconclusive-run-is-retried-after-its-retry-time
  (let [now (t "2026-12-06T10:00:00Z")
        run (fn [attempt-at observed]
              (:due (recheck/due {:cfg cfg :now now
                                  :attempts {["e1" "sha256-r1"] {:at (t attempt-at) :inconclusive? true}}}
                                 [(candidate :observed (some-> observed t))])))]
    (is (empty? (run "2026-12-06T09:55:00Z" nil)) "5 min ago, retry after 10")
    (is (= 1 (count (run "2026-12-06T09:50:00Z" nil))) "10 min ago")
    (testing "a conclusive run counts its interval"
      (is (empty? (:due (recheck/due {:cfg cfg :now now
                                      :attempts {["e1" "sha256-r1"] {:at (t "2026-12-06T09:50:00Z") :inconclusive? false}}}
                                     [(candidate)])))))
    (testing "an attempt on another revision does not count"
      (is (= 1 (count (:due (recheck/due {:cfg cfg :now now
                                          :attempts {["e1" "sha256-old"] {:at (t "2026-12-06T09:59:00Z") :inconclusive? false}}}
                                         [(candidate)]))))))))

(deftest next-run-takes-the-later-of-observation-and-attempt
  (let [dns (check "dns")]
    (is (nil? (recheck/next-run dns nil nil)))
    (is (= (t "2026-12-06T11:00:00Z") (recheck/next-run dns (t "2026-12-06T10:00:00Z") nil)))
    (is (= (t "2026-12-06T10:20:00Z")
           (recheck/next-run dns (t "2026-12-06T09:00:00Z") {:at (t "2026-12-06T10:10:00Z") :inconclusive? true})))
    (is (= (t "2026-12-06T11:00:00Z")
           (recheck/next-run dns (t "2026-12-06T10:00:00Z") {:at (t "2026-12-06T09:59:00Z") :inconclusive? true}))
        "an observation after the failed attempt rules")))

(deftest a-revision-without-a-verified-signature-starts-nothing
  (let [{:keys [due skipped]} (recheck/due {:cfg cfg :now (t "2026-12-06T10:00:00Z") :attempts {}}
                                           [(candidate :signature :unsigned)
                                            (candidate :entry "e2" :signature :bad-signature)])]
    (is (empty? due))
    (is (= [:unsigned :unsigned] (mapv :reason skipped))))
  (testing "unless the operator turns the rule off"
    (is (= 1 (count (:due (recheck/due {:cfg (assoc cfg :require-signed? false) :now (t "2026-12-06T10:00:00Z") :attempts {}}
                                       [(candidate :signature :unsigned)])))))))

(deftest broken-labels-are-skipped-with-their-reason
  (let [{:keys [due skipped]} (recheck/due {:cfg cfg :now (t "2026-12-06T10:00:00Z") :attempts {}}
                                           [(candidate :entry "a" :labels {"recheck" "rm"})
                                            (candidate :entry "b" :labels {"recheck" "dns" "recheck.name" "-x" "recheck.type" "A"})
                                            (candidate :entry "c" :labels {"recheck.name" "x"})
                                            (candidate :entry "d" :labels {"kind" "fact"})])]
    (is (empty? due))
    (is (= [["a" :unknown-check] ["b" :bad-params] ["c" :no-check]] (mapv (juxt :entry :reason) skipped)))))

(deftest due-comes-most-overdue-first-then-by-entry
  (let [now (t "2026-12-06T10:00:00Z")
        {:keys [due]} (recheck/due {:cfg cfg :now now :attempts {}}
                                   [(candidate :entry "b" :observed (t "2026-12-06T08:00:00Z"))
                                    (candidate :entry "c")
                                    (candidate :entry "a" :observed (t "2026-12-06T07:00:00Z"))
                                    (candidate :entry "d")])]
    (is (= ["c" "d" "a" "b"] (mapv :entry due)))))

;; ------------------------------------------------------------------ judge

(deftest judge-by-exit
  (let [dns (check "dns")]
    (is (= {:outcome :held} (recheck/judge dns {:exit 0 :launched? true})))
    (is (= {:outcome :failed} (recheck/judge dns {:exit 1 :launched? true})))
    (is (= :unexpected-exit (:reason (recheck/judge dns {:exit 2 :launched? true}))) "a crash is no verdict")
    (is (= :unexpected-exit (:reason (recheck/judge dns {:exit 139 :launched? true}))))))

(deftest a-run-that-could-not-finish-is-never-held
  (let [dns (check "dns")]
    (doseq [[result reason] [[{:exit 124 :timed-out? true :launched? true} :timed-out]
                             [{:exit 0 :timed-out? true :launched? true} :timed-out]
                             [{:exit 127 :launched? false} :not-launched]
                             [{:exit 0 :launched? false} :not-launched]
                             [{:exit 0 :launched? true :stopped? true} :stopped]
                             [{:launched? true} :no-exit]]]
      (is (= {:outcome :inconclusive :reason reason} (recheck/judge dns result)) (pr-str result)))))

(defn- gumshoe-out [findings checked]
  (str "{\"findings\":[" (str/join "," findings) "],\"checked\":[" (str/join "," checked) "],\"summary\":{}}"))

(deftest judge-a-gumshoe-report
  (let [scan (check "scan")
        read "{\"name\":\"soa\",\"description\":\"SOA serials agree\"}"
        unread "{\"name\":\"ns\",\"unread\":true}"
        warning "{\"severity\":\"warning\",\"summary\":\"serials differ\"}"
        info "{\"severity\":\"info\",\"summary\":\"note\"}"]
    (is (= {:outcome :held :findings 0} (recheck/judge scan {:exit 0 :out (gumshoe-out [] [read])})))
    (is (= {:outcome :held :findings 0} (recheck/judge scan {:exit 0 :out (gumshoe-out [info] [read])}))
        "an info finding is below the default :fail-on")
    (is (= {:outcome :failed :findings 1} (recheck/judge scan {:exit 1 :out (gumshoe-out [warning info] [read])})))
    (is (= :failed (:outcome (recheck/judge (assoc scan :fail-on :info) {:exit 0 :out (gumshoe-out [info] [read])}))))
    (is (= :failed (:outcome (recheck/judge scan {:exit 1 :out (gumshoe-out ["{\"severity\":\"bogus\"}"] [read])})))
        "an unknown severity counts as the worst")
    (testing "a detective that read nothing proves nothing"
      (is (= {:outcome :inconclusive :reason :unread} (recheck/judge scan {:exit 0 :out (gumshoe-out [] [read unread])})))
      (is (= {:outcome :inconclusive :reason :unread} (recheck/judge scan {:exit 0 :out (gumshoe-out [] [])}))))
    (testing "an unreadable report"
      (is (= :unparseable (:reason (recheck/judge scan {:exit 0 :out "no issues found"}))))
      (is (= :unparseable (:reason (recheck/judge scan {:exit 0 :out "[]"}))))
      (is (= :truncated (:reason (recheck/judge scan {:exit 0 :out (gumshoe-out [] [read]) :out-truncated? true})))))
    (is (= :timed-out (:reason (recheck/judge scan {:exit 124 :timed-out? true :out (gumshoe-out [] [read])})))
        "a deadline beats a report")))

;; ------------------------------------------------------------ observation

(deftest the-output-digest-is-taken-over-the-output-record
  (let [r (recheck/output-record ["/bin/x" "a"] {:exit 0 :out "ok\n" :err ""})]
    (is (str/includes? r ":argv [\"/bin/x\" \"a\"]"))
    (is (= (str "sha256:" (digest/sha256-hex r)) (recheck/output-digest r)))
    (is (not= (recheck/output-digest r)
              (recheck/output-digest (recheck/output-record ["/bin/x" "a"] {:exit 0 :out "ok" :err ""}))))))

(deftest held-and-failed-become-observations-and-inconclusive-nothing
  (let [item {:entry "e1" :revision "sha256-r1" :check (check "dns")}
        result {:exit 0 :out "1.2.3.4\n" :err ""}]
    (is (nil? (recheck/observation item result {:outcome :inconclusive :reason :timed-out} "sha256:ab" 5)))
    (let [o (recheck/observation item result {:outcome :held} "sha256:ab" 5)]
      (is (= "held" (:outcome o)))
      (is (= "sha256-r1" (:revision o)) "on the revision that named the check")
      (is (= (str "recheck:dns@" (:digest (check "dns"))) (first (:evidence o))))
      (is (= "output:sha256:ab" (second (:evidence o))))
      (is (= "exit 0 after 5 ms; stdout 8 characters, stderr 0 characters" (nth (:evidence o) 2))))
    (is (= "failed" (:outcome (recheck/observation item (assoc result :exit 1) {:outcome :failed} "sha256:ab" 5))))))

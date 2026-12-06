;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence-url-test
  "No test here reaches the network: requests go to a scripted transport,
   whose unscripted hops are refused, or to a server on 127.0.0.1, and
   host names resolve through a scripted resolver."
  (:require [briko.digest :as digest]
            [briko.http.fake :as hfake]
            [briko.http.fake-server :as server]
            [briko.net.fake :as nfake]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.evidence :as ev]
            [kajero.evidence.url :as url]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(def ^:private body "the exact bytes the writer read\n")
(def ^:private pin (digest/sha256-hex (.getBytes ^String body "UTF-8")))
(def ^:private public-ip "93.184.216.34")

(defn- ref-of [u]
  (url/cites (str "url:" u "#sha256=" pin)))

(defn- fetch
  "Checks `u` with the scripted `resolver` and `rules`, under extra `cfg`."
  [u resolver rules & [cfg]]
  (url/check (merge url/defaults
                    {:http {:resolver (nfake/resolver resolver) :transport (hfake/transport rules)}}
                    cfg)
             (ref-of u)))

(deftest the-reader-takes-https-urls-with-a-sha256-pin-only
  (is (= {:evidence (str "url:https://example.org/a/b?c=1#sha256=" pin)
          :url "https://example.org/a/b?c=1" :host "example.org" :sha256 pin}
         (url/cites (str "url:https://example.org/a/b?c=1#sha256=" pin))))
  (testing "the host is lower-cased"
    (is (= "example.org" (:host (url/cites (str "url:https://EXAMPLE.org/#sha256=" pin))))))
  (doseq [item [(str "url:http://example.org/#sha256=" pin)
                "url:https://example.org/"
                "https://example.org/"
                (str "https://example.org/#sha256=" pin)
                (str "url:https://example.org/#sha256=" (str/upper-case pin))
                (str "url:https://example.org/#sha512=" pin)
                (str "url:https://example.org/#sha256=" pin "&x=1")
                (str "url:https://user:pw@example.org/#sha256=" pin)
                (str "url:https:///nohost#sha256=" pin)
                (str "url:file:///etc/passwd#sha256=" pin)
                (str "url:https://example.org/" (str/join (repeat 5000 "a")) "#sha256=" pin)]]
    (is (nil? (url/cites item)) item)))

(deftest the-pinned-body-is-verified-and-other-bytes-fail
  (let [ok (fetch "https://example.org/x" {"example.org" [public-ip]}
                  [[[:get "https://example.org/x"] {:status 200 :body body}]])]
    (is (= {:url "https://example.org/x" :sha256-pinned pin :verification :verified
            :reason "the body has the pinned SHA-256"}
           ok)))
  (let [bad (fetch "https://example.org/x" {"example.org" [public-ip]}
                   [[[:get "https://example.org/x"] {:status 200 :body "changed"}]])]
    (is (= :failed (:verification bad)))
    (is (= (digest/sha256-hex (.getBytes "changed" "UTF-8")) (:sha256 bad)))))

(deftest another-status-is-unverifiable
  (is (= {:verification :unverifiable :reason "the server answered 404" :status 404}
         (select-keys (fetch "https://example.org/x" {"example.org" [public-ip]}
                             [[[:get "https://example.org/x"] {:status 404 :body body}]])
                      [:verification :reason :status]))))

(def ^:private refused-reason "the host resolves to an address that is not on the public internet")

(deftest hosts-resolving-to-non-public-addresses-are-refused-before-any-connection
  (doseq [[label addresses] {"loopback" ["127.0.0.1"]
                             "10/8" ["10.1.2.3"]
                             "172.16/12" ["172.16.0.1"]
                             "192.168/16" ["192.168.1.1"]
                             "169.254/16 (cloud metadata)" ["169.254.169.254"]
                             "100.64/10" ["100.64.0.1"]
                             "0.0.0.0" ["0.0.0.0"]
                             "::1" ["::1"]
                             "IPv4-mapped loopback" ["::ffff:127.0.0.1"]
                             "IPv4-mapped 10/8" ["::ffff:10.0.0.1"]
                             "fe80::/10" ["fe80::1"]
                             "fc00::/7" ["fd00::1"]
                             "one private among public" [public-ip "10.0.0.1"]}]
    (let [transport (hfake/transport [])
          r (url/check (merge url/defaults {:http {:resolver (nfake/resolver {"evil.example" addresses})
                                                   :transport transport}})
                       (ref-of "https://evil.example/x"))]
      (is (= {:verification :unverifiable :reason refused-reason}
             (select-keys r [:verification :reason]))
          label)
      (is (= [] (hfake/calls transport)) label))))

(deftest ip-literal-urls-to-non-public-addresses-are-refused
  (doseq [[u literal] [["https://127.0.0.1/x" "127.0.0.1"]
                       ["https://10.0.0.1/x" "10.0.0.1"]
                       ["https://169.254.169.254/latest/meta-data" "169.254.169.254"]
                       ["https://[::1]/x" "::1"]
                       ["https://[::ffff:127.0.0.1]/x" "::ffff:127.0.0.1"]]]
    (let [transport (hfake/transport [])
          r (url/check (merge url/defaults {:http {:resolver (nfake/resolver {literal [literal]
                                                                              (str "[" literal "]") [literal]})
                                                   :transport transport}})
                       (ref-of u))]
      (is (= :unverifiable (:verification r)) u)
      (is (= [] (hfake/calls transport)) u))))

(deftest a-redirect-to-http-is-refused
  (let [r (fetch "https://example.org/x" {"example.org" [public-ip]}
                 [[[:get "https://example.org/x"] {:status 302 :headers {"location" "http://example.org/y"}}]
                  [[:get "http://example.org/y"] {:status 200 :body body}]])]
    (is (= :unverifiable (:verification r)))
    (is (#{"the URL or a redirect is not https" "a redirect was refused: it leaves https or the allowed hosts"}
         (:reason r)))))

(deftest a-redirect-to-a-private-address-is-refused
  (let [r (fetch "https://example.org/x" {"example.org" [public-ip] "internal.example" ["10.0.0.5"]}
                 [[[:get "https://example.org/x"] {:status 302 :headers {"location" "https://internal.example/y"}}]
                  [[:get "https://internal.example/y"] {:status 200 :body body}]])]
    (is (= refused-reason (:reason r)))))

(deftest https-redirects-are-followed-within-the-limit
  (let [rules [[[:get "https://example.org/x"] {:status 302 :headers {"location" "https://example.org/y"}}]
               [[:get "https://example.org/y"] {:status 200 :body body}]]]
    (is (= :verified (:verification (fetch "https://example.org/x" {"example.org" [public-ip]} rules))))
    (is (= "too many redirects"
           (:reason (fetch "https://example.org/x" {"example.org" [public-ip]}
                           [[[:get "https://example.org/x"] {:status 302 :headers {"location" "https://example.org/y"}}]
                            [[:get "https://example.org/y"] {:status 302 :headers {"location" "https://example.org/z"}}]
                            [[:get "https://example.org/z"] {:status 200 :body body}]]
                           {:max-redirects 1}))))
    (testing "without redirects allowed, a 3xx is the answer"
      (is (= "the server answered 302"
             (:reason (fetch "https://example.org/x" {"example.org" [public-ip]} rules {:max-redirects 0})))))))

(deftest the-host-allowlist-is-applied-to-the-url-and-every-redirect
  (let [transport (hfake/transport [])]
    (is (= {:verification :unverifiable :reason "the host is not in the allowed hosts"}
           (select-keys (url/check (merge url/defaults {:hosts #{"github.com"}
                                                        :http {:transport transport
                                                               :resolver (nfake/resolver {"example.org" [public-ip]})}})
                                   (ref-of "https://example.org/x"))
                        [:verification :reason])))
    (is (= [] (hfake/calls transport))))
  (is (= "a redirect was refused: it leaves https or the allowed hosts"
         (:reason (fetch "https://github.com/x" {"github.com" [public-ip] "example.org" [public-ip]}
                         [[[:get "https://github.com/x"] {:status 302 :headers {"location" "https://example.org/y"}}]
                          [[:get "https://example.org/y"] {:status 200 :body body}]]
                         {:hosts #{"github.com"}})))))

(deftest a-body-declared-over-the-limit-is-refused
  (is (= "the body exceeds the size limit"
         (:reason (fetch "https://example.org/x" {"example.org" [public-ip]}
                         [[[:get "https://example.org/x"] {:status 200 :headers {"content-length" "2000"}
                                                           :body (hfake/sized-body 2000)}]]
                         {:max-bytes 1000})))))

(defn- loopback-check
  "Checks `path` on the test server with :public-only? off, which only a
   test can do: the configuration has no such key."
  [{server-url :url} path cfg]
  (url/check (merge url/defaults {:http {:public-only? false}} cfg)
             {:url (str server-url path) :host "127.0.0.1" :sha256 pin}))

(deftest size-and-time-limits-hold-against-a-real-server
  (testing "a body without a length is cut off at the limit"
    (server/with-server
      {:status 200 :chunks (repeat 20 (str/join (repeat 100 "a"))) :chunked? true}
      (fn [s]
        (is (= "the body exceeds the size limit" (:reason (loopback-check s "/big" {:max-bytes 1000})))))))
  (testing "a server that drips the body is cut off at the deadline"
    (server/with-server
      {:status 200 :chunks (repeat 50 "a") :pause-ms 100}
      (fn [s]
        (let [started (System/nanoTime)
              r (loopback-check s "/slow" {:timeout-ms 500})]
          (is (= "the server did not answer in time" (:reason r)))
          (is (< (/ (- (System/nanoTime) started) 1e6) 4000))))))
  (testing "a server that never answers is cut off at the deadline"
    (server/with-server
      {:silent? true}
      (fn [s]
        (is (= "the server did not answer in time" (:reason (loopback-check s "/silent" {:timeout-ms 300})))))))
  (testing "the pinned body from a real server verifies"
    (server/with-server
      {:status 200 :body body}
      (fn [s]
        (is (= :verified (:verification (loopback-check s "/ok" {})))))))
  (testing "with :public-only? on, the same loopback server is refused"
    (server/with-server
      {:status 200 :body body}
      (fn [{server-url :url :as s}]
        (let [u (str/replace server-url "http://" "https://")]
          (is (= :unverifiable (:verification (url/check url/defaults {:url (str u "/ok") :host "127.0.0.1" :sha256 pin}))))
          (is (= [] (server/requests s))))))))

(deftest results-are-reused-so-readers-cannot-multiply-fetches
  (let [transport (hfake/transport [[[:get "https://example.org/x"] {:status 200 :body body}]])
        r (url/resolver {:http {:transport transport :resolver (nfake/resolver {"example.org" [public-ip]})}}
                        {:verify :sync})
        item (str "url:https://example.org/x#sha256=" pin)]
    (dotimes [_ 5] (ev/results r [item]))
    (is (= 1 (count (hfake/calls transport))))))

(deftest a-notebook-fetches-only-when-the-operator-turns-fetching-on
  (let [item (str "url:https://example.org/x#sha256=" pin)
        entry {:title "t" :labels {"kind" "fact"} :actor "claude" :evidence [item]}]
    (testing "without :fetch true the item stays opaque"
      (let [nb (k/notebook {:dir (str (temp/temp-dir) "/notes") :evidence-config {:url {:fetch false}}})
            {id :entry} (k/write! nb entry)]
        (is (not (contains? (k/entry nb id) :evidence-checks)))))
    (testing "with it, the entry carries the result"
      (let [transport (hfake/transport [[[:get "https://example.org/x"] {:status 200 :body body}]])
            nb (k/notebook {:dir (str (temp/temp-dir) "/notes")
                            :resolvers [(url/resolver {:http {:transport transport
                                                              :resolver (nfake/resolver {"example.org" [public-ip]})}}
                                                      {:verify :sync})]})
            {id :entry} (k/write! nb entry)]
        (is (= [[item "url" :verified]] (mapv (juxt :evidence :kind :verification) (:evidence-checks (k/entry nb id)))))
        (testing "a write never fetches"
          (k/write! nb (assoc entry :title "u" :evidence [(str "url:https://example.org/other#sha256=" pin)]))
          (is (= 1 (count (hfake/calls transport)))))))))

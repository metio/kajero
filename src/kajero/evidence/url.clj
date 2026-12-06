;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence.url
  "Digest-pinned URLs as a kind of evidence (see kajero.evidence). An item

     url:https://<host>/<path>#sha256=<64 hex digits>

   cites the exact bytes a URL served when the writer read it. The
   fragment is the pin: it never reaches the server, and the check compares
   the SHA-256 of the body the server answers now with it. A URL without
   a pin, or with any other fragment, is not read, so plain links stay
   opaque text.

   Fetching is off unless the operator turns it on, because it makes the
   server open connections that writers chose. When it is on, every fetch
   goes through briko.http with :public-only?: https only, the host
   resolved once and refused unless every address is on the public
   internet (no loopback, private, carrier-grade NAT, link-local,
   multicast, documentation or reserved range, IPv4-mapped and NAT64
   addresses judged by the IPv4 address they carry), the connection pinned
   to the checked address so a second DNS answer cannot move it (DNS
   rebinding), redirects followed only to https and re-checked the same
   way, the body read within a byte limit and the whole request within a
   deadline. An optional host allowlist narrows it further, redirects
   included. No credential, cookie or header of the reader is sent.

   - :verified: the server answered 200 with a body whose SHA-256 is the
     pinned one.
   - :failed: it answered 200 with other bytes; :sha256 holds the digest
     it served.
   - :unverifiable: anything else - another status, a refused host or
     address, a body over the limit, a deadline, a TLS failure - with the
     reason.

   Fetches run one at a time on the resolver's background thread, and a
   result, a failure included, is reused for its time-to-live, so readers
   cannot make the server fetch a URL more often than that."
  (:require [briko.digest :as digest]
            [briko.http :as http]
            [clojure.string :as str]
            [kajero.evidence :as ev])
  (:import (java.net URI)))

(def max-item-chars
  "The longest evidence item read as a URL."
  4096)

(def ^:private pinned #"^url:(https://[^\s#]+)#sha256=([0-9a-f]{64})$")

(defn- host-of
  "The lower-cased host of the https URL `s`, or nil when it has none or
   carries user info."
  [s]
  (try
    (let [u (URI. s)]
      (when (and (= "https" (some-> (.getScheme u) str/lower-case))
                 (seq (.getHost u))
                 (nil? (.getRawUserInfo u)))
        (str/lower-case (.getHost u))))
    (catch Exception _ nil)))

(defn cites
  "The reference {:evidence :url :host :sha256} the evidence string `item`
   cites, or nil."
  [item]
  (when (<= (count item) max-item-chars)
    (when-let [[_ url pin] (re-matches pinned item)]
      (when-let [host (host-of url)]
        {:evidence item :url url :host host :sha256 pin}))))

(def defaults
  "The fetch limits where the configuration names none: 4 MiB of body,
   10 s for the whole request, 5 s to connect, 3 redirects, results reused
   for an hour."
  {:max-bytes 4194304
   :timeout-ms 10000
   :connect-timeout-ms 5000
   :max-redirects 3
   :ttl-ms 3600000})

(def ^:private reasons
  {::http/address-refused "the host resolves to an address that is not on the public internet"
   ::http/insecure-url "the URL or a redirect is not https"
   ::http/invalid-url "the URL cannot be fetched"
   ::http/too-large "the body exceeds the size limit"
   ::http/timeout "the server did not answer in time"
   ::http/idle-timeout "the server did not answer in time"
   ::http/connect-timeout "the server did not answer in time"
   ::http/connect-failed "the server could not be reached"
   ::http/tls-failed "the TLS handshake failed"
   ::http/too-many-redirects "too many redirects"
   ::http/redirect-refused "a redirect was refused: it leaves https or the allowed hosts"})

(defn check
  "Fetches the URL of the reference {:url :host :sha256} and compares the
   digest of its body. `cfg` holds the limits of `defaults`, :hosts (a set
   of allowed host names, or nil for any public host) and :http, options
   merged into briko.http's last, for tests (a :transport, a :resolver)."
  [{:keys [hosts max-bytes timeout-ms connect-timeout-ms max-redirects] http-opts :http} {:keys [url host sha256]}]
  (let [base {:url url :sha256-pinned sha256}]
    (if (and hosts (not (contains? hosts host)))
      (assoc base :verification :unverifiable :reason "the host is not in the allowed hosts")
      (try
        (let [{:keys [status body]}
              (http/request :get url
                            (merge {:public-only? true
                                    :max-bytes max-bytes
                                    :timeout-ms timeout-ms
                                    :connect-timeout-ms connect-timeout-ms
                                    :max-redirects max-redirects
                                    :allow-redirect? (when hosts #(contains? hosts (host-of %)))
                                    :as :bytes}
                                   http-opts))]
          (if (= 200 status)
            (let [served (digest/sha256-hex ^bytes body)]
              (if (= served sha256)
                (assoc base :verification :verified :reason "the body has the pinned SHA-256")
                (assoc base :verification :failed :reason "the body has another SHA-256" :sha256 served)))
            (assoc base :verification :unverifiable :reason (str "the server answered " status) :status status)))
        (catch clojure.lang.ExceptionInfo e
          (assoc base :verification :unverifiable
                 :reason (get reasons (:type (ex-data e)) "the URL could not be fetched")))))))

(defn resolver
  "The resolver of digest-pinned URLs under `cfg` (see `check`; missing
   limits from `defaults`). Options of kajero.evidence/checked (:verify,
   :clock, :bound)."
  [cfg & [opts]]
  (let [cfg (merge defaults cfg)]
    (ev/checked (merge (select-keys opts [:verify :clock :bound])
                       {:kind "url"
                        :cites cites
                        :check #(check cfg %)
                        :key (juxt :url :sha256)
                        :ttl-ms (:ttl-ms cfg)}))))

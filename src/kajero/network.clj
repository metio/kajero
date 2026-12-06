;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.network
  "Where the server listens and whom it believes about the client.

   The server binds 127.0.0.1 unless KAJERO_BIND names another address.
   Binding any address that is not loopback needs an OIDC login, so
   nothing on the network reads the pages without one, and needs either
   TLS of its own (KAJERO_TLS_CERT and KAJERO_TLS_KEY) or a reverse proxy
   that terminates TLS, named in KAJERO_TRUSTED_PROXIES. Without TLS of
   its own, a server on such an address answers only the trusted proxies,
   so nobody on the network reaches it in plain text around the proxy.

   X-Forwarded-For and X-Forwarded-Host are read only from a peer in
   KAJERO_TRUSTED_PROXIES and ignored from everybody else. The client is
   the rightmost address of X-Forwarded-For that is not a trusted proxy.
   The URL the server is reached at comes from KAJERO_PUBLIC_URL, never
   from a header, so a forwarded header can change neither the redirect
   URI of a login nor the origin forms are checked against.

   KAJERO_OPS_PORT opens a second listener, on KAJERO_OPS_BIND
   (127.0.0.1 by default), that serves /healthz, /readyz and /metrics and
   nothing else. It reads no notebook content, so it may listen beyond
   loopback without a login, and probes and scrapers reach it where the
   pages answer only a proxy or only on loopback.

   Addresses are IP literals; no host name is ever resolved here."
  (:require [briko.net :as net]
            [clojure.string :as str])
  (:import (java.net InetAddress URI)))

(set! *warn-on-reflection* true)

(defn- refuse!
  [message]
  (throw (ex-info message {:reason :kajero/bad-network-config})))

(defn ip-literal
  "The InetAddress of the IP literal `s`, or nil when `s` is not one. Only
   dotted-decimal IPv4 and IPv6 in hex groups are read, so nothing here
   reaches a resolver."
  ^InetAddress [s]
  (let [t (some-> s str str/trim (str/replace #"^\[(.*)\]$" "$1"))]
    (when (and t (or (re-matches #"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])" t)
                     (and (str/includes? t ":") (re-matches #"[0-9A-Fa-f:.]{2,45}" t))))
      (try (InetAddress/getByName t) (catch Exception _ nil)))))

(defn parse-cidr
  "The network the text `s` names, an address or an address/prefix-length
   such as 10.0.0.0/8 or fd00::/8: {:bytes :bits}."
  [s]
  (let [[a bits] (str/split (str/trim (str s)) #"/" 2)
        addr (or (ip-literal a) (refuse! (str "KAJERO_TRUSTED_PROXIES: " (pr-str s) " is not an IP address or network")))
        bs (.getAddress ^InetAddress addr)
        max-bits (* 8 (alength bs))
        n (if bits (parse-long bits) max-bits)]
    (when-not (and n (<= 0 (long n) max-bits))
      (refuse! (str "KAJERO_TRUSTED_PROXIES: " (pr-str s) " has a prefix length out of range")))
    {:bytes bs :bits n}))

(defn in-network?
  "Whether the address `addr` lies in the network `cidr` (from `parse-cidr`)."
  [{:keys [^bytes bytes bits]} ^InetAddress addr]
  (let [a (.getAddress addr)]
    (and (= (alength a) (alength bytes))
         (every? (fn [i]
                   (let [left (- (long bits) (* 8 (long i)))
                         mask (cond (>= left 8) 0xff (<= left 0) 0 :else (bit-and 0xff (bit-shift-left 0xff (- 8 left))))]
                     (= (bit-and mask (aget a i)) (bit-and mask (aget bytes i)))))
                 (range (alength a))))))

(defn- port-number
  "The TCP port `text` names, 1-65535, or nil."
  [text]
  (when (and text (re-matches #"[0-9]{1,5}" text))
    (let [p (Long/parseLong text)]
      (when (<= 1 p 65535) p))))

(defn ops-listener
  "The operator listener of the environment `env`: {:bind :port} when
   KAJERO_OPS_PORT is set, else nil. KAJERO_OPS_BIND without
   KAJERO_OPS_PORT is refused, since it would open nothing."
  [env]
  (let [port (env "KAJERO_OPS_PORT")
        bind (env "KAJERO_OPS_BIND")]
    (cond
      (and bind (not port))
      (refuse! "KAJERO_OPS_BIND needs KAJERO_OPS_PORT, the port of the operator listener")

      port
      (let [bind (or bind "127.0.0.1")]
        (when-not (port-number port)
          (refuse! "KAJERO_OPS_PORT must be a port number, 1-65535"))
        (when-not (ip-literal bind)
          (refuse! "KAJERO_OPS_BIND must be an IP address, such as 127.0.0.1, 0.0.0.0 or ::"))
        {:bind bind :port (port-number port)}))))

(defn settings
  "The network settings of the environment `env` (a function of a
   variable's name): {:bind :loopback? :tls {:cert :key} :proxies :ops},
   where :ops is the operator listener of `ops-listener`."
  [env]
  (let [bind (or (env "KAJERO_BIND") "127.0.0.1")
        cert (env "KAJERO_TLS_CERT")
        key (env "KAJERO_TLS_KEY")]
    (when-not (ip-literal bind)
      (refuse! "KAJERO_BIND must be an IP address, such as 127.0.0.1, 0.0.0.0 or ::"))
    (when (not= (some? cert) (some? key))
      (refuse! "TLS needs both KAJERO_TLS_CERT and KAJERO_TLS_KEY"))
    {:bind bind
     :loopback? (net/loopback-host? bind)
     :tls (when cert {:cert cert :key key})
     :proxies (mapv parse-cidr (remove str/blank? (str/split (or (env "KAJERO_TRUSTED_PROXIES") "") #",")))
     :ops (ops-listener env)}))

(defn check!
  "Refuses `settings` the server must not start with: an address that is
   not loopback without an OIDC login (`oidc?`), or without TLS or a
   trusted proxy."
  [{:keys [loopback? tls proxies bind]} oidc?]
  (when-not loopback?
    (when-not oidc?
      (refuse! (str "KAJERO_BIND=" bind " is not a loopback address; serving beyond loopback needs an OIDC login (KAJERO_OIDC_ISSUER)")))
    (when-not (or tls (seq proxies))
      (refuse! (str "KAJERO_BIND=" bind " is not a loopback address; serving beyond loopback needs TLS "
                    "(KAJERO_TLS_CERT and KAJERO_TLS_KEY) or a reverse proxy named in KAJERO_TRUSTED_PROXIES"))))
  nil)

(defn trusted?
  "Whether the peer address `addr` is a trusted proxy of `settings`."
  [{:keys [proxies]} ^InetAddress addr]
  (boolean (and addr (some #(in-network? % addr) proxies))))

(defn answers?
  "Whether the server of `settings` answers the peer `addr` at all: every
   peer when it listens on loopback or speaks TLS itself, else only its
   trusted proxies."
  [{:keys [loopback? tls] :as s} addr]
  (or loopback? (some? tls) (trusted? s addr)))

(defn- header-text
  "A header value of a request's :headers as one string; several values
   joined by commas, as HTTP reads a repeated list header."
  [v]
  (cond (string? v) v (sequential? v) (str/join "," v) :else nil))

(defn client
  "The address of the client of a request from peer `addr` whose
   X-Forwarded-For header is `xff`: the rightmost forwarded address that
   is not a trusted proxy when the peer is one, else the peer itself."
  ^InetAddress [s ^InetAddress addr xff]
  (if-not (and (trusted? s addr) (header-text xff))
    addr
    (loop [hops (reverse (map str/trim (str/split (header-text xff) #",")))
           last-trusted addr]
      (if-let [h (first hops)]
        (if-let [a (ip-literal h)]
          (if (trusted? s a) (recur (rest hops) a) a)
          last-trusted)
        last-trusted))))

(defn effective-request
  "`request` as the server judges it when it came from peer `addr`: with
   :client, the client address as text, and, from a trusted proxy, the
   Host header replaced by a single X-Forwarded-Host value."
  [s ^InetAddress addr request]
  (let [headers (:headers request)
        trusted (trusted? s addr)
        fwd-host (get headers "x-forwarded-host")]
    (cond-> (assoc request :client (some-> (client s addr (get headers "x-forwarded-for")) .getHostAddress))
      (and trusted (string? fwd-host) (not (str/includes? fwd-host ",")))
      (assoc-in [:headers "host"] (str/trim fwd-host)))))

(defn public-guard
  "The briko.loopback guard configuration of a server reached at
   `public-url` (scheme and authority): the Host values that name it, with
   and without the scheme's default port, and its origin."
  [public-url max-bytes]
  (let [u (URI. public-url)
        scheme (str/lower-case (.getScheme u))
        host (str/lower-case (.getHost u))
        host (if (str/includes? host ":") (str "[" (str/replace host #"^\[|\]$" "") "]") host)
        port (.getPort u)
        default (if (= "https" scheme) 443 80)
        authority (if (or (= -1 port) (= default port)) host (str host ":" port))]
    {:hosts (cond-> #{authority} (or (= -1 port) (= default port)) (conj (str host ":" default)))
     :origins #{(str scheme "://" authority)}
     :max-body-bytes max-bytes}))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.network-test
  (:require [briko.clock :as clock]
            [briko.clock.fake :as fake-clock]
            [briko.http :as http]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.auth :as auth]
            [kajero.core :as k]
            [kajero.network :as network]
            [kajero.oidc :as oidc]
            [kajero.test-oidc :as idp]
            [kajero.test-temp :as temp]
            [kajero.tls :as tls]
            [kajero.users :as users]
            [kajero.web :as web])
  (:import (com.sun.net.httpserver HttpsServer)
           (java.net InetAddress InetSocketAddress ServerSocket URI)
           (java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers)
           (java.nio.file Files)
           (java.nio.file.attribute PosixFilePermissions)
           (java.security KeyStore)
           (javax.net.ssl KeyManagerFactory SSLContext SSLException SSLSocket TrustManagerFactory)))

(use-fixtures :each temp/each)

(defn- chmod! [path perms]
  (Files/setPosixFilePermissions (.toPath (java.io.File. (str path))) (PosixFilePermissions/fromString perms))
  path)

(defn- ip [s] (InetAddress/getByName s))

(defn- oidc-env
  "The variables of a working OIDC login over files in `dir`."
  [dir]
  (let [u (str dir "/users.edn")]
    (spit u (pr-str {:users [{:subject "sub-alice" :actor "alice"}]}))
    (chmod! u "rw-------")
    {"KAJERO_OIDC_ISSUER" idp/issuer "KAJERO_OIDC_CLIENT_ID" idp/client-id
     "KAJERO_OIDC_USERS" u "KAJERO_PUBLIC_URL" "https://kajero.example.test"}))

(defn- refusal-message [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (ex-message e))))

;; ------------------------------------------------------------- binding

(deftest loopback-without-oidc-is-what-it-always-was
  (let [s (web/site {})]
    (is (nil? (:auth s)))
    (is (= "127.0.0.1" (get-in s [:network :bind])))
    (is (true? (get-in s [:network :loopback?])))))

(deftest a-non-loopback-bind-is-refused-without-oidc
  (doseq [bind ["0.0.0.0" "::" "192.0.2.10"]]
    (is (str/includes? (str (refusal-message #(web/site {"KAJERO_BIND" bind}))) "needs an OIDC login") bind)
    (is (str/includes? (str (refusal-message #(web/site {"KAJERO_BIND" bind "KAJERO_TRUSTED_PROXIES" "10.0.0.1"})))
                       "needs an OIDC login")
        "a trusted proxy does not replace the login")))

(deftest a-non-loopback-bind-with-oidc-needs-tls-or-a-trusted-proxy
  (let [dir (temp/temp-dir)
        env (assoc (oidc-env dir) "KAJERO_BIND" "0.0.0.0" "KAJERO_ACTOR" "kajero-pages" "KAJERO_KEY" "/k")]
    (is (str/includes? (str (refusal-message #(web/site env))) "needs TLS"))
    (is (some? (:auth (web/site (assoc env "KAJERO_TRUSTED_PROXIES" "10.0.0.0/8")))))
    (is (some? (:auth (web/site (assoc env "KAJERO_TLS_CERT" "/c" "KAJERO_TLS_KEY" "/k")))))
    (is (str/includes? (str (refusal-message #(web/site (assoc env "KAJERO_TLS_CERT" "/c")))) "both"))))

(deftest an-oidc-login-needs-the-actor-and-key-that-attest-page-writes
  (let [env (oidc-env (temp/temp-dir))]
    (is (str/includes? (str (refusal-message #(web/site env))) "KAJERO_ACTOR and KAJERO_KEY"))
    (is (some? (:auth (web/site (assoc env "KAJERO_ACTOR" "kajero-pages" "KAJERO_KEY" "/k")))))))

(deftest the-bind-address-is-an-ip-literal
  (doseq [bad ["localhost" "example.org" "127.1" "0x7f000001" ""]]
    (is (some? (refusal-message #(network/settings {"KAJERO_BIND" bad}))) bad)))

(deftest the-operator-listener-opens-only-with-its-port
  (is (nil? (:ops (network/settings {}))))
  (is (= {:bind "127.0.0.1" :port 7271} (:ops (network/settings {"KAJERO_OPS_PORT" "7271"}))))
  (is (= {:bind "0.0.0.0" :port 9000} (:ops (network/settings {"KAJERO_OPS_PORT" "9000" "KAJERO_OPS_BIND" "0.0.0.0"}))))
  (is (str/includes? (str (refusal-message #(network/settings {"KAJERO_OPS_BIND" "0.0.0.0"}))) "needs KAJERO_OPS_PORT"))
  (doseq [bad ["0" "65536" "http" "-1" "7271 " "123456"]]
    (is (some? (refusal-message #(network/settings {"KAJERO_OPS_PORT" bad}))) bad))
  (doseq [bad ["localhost" "example.org" ""]]
    (is (some? (refusal-message #(network/settings {"KAJERO_OPS_PORT" "7271" "KAJERO_OPS_BIND" bad}))) bad)))

(deftest the-operator-listener-may-bind-beyond-loopback-without-a-login
  (let [s (web/site {"KAJERO_OPS_PORT" "7271" "KAJERO_OPS_BIND" "0.0.0.0"})]
    (is (nil? (:auth s)))
    (is (true? (get-in s [:network :loopback?])) "the pages stay on loopback")
    (is (= {:bind "0.0.0.0" :port 7271} (get-in s [:network :ops])))))

;; -------------------------------------------------------------- proxies

(deftest cidrs-match-their-addresses
  (let [n (network/parse-cidr "10.1.0.0/16")]
    (is (network/in-network? n (ip "10.1.200.3")))
    (is (not (network/in-network? n (ip "10.2.0.1"))))
    (is (not (network/in-network? n (ip "::1")))))
  (is (network/in-network? (network/parse-cidr "fd00::/8") (ip "fd12::1")))
  (is (network/in-network? (network/parse-cidr "192.0.2.7") (ip "192.0.2.7")))
  (is (not (network/in-network? (network/parse-cidr "192.0.2.7") (ip "192.0.2.8"))))
  (is (network/in-network? (network/parse-cidr "0.0.0.0/0") (ip "203.0.113.9")))
  (doseq [bad ["proxy.example" "10.0.0.0/33" "10.0.0.0/x" "::1/129"]]
    (is (some? (refusal-message #(network/parse-cidr bad))) bad)))

(deftest forwarded-headers-are-ignored-from-untrusted-peers
  (let [s (network/settings {"KAJERO_TRUSTED_PROXIES" "10.0.0.5"})
        request {:headers {"host" "127.0.0.1:7270" "x-forwarded-for" "203.0.113.9"
                           "x-forwarded-host" "kajero.example.test"}}]
    (testing "from a peer that is no trusted proxy, nothing forwarded counts"
      (let [r (network/effective-request s (ip "192.0.2.66") request)]
        (is (= "192.0.2.66" (:client r)))
        (is (= "127.0.0.1:7270" (get-in r [:headers "host"])))))
    (testing "from the trusted proxy, the client and the host are the forwarded ones"
      (let [r (network/effective-request s (ip "10.0.0.5") request)]
        (is (= "203.0.113.9" (:client r)))
        (is (= "kajero.example.test" (get-in r [:headers "host"])))))))

(deftest the-client-is-the-rightmost-untrusted-forwarded-address
  (let [s (network/settings {"KAJERO_TRUSTED_PROXIES" "10.0.0.0/8"})
        client #(some-> (network/client s (ip %1) %2) .getHostAddress)]
    (is (= "203.0.113.9" (client "10.0.0.5" "198.51.100.1, 203.0.113.9, 10.0.0.7"))
        "a client cannot pick its address by prepending to X-Forwarded-For")
    (is (= "203.0.113.9" (client "10.0.0.5" ["198.51.100.1" "203.0.113.9"])) "a header sent twice reads as one list")
    (is (= "10.0.0.7" (client "10.0.0.5" "garbage, 10.0.0.7")) "an unreadable hop stops the walk at the last proxy")
    (is (= "10.0.0.5" (client "10.0.0.5" nil)))))

(deftest a-server-without-tls-on-a-network-address-answers-only-its-proxies
  (let [s (network/settings {"KAJERO_BIND" "0.0.0.0" "KAJERO_TRUSTED_PROXIES" "10.0.0.5"})]
    (is (network/answers? s (ip "10.0.0.5")))
    (is (not (network/answers? s (ip "10.0.0.6")))))
  (is (network/answers? (network/settings {}) (ip "127.0.0.1")) "on loopback, every local peer")
  (is (network/answers? (network/settings {"KAJERO_BIND" "0.0.0.0" "KAJERO_TLS_CERT" "c" "KAJERO_TLS_KEY" "k"}) (ip "192.0.2.1"))))

(deftest the-public-guard-names-the-public-host-and-origin-only
  (is (= {:hosts #{"kajero.example.test" "kajero.example.test:443"} :origins #{"https://kajero.example.test"} :max-body-bytes 10}
         (network/public-guard "https://kajero.example.test" 10)))
  (is (= {:hosts #{"kajero.example.test:8443"} :origins #{"https://kajero.example.test:8443"} :max-body-bytes 10}
         (network/public-guard "https://kajero.example.test:8443" 10))))

(deftest the-site-guard-refuses-other-hosts-and-origins
  (let [a (auth/config (oidc-env (temp/temp-dir)))
        cfg (web/site-guard 7270 a false)
        guard #(web/request-guard cfg {:method %1 :path "/" :headers %2})]
    (is (nil? (guard "GET" {"host" "kajero.example.test"})))
    (is (= 421 (:status (guard "GET" {"host" "127.0.0.1:7270"}))) "beyond loopback, only the public host")
    (is (= 421 (:status (guard "GET" {"host" "evil.example"}))))
    (is (= 403 (:status (guard "POST" {"host" "kajero.example.test" "origin" "https://evil.example"}))))
    (is (= 403 (:status (guard "POST" {"host" "kajero.example.test"}))) "a form post carries its origin")
    (is (nil? (guard "POST" {"host" "kajero.example.test" "origin" "https://kajero.example.test"})))
    (testing "on loopback the local names stay reachable for agents on the machine"
      (let [cfg (web/site-guard 7270 a true)]
        (is (nil? (web/request-guard cfg {:method "GET" :path "/mcp" :headers {"host" "127.0.0.1:7270"}})))
        (is (nil? (web/request-guard cfg {:method "GET" :path "/" :headers {"host" "kajero.example.test"}})))))))

;; ------------------------------------------------------------- settings

(deftest oidc-settings-refuse-a-half-or-unsafe-configuration
  (let [dir (temp/temp-dir)
        env (oidc-env dir)]
    (is (nil? (oidc/settings {})))
    (is (str/includes? (str (refusal-message #(oidc/settings {"KAJERO_OIDC_CLIENT_ID" "x"}))) "KAJERO_OIDC_ISSUER is not"))
    (is (some? (refusal-message #(oidc/settings (assoc env "KAJERO_OIDC_ISSUER" "http://id.example.test")))) "plain http to another host")
    (is (some? (oidc/settings (assoc env "KAJERO_OIDC_ISSUER" "http://127.0.0.1:1411"))) "plain http to a provider on this machine")
    (is (some? (refusal-message #(oidc/settings (assoc env "KAJERO_PUBLIC_URL" "https://kajero.example.test/notes")))))
    (is (some? (refusal-message #(oidc/settings (assoc env "KAJERO_PUBLIC_URL" "http://kajero.example.test")))))
    (is (some? (refusal-message #(oidc/settings (dissoc env "KAJERO_PUBLIC_URL")))))
    (is (some? (refusal-message #(oidc/settings (dissoc env "KAJERO_OIDC_USERS")))))
    (is (some? (refusal-message #(oidc/settings (assoc env "KAJERO_OIDC_ALGS" "RS256,HS256")))))
    (is (some? (refusal-message #(oidc/settings (assoc env "KAJERO_OIDC_ALGS" "none")))))
    (is (= #{"ES256"} (:algs (oidc/settings (assoc env "KAJERO_OIDC_ALGS" "ES256")))))
    (is (= "https://kajero.example.test/auth/callback" (:redirect-uri (oidc/settings (assoc env "KAJERO_PUBLIC_URL" "https://kajero.example.test/")))))
    (is (some? (refusal-message #(auth/config (assoc env "KAJERO_SESSION_IDLE" "forever")))))))

(deftest the-client-secret-comes-from-an-owner-only-file
  (let [dir (temp/temp-dir)
        env (oidc-env dir)
        f (str dir "/secret")]
    (spit f "the-secret\nsecond line ignored\n")
    (chmod! f "rw-r--r--")
    (is (str/includes? (str (refusal-message #(oidc/settings (assoc env "KAJERO_OIDC_CLIENT_SECRET_FILE" f)))) "owner only"))
    (chmod! f "rw-------")
    (is (= "the-secret" (:client-secret (oidc/settings (assoc env "KAJERO_OIDC_CLIENT_SECRET_FILE" f)))))
    (spit f "\n")
    (is (some? (refusal-message #(oidc/settings (assoc env "KAJERO_OIDC_CLIENT_SECRET_FILE" f)))))
    (is (some? (refusal-message #(oidc/settings (assoc env "KAJERO_OIDC_CLIENT_SECRET_FILE" (str dir "/missing"))))))))

(deftest the-users-file-is-checked-and-re-read
  (let [dir (temp/temp-dir)
        f (str dir "/users.edn")
        write! #(do (spit f %) (chmod! f "rw-------"))]
    (write! (pr-str {:users [{:subject "a" :actor "alice"}]}))
    (let [src (users/source f)]
      (is (= "alice" (users/actor-of src "a")))
      (is (nil? (users/actor-of src "b")))
      (Thread/sleep 10)
      (write! (pr-str {:users [{:subject "b" :actor "bob"}]}))
      (is (= "bob" (users/actor-of src "b")))
      (is (nil? (users/actor-of src "a")))
      (chmod! f "rw-rw-rw-")
      (is (nil? (users/actor-of src "b")) "a file others may write admits nobody"))
    (doseq [bad [(pr-str {:users [{:subject "a" :actor "alice"} {:subject "a" :actor "eve"}]})
                 (pr-str {:users [{:subject "a" :actor "has space"}]})
                 (pr-str {:users [{:email "a@example.test" :actor "alice"}]})
                 "#=(eval 1)"
                 "{:users"]]
      (write! bad)
      (is (some? (refusal-message #(users/source f))) bad))))

;; ------------------------------------------------------------ over HTTP

(defn- free-port []
  (with-open [s (ServerSocket. 0)] (.getLocalPort s)))

(defn- http-get
  "The status, headers (each name to its values) and body of a GET of
   `url` with `headers`."
  [url & [headers]]
  (let [b (reduce (fn [^java.net.http.HttpRequest$Builder b [^String k ^String v]] (.header b k v))
                  (.GET (HttpRequest/newBuilder (URI. url))) headers)
        r (.send (HttpClient/newHttpClient) (.build ^java.net.http.HttpRequest$Builder b) (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode r) :headers (.map (.headers r)) :body (.body r)}))

(deftest a-login-over-http-sets-both-cookies-in-separate-headers
  (let [dir (temp/temp-dir)
        clk (fake-clock/clock {:wall-ms 1800000000000})
        p (idp/provider #(quot (clock/wall-ms clk) 1000))
        env (assoc (oidc-env dir) "KAJERO_PUBLIC_URL" "https://kajero.example.test")
        a (auth/config env {:http {:transport (:transport p)} :clock clk})
        nb (k/notebook {:path (str dir "/notes.db")})
        port (free-port)
        server (web/start! nb {:actor "kajero-pages"} port nil nil nil {:auth a :network (network/settings {})})
        base (str "http://127.0.0.1:" port)]
    (try
      (let [unauth (http-get (str base "/"))]
        (is (= 303 (:status unauth)))
        (is (= ["/auth/login?next=%2F"] (get (:headers unauth) "location"))))
      (let [login (http-get (str base "/auth/login"))
            binding (second (re-find #"__Host-kajero-login=([^;]+)" (first (get (:headers login) "set-cookie"))))
            q (idp/authorize! p (first (get (:headers login) "location")) "sub-alice")
            cb (http-get (str base "/auth/callback?" q) [["Cookie" (str "__Host-kajero-login=" binding)]])
            cookies (get (:headers cb) "set-cookie")
            sid (some #(second (re-find #"^__Host-kajero-session=([^;]+)" %)) cookies)]
        (is (= 303 (:status cb)))
        (is (= 2 (count cookies)) "the session cookie and the deleted login cookie, each in its own header")
        (is (some? sid))
        (is (= 200 (:status (http-get (str base "/labels") [["Cookie" (str "__Host-kajero-session=" sid)]]))))
        (is (= 401 (:status (http-get (str base "/labels.edn")))))
        (is (= 403 (:status (http-get (str base "/labels") [["Cookie" (str "__Host-kajero-session=" sid)]
                                                            ["Origin" "https://evil.example"]])))
            "a foreign origin is refused before the session is read"))
      (is (= 200 (:status (http-get (str base "/healthz")))) "operators need no session")
      (finally (.stop server 0)))))

(defn- openssl-cert!
  "A self-signed certificate for 127.0.0.1 and its PKCS#8 key in `dir`,
   or nil without openssl."
  [dir]
  (let [cert (str dir "/cert.pem")
        key (str dir "/key.pem")
        r (try (sh/sh "openssl" "req" "-x509" "-newkey" "ec" "-pkeyopt" "ec_paramgen_curve:P-256" "-nodes"
                      "-keyout" key "-out" cert "-subj" "/CN=127.0.0.1" "-addext" "subjectAltName=IP:127.0.0.1" "-days" "1")
               (catch java.io.IOException _ nil))]
    (when (zero? (:exit r))
      (chmod! key "rw-------")
      {:cert cert :key key})))

(deftest the-server-speaks-tls-from-pem-files
  (let [dir (temp/temp-dir)]
    (if-let [{:keys [cert key]} (openssl-cert! dir)]
      (let [nb (k/notebook {:path (str dir "/notes.db")})
            port (free-port)
            server (web/start! nb {:actor "seb"} port nil nil nil
                               {:network (network/settings {"KAJERO_TLS_CERT" cert "KAJERO_TLS_KEY" key})})]
        (try
          (let [r (http/request :get (str "https://127.0.0.1:" port "/healthz")
                                {:ssl-context (http/trust-context (slurp cert)) :as :text :timeout-ms 10000})]
            (is (= 200 (:status r))))
          (finally (.stop server 0)))
        (testing "a key others may read is refused"
          (chmod! key "rw-r--r--")
          (is (some? (refusal-message #(tls/ssl-context cert key))))))
      (println "openssl missing; TLS test skipped"))))

(defn- keytool-context!
  "An SSLContext that presents and trusts a self-signed certificate on the
   curve `curve`, made in `dir` with the keytool of the running JDK."
  ^SSLContext [dir curve]
  (let [file (str dir "/" curve ".p12")
        password (.toCharArray "changeit")
        {:keys [exit out err]} (sh/sh (str (System/getProperty "java.home") "/bin/keytool") "-genkeypair"
                                      "-alias" "kajero" "-keyalg" "EC" "-groupname" curve "-dname" "CN=127.0.0.1"
                                      "-validity" "1" "-storetype" "PKCS12" "-keystore" file "-storepass" "changeit")
        _ (when-not (zero? exit) (throw (ex-info (str "keytool failed: " out err) {})))
        ks (KeyStore/getInstance (java.io.File. file) password)
        trusted (doto (KeyStore/getInstance "PKCS12")
                  (.load nil nil)
                  (.setCertificateEntry "kajero" (.getCertificate ks "kajero")))
        kmf (doto (KeyManagerFactory/getInstance (KeyManagerFactory/getDefaultAlgorithm)) (.init ks password))
        tmf (doto (TrustManagerFactory/getInstance (TrustManagerFactory/getDefaultAlgorithm)) (.init trusted))]
    (doto (SSLContext/getInstance "TLS") (.init (.getKeyManagers kmf) (.getTrustManagers tmf) nil))))

(defn- handshake
  "The TLS version a client of `ctx` agrees on with loopback `port` when it
   speaks `protocol` only and, unless nil, offers the group `group` only, or
   :refused."
  [^SSLContext ctx port protocol group]
  (with-open [s ^SSLSocket (.createSocket (.getSocketFactory ctx) "127.0.0.1" (int port))]
    (.setSoTimeout s 10000)
    (let [p (.getSSLParameters s)]
      (.setProtocols p (into-array String [protocol]))
      (when group (.setNamedGroups p (into-array String [group])))
      (.setSSLParameters s p))
    (try (.startHandshake s)
         (.getProtocol (.getSession s))
         (catch SSLException _ :refused))))

(defn- with-tls-listener
  "Calls `f` with the port of an HttpsServer on loopback configured by
   tls/configurator over `ctx`."
  [ctx f]
  (let [server (doto (HttpsServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
                 (.setHttpsConfigurator (tls/configurator ctx))
                 (.start))]
    (try (f (.getPort (.getAddress server)))
         (finally (.stop server 0)))))

(deftest the-tls-listener-accepts-hybrid-and-classical-groups
  (let [dir (temp/temp-dir)]
    (let [ctx (keytool-context! dir "secp256r1")]
      (with-tls-listener ctx
        (fn [port]
          (doseq [group ["SecP384r1MLKEM1024" "X25519MLKEM768" "x25519"]]
            (is (= "TLSv1.3" (handshake ctx port "TLSv1.3" group)) group))
          (is (= :refused (handshake ctx port "TLSv1.3" "x448")) "a group outside the list"))))
    (testing "a certificate on secp521r1 works with TLS 1.2"
      (let [ctx (keytool-context! dir "secp521r1")]
        (with-tls-listener ctx
          (fn [port]
            (is (= "TLSv1.2" (handshake ctx port "TLSv1.2" nil)))))))))

(deftest an-old-format-tls-key-is-refused-with-the-conversion
  (is (str/includes? (str (refusal-message #(tls/private-key "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")))
                     "openssl pkcs8"))
  (is (some? (refusal-message #(tls/private-key "nothing here")))))

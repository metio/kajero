;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.auth-test
  (:require [briko.clock :as clock]
            [briko.clock.fake :as fake-clock]
            [briko.http.fake :as fake-http]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.auth :as auth]
            [kajero.core :as k]
            [kajero.limits :as limits]
            [kajero.log :as log]
            [kajero.metrics :as metrics]
            [kajero.oidc :as oidc]
            [kajero.test-oidc :as idp]
            [kajero.test-temp :as temp]
            [kajero.web :as web])
  (:import (java.nio.file Files)
           (java.nio.file.attribute PosixFilePermissions)))

(use-fixtures :each temp/each)

(def public-url "https://kajero.example.test")

(defn- chmod! [path perms]
  (Files/setPosixFilePermissions (.toPath (java.io.File. (str path))) (PosixFilePermissions/fromString perms))
  path)

(defn- users-file! [dir users]
  (let [f (str dir "/users.edn")]
    (spit f (pr-str {:users users}))
    (chmod! f "rw-------")))

(defn- setup
  "A notebook, a fake provider and the pages behind its login. `opts`:
   :provider (options of the fake provider), :env (variables merged over
   the defaults), :secret? (false for a public client), :limiter."
  [& [{:keys [provider env secret? limiter] :or {secret? true}}]]
  (let [dir (temp/temp-dir)
        users (users-file! dir [{:subject "sub-alice" :actor "alice"} {:subject "sub-bob" :actor "bob"}])
        secret (when secret?
                 (let [f (str dir "/secret")]
                   (spit f "s3cret:with&odd=chars\n")
                   (chmod! f "rw-------")))
        clk (fake-clock/clock {:wall-ms 1800000000000})
        p (idp/provider #(quot (clock/wall-ms clk) 1000) provider)
        env-map (merge (cond-> {"KAJERO_OIDC_ISSUER" idp/issuer
                                "KAJERO_OIDC_CLIENT_ID" idp/client-id
                                "KAJERO_OIDC_USERS" users
                                "KAJERO_PUBLIC_URL" public-url}
                         secret (assoc "KAJERO_OIDC_CLIENT_SECRET_FILE" secret))
                       env)
        a (auth/config env-map {:http {:transport (:transport p)} :clock clk})]
    {:dir dir :users users :clock clk :idp p :auth a
     :nb (k/notebook {:path (str dir "/notes.db")})
     :limiter (or limiter (limits/limiter limits/defaults))
     :reg (metrics/registry)}))

(defn- cookie-header [cookies]
  (when (seq cookies) (str/join "; " (for [[n v] cookies] (str n "=" v)))))

(defn- req
  "The answer of the pages of `s` to `method` on `path`."
  [{:keys [nb auth limiter reg]} method path & [{:keys [query form cookies client]}]]
  (web/serve-pages nb {:actor "kajero-pages"} "server-token" limiter reg auth
                   {:method method :path path :query query :form form :client (or client "127.0.0.1")
                    :headers (cond-> {} (seq cookies) (assoc "cookie" (cookie-header cookies)))}))

(defn- set-cookies
  "The Set-Cookie values of response `r` as a vector."
  [r]
  (let [v (get-in r [:headers "Set-Cookie"])]
    (cond (nil? v) [] (string? v) [v] :else (vec v))))

(defn- cookie-value [r n]
  (some #(when (str/starts-with? % (str n "=")) (second (re-find #"^[^=]+=([^;]*)" %))) (set-cookies r)))

(defn- start-login
  "GET /auth/login: [login cookie, provider URL]."
  [s & [next-path]]
  (let [r (req s "GET" "/auth/login" {:query (when next-path (str "next=" (java.net.URLEncoder/encode ^String next-path "UTF-8")))})]
    (is (= 303 (:status r)))
    [(cookie-value r auth/login-cookie) (get-in r [:headers "Location"])]))

(defn- login!
  "Logs in as `sub`; returns the callback's response."
  [s sub & [next-path]]
  (let [[binding url] (start-login s next-path)
        q (idp/authorize! (:idp s) url sub)]
    (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie binding}})))

(defn- session-of [r] (cookie-value r auth/session-cookie))

(defn- token-of [body]
  (let [[_ a b] (re-find #"name=\"token\"[^>]*value=\"([^\"]+)\"|value=\"([^\"]+)\"[^>]*name=\"token\"" body)]
    (or a b)))

(deftest a-person-logs-in-and-writes-as-themselves-attested-by-the-pages
  (let [s (setup)
        r (login! s "sub-alice" "/labels")
        sid (session-of r)]
    (is (= 303 (:status r)))
    (is (= "/labels" (get-in r [:headers "Location"])) "back where the login started")
    (is (some? sid))
    (testing "the session cookie is __Host-, HttpOnly, Secure, SameSite=Lax, Path=/ and has no Domain"
      (let [c (first (filter #(str/starts-with? % (str auth/session-cookie "=")) (set-cookies r)))]
        (is (str/starts-with? auth/session-cookie "__Host-"))
        (is (str/includes? c "; Secure"))
        (is (str/includes? c "; HttpOnly"))
        (is (str/includes? c "; SameSite=Lax"))
        (is (str/includes? c "; Path=/"))
        (is (not (re-find #"(?i)domain=" c)))))
    (testing "the login cookie is deleted"
      (is (some #(and (str/starts-with? % (str auth/login-cookie "=;")) (str/includes? % "Max-Age=0")) (set-cookies r))))
    (testing "the token endpoint got the secret by client_secret_basic and the PKCE verifier"
      (let [{:keys [form headers]} (last (:token-requests @(:state (:idp s))))]
        (is (= [idp/client-id "s3cret:with&odd=chars"] (idp/basic-credentials (get headers "authorization"))))
        (is (not (contains? form "client_secret")))
        (is (string? (get form "code_verifier")))))
    (let [home (req s "GET" "/" {:cookies {auth/session-cookie sid}})
          token (token-of (:body home))]
      (is (= 200 (:status home)))
      (is (str/includes? (:body home) "alice") "the header names who is logged in")
      (is (= "alice" (:kajero/actor home)))
      (is (some? token))
      (is (not= "server-token" token) "forms carry the session's token, not the server's")
      (let [w (req s "POST" "/new" {:cookies {auth/session-cookie sid}
                                    :form {"token" token "title" "Written in the browser" "labels" "kind=fact"}})
            id (second (re-matches #"/e/(.+)" (get-in w [:headers "Location"])))
            e (k/entry (:nb s) id)]
        (is (= 303 (:status w)))
        (is (= "kajero-pages" (:actor e)) "signed by the pages' actor")
        (is (= "alice" (:for e)) "made for the logged-in person")
        (is (= "alice" (:for (first (k/history (:nb s) id)))))
        (is (str/includes? (:body (req s "GET" (str "/e/" id) {:cookies {auth/session-cookie sid}}))
                           "alice (attested by kajero-pages)"))))))

(deftest without-a-session-pages-redirect-reads-refuse-and-forms-are-refused
  (let [s (setup)]
    (let [r (req s "GET" "/view" {:query "selector=label:kind=fact"})]
      (is (= 303 (:status r)))
      (is (= "/auth/login?next=%2Fview%3Fselector%3Dlabel%3Akind%3Dfact" (get-in r [:headers "Location"]))))
    (let [r (req s "GET" "/labels.edn")]
      (is (= 401 (:status r)))
      (is (= "unauthenticated" (:refused (edn/read-string (:body r))))))
    (is (= 401 (:status (req s "POST" "/new" {:form {"token" "server-token" "title" "x"}}))))
    (is (empty? (k/search (:nb s) "")) "nothing was written")
    (is (= 303 (:status (req s "GET" "/" {:cookies {auth/session-cookie "made-up"}}))) "an unknown session id is no session")))

(deftest the-callback-refuses-an-unknown-state-a-foreign-browser-and-a-replay
  (let [s (setup)]
    (testing "a state nobody started"
      (let [[binding url] (start-login s)
            q (idp/authorize! (:idp s) url "sub-alice")
            r (req s "GET" "/auth/callback" {:query (str/replace q #"state=[^&]+" "state=forged")
                                             :cookies {auth/login-cookie binding}})]
        (is (= 400 (:status r)))
        (is (nil? (session-of r)))))
    (testing "the right state in another browser, without its login cookie"
      (let [[_ url] (start-login s)
            q (idp/authorize! (:idp s) url "sub-alice")]
        (is (= 400 (:status (req s "GET" "/auth/callback" {:query q}))))
        (is (= 400 (:status (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie "other"}}))))))
    (testing "the same callback twice: the second finds its state used"
      (let [[binding url] (start-login s)
            q (idp/authorize! (:idp s) url "sub-alice")
            first-try (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie binding}})
            replay (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie binding}})]
        (is (= 303 (:status first-try)))
        (is (= 400 (:status replay)))
        (is (nil? (session-of replay)))))
    (testing "a replay is refused here even when the provider would honour the code again"
      (swap! (:state (:idp s)) assoc :reusable-codes? true)
      (let [[binding url] (start-login s)
            q (idp/authorize! (:idp s) url "sub-alice")
            first-try (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie binding}})
            replay (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie binding}})]
        (is (= 303 (:status first-try)))
        (is (= 400 (:status replay)))
        (is (str/includes? (:body replay) "already used"))
        (is (nil? (session-of replay))))
      (swap! (:state (:idp s)) assoc :reusable-codes? false))
    (testing "a login that took longer than ten minutes"
      (let [[binding url] (start-login s)
            q (idp/authorize! (:idp s) url "sub-alice")]
        (fake-clock/advance! (:clock s) (inc (* 10 60 1000)))
        (is (= 400 (:status (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie binding}}))))))
    (testing "the provider's error"
      (let [[binding _] (start-login s)
            r (req s "GET" "/auth/callback" {:query "error=access_denied&state=x" :cookies {auth/login-cookie binding}})]
        (is (= 400 (:status r)))
        (is (str/includes? (:body r) "access_denied"))))))

(defn- refused-with
  "Logs in as alice with the provider's claims changed by `f` (or its
   token made by `token`); returns the callback's response."
  [& [{:keys [claims token provider]}]]
  (let [s (setup {:provider provider})]
    (when claims (swap! (:state (:idp s)) assoc :claims claims))
    (when token (swap! (:state (:idp s)) assoc :token #(token s %)))
    (login! s "sub-alice")))

(deftest an-id-token-that-does-not-hold-is-refused
  (doseq [[what f] [["another nonce" #(assoc % "nonce" "not-this-login")]
                    ["no nonce" #(dissoc % "nonce")]
                    ["another audience" #(assoc % "aud" "another-client")]
                    ["several audiences without azp" #(assoc % "aud" [idp/client-id "another-client"])]
                    ["an azp of another client" #(assoc % "azp" "another-client")]
                    ["another issuer" #(assoc % "iss" "https://evil.example.test")]
                    ["expired" #(assoc % "exp" (- (% "iat") 120))]
                    ["no expiry" #(dissoc % "exp")]
                    ["not valid yet" #(assoc % "nbf" (+ (% "iat") 600))]
                    ["issued in the future" #(update % "iat" + 600)]
                    ["issued too long ago" #(update % "iat" - 3600)]
                    ["no subject" #(dissoc % "sub")]]]
    (testing what
      (let [r (refused-with {:claims f})]
        (is (= 400 (:status r)))
        (is (nil? (session-of r)))))))

(deftest a-forged-or-confused-token-is-refused
  (doseq [[what token] [["alg none" (fn [_ claims] (idp/unsigned claims))]
                        ["HS256 keyed with the provider's public key"
                         (fn [s claims] (idp/sign-hmac (idp/public-bytes (first (:keys @(:state (:idp s))))) claims
                                                       {"kid" "k1"}))]
                        ["signed by a key the provider does not publish"
                         (fn [_ claims] (idp/sign (idp/key-pair :rsa "k1") claims))]
                        ["an ES256 header over the RSA key's kid"
                         (fn [_ claims] (idp/sign (idp/key-pair :ec "k1") claims))]
                        ["an unknown kid" (fn [_ claims] (idp/sign (idp/key-pair :rsa "k9") claims))]
                        ["a critical header extension" (fn [s claims] (idp/sign (:signer @(:state (:idp s))) claims {"crit" ["exp"]}))]
                        ["a tampered payload"
                         (fn [s claims] (let [[h _ sig] (str/split (idp/sign (:signer @(:state (:idp s))) claims) #"\.")
                                              other (second (str/split (idp/sign (:signer @(:state (:idp s))) (assoc claims "sub" "sub-bob")) #"\."))]
                                          (str h "." other "." sig)))]]]
    (testing what
      (let [r (refused-with {:token token})]
        (is (= 400 (:status r)))
        (is (nil? (session-of r)))))))

(deftest es256-and-eddsa-tokens-log-in-too
  (doseq [kind [:ec :ed25519]]
    (testing (name kind)
      (let [k (idp/key-pair kind "k-other")
            r (refused-with {:provider {:keys [k] :signer k}})]
        (is (= 303 (:status r)))
        (is (some? (session-of r)))))))

(deftest keys-the-provider-rotates-in-are-fetched-once-the-refresh-interval-passed
  (let [s (setup)
        state (:state (:idp s))]
    (is (= 303 (:status (login! s "sub-alice"))) "the first login fetches the key set")
    (let [k2 (idp/key-pair :rsa "k2")]
      (swap! state assoc :keys [(first (:keys @state)) k2] :signer k2)
      (is (= 400 (:status (login! s "sub-alice"))) "within a minute of the last fetch an unknown kid fetches nothing")
      (fake-clock/advance! (:clock s) oidc/jwks-min-refresh-ms)
      (is (= 303 (:status (login! s "sub-alice"))) "after it, the set is fetched again and the new key verifies")
      (swap! state assoc :keys [k2])
      (fake-clock/advance! (:clock s) oidc/jwks-min-refresh-ms)
      (is (= 303 (:status (login! s "sub-alice")))))
    (let [jwks-fetches (count (filter #(str/ends-with? (:url %) "/jwks") (fake-http/calls (:transport (:idp s)))))]
      (is (= 2 jwks-fetches) "one fetch at the first login, one for the rotated key"))))

(deftest a-subject-outside-the-users-file-is-refused-and-taking-one-out-ends-its-session
  (let [s (setup)
        lines (atom [])]
    (with-redefs [log/write-line! #(swap! lines conj %)]
      (let [r (login! s "sub-mallory")]
        (is (= 403 (:status r)))
        (is (nil? (session-of r)))
        (is (str/includes? (:body r) "sub-mallory") "the person learns which subject to ask for")
        (is (some #(str/includes? % "unknown-subject") @lines))))
    (let [sid (session-of (login! s "sub-alice"))]
      (is (= 200 (:status (req s "GET" "/" {:cookies {auth/session-cookie sid}}))))
      (users-file! (:dir s) [{:subject "sub-bob" :actor "bob"}])
      (is (= 303 (:status (req s "GET" "/" {:cookies {auth/session-cookie sid}}))) "alice's next request has no session"))))

(deftest sessions-end-after-the-idle-time-and-after-the-maximum
  (let [s (setup {:env {"KAJERO_SESSION_IDLE" "30m" "KAJERO_SESSION_MAX" "2h"}})
        sid (session-of (login! s "sub-alice"))
        page #(:status (req s "GET" "/" {:cookies {auth/session-cookie %}}))]
    (fake-clock/advance! (:clock s) (* 29 60 1000))
    (is (= 200 (page sid)) "a request within the idle time keeps it alive")
    (fake-clock/advance! (:clock s) (* 31 60 1000))
    (is (= 303 (page sid)) "31 minutes without a request end it")
    (let [sid (session-of (login! s "sub-alice"))]
      (dotimes [_ 4]
        (fake-clock/advance! (:clock s) (* 25 60 1000))
        (is (= 200 (page sid))))
      (fake-clock/advance! (:clock s) (* 25 60 1000))
      (is (= 303 (page sid)) "125 minutes after the login it ends, however busy"))))

(deftest a-login-rotates-the-session-id
  (let [s (setup)
        old (session-of (login! s "sub-alice"))
        [binding url] (start-login s)
        q (idp/authorize! (:idp s) url "sub-alice")
        r (req s "GET" "/auth/callback" {:query q :cookies {auth/login-cookie binding auth/session-cookie old}})
        new (session-of r)]
    (is (some? new))
    (is (not= old new))
    (is (= 303 (:status (req s "GET" "/" {:cookies {auth/session-cookie old}}))) "the session brought to the login ended")))

(deftest logout-ends-the-session-here-and-at-the-provider
  (let [s (setup)
        sid (session-of (login! s "sub-alice"))
        token (token-of (:body (req s "GET" "/" {:cookies {auth/session-cookie sid}})))]
    (is (= 403 (:status (req s "POST" "/auth/logout" {:cookies {auth/session-cookie sid} :form {"token" "wrong"}})))
        "a logout without the session's token is refused")
    (is (= 405 (:status (req s "GET" "/auth/logout" {:cookies {auth/session-cookie sid}}))) "logout is a form post")
    (let [r (req s "POST" "/auth/logout" {:cookies {auth/session-cookie sid} :form {"token" token}})
          loc (get-in r [:headers "Location"])
          q (idp/query-params loc)]
      (is (= 303 (:status r)))
      (is (str/starts-with? loc (str idp/issuer "/logout?")))
      (is (= (str public-url "/auth/logged-out") (get q "post_logout_redirect_uri")))
      (is (string? (get q "id_token_hint")))
      (is (some #(str/includes? % "Max-Age=0") (set-cookies r)))
      (is (= 303 (:status (req s "GET" "/" {:cookies {auth/session-cookie sid}}))) "the session is gone"))
    (is (= 200 (:status (req s "GET" "/auth/logged-out"))) "the logged-out page needs no session"))
  (testing "a provider without RP-initiated logout"
    (let [s (setup {:provider {:end-session? false}})
          sid (session-of (login! s "sub-alice"))
          token (token-of (:body (req s "GET" "/" {:cookies {auth/session-cookie sid}})))]
      (is (= "/auth/logged-out" (get-in (req s "POST" "/auth/logout" {:cookies {auth/session-cookie sid} :form {"token" token}})
                                        [:headers "Location"]))))))

(deftest a-form-without-the-sessions-token-writes-nothing
  (let [s (setup)
        alice (session-of (login! s "sub-alice"))
        bob (session-of (login! s "sub-bob"))
        bobs-token (token-of (:body (req s "GET" "/" {:cookies {auth/session-cookie bob}})))]
    (doseq [token ["server-token" bobs-token "" nil]]
      (let [r (req s "POST" "/new" {:cookies {auth/session-cookie alice} :form {"token" token "title" "forged"}})]
        (is (= 400 (:status r)))))
    (is (empty? (k/search (:nb s) "")))))

(deftest each-person-spends-their-own-page-budget
  (let [s (setup {:limiter (limits/limiter {:pages {:per-second 0.001 :burst 5}})})
        alice (session-of (login! s "sub-alice"))
        bob (session-of (login! s "sub-bob"))]
    (is (some? bob) "the two logins spent four of the five requests of the client address")
    (dotimes [_ 5] (is (= 200 (:status (req s "GET" "/labels" {:cookies {auth/session-cookie alice}})))))
    (is (= 429 (:status (req s "GET" "/labels" {:cookies {auth/session-cookie alice}}))))
    (is (= 200 (:status (req s "GET" "/labels" {:cookies {auth/session-cookie bob}}))) "bob is not held up by alice")))

(deftest the-return-path-stays-on-this-server
  (doseq [bad ["//evil.example" "/\\evil.example" "https://evil.example/" "evil" "/a\nb" nil]]
    (is (= "/" (auth/safe-next bad)) (pr-str bad)))
  (is (= "/e/abc?x=1" (auth/safe-next "/e/abc?x=1")))
  (let [s (setup)]
    (is (= "/" (get-in (login! s "sub-alice" "//evil.example") [:headers "Location"])))))

(deftest a-public-client-sends-its-id-and-no-secret
  (let [s (setup {:secret? false})]
    (is (= 303 (:status (login! s "sub-alice"))))
    (let [{:keys [form headers]} (last (:token-requests @(:state (:idp s))))]
      (is (= idp/client-id (get form "client_id")))
      (is (nil? (get headers "authorization")))
      (is (not (contains? form "client_secret"))))))

(deftest client-secret-post-is-used-when-the-provider-offers-only-that
  (let [s (setup {:provider {:auth-methods ["client_secret_post"]}})]
    (is (= 303 (:status (login! s "sub-alice"))))
    (let [{:keys [form headers]} (last (:token-requests @(:state (:idp s))))]
      (is (= "s3cret:with&odd=chars" (get form "client_secret")))
      (is (nil? (get headers "authorization"))))))

(deftest metadata-naming-another-issuer-is-refused
  (let [s (setup {:provider {:issuer-override "https://evil.example.test"}})
        r (req s "GET" "/auth/login")]
    (is (= 502 (:status r)) "the authorization request needs the metadata, so the login does not start")
    (is (nil? (cookie-value r auth/login-cookie)))))

(deftest cookies-named-twice-are-no-cookie
  (is (= "a" (auth/cookie "x=a; y=b" "x")))
  (is (nil? (auth/cookie "x=a; x=b" "x")))
  (is (nil? (auth/cookie ["x=a" "x=b"] "x")))
  (is (nil? (auth/cookie nil "x"))))

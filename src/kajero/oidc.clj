;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.oidc
  "The relying party of OpenID Connect's authorization code flow, for any
   provider that follows OpenID Connect Core 1.0 and Discovery 1.0.

   - The provider's metadata comes from
     `<issuer>/.well-known/openid-configuration`, whose `issuer` must be
     the configured issuer exactly. It is fetched when first needed and
     again after `metadata-ttl-ms`; while a refresh fails, the last good
     copy keeps serving.
   - The signing keys come only from the metadata's `jwks_uri`, never
     from a token header. They are fetched again after `jwks-ttl-ms`,
     and at once when a token names a key the set lacks, at most once per
     `jwks-min-refresh-ms`, so a provider that rotates its keys keeps
     working and a stream of tokens with made-up key ids cannot make the
     server hammer the provider.
   - Every login carries a fresh state, a nonce and a PKCE verifier
     whose S256 challenge goes to the provider (RFC 7636). The scope is
     `openid` alone: kajero needs the subject and nothing else about the
     person.
   - The code is exchanged at the token endpoint with the client secret
     (client_secret_basic, or client_secret_post when the provider offers
     only that) for a confidential client, or with the client id alone
     for a public one; the verifier goes along either way. Only the ID
     token of the answer is kept; access and refresh tokens are dropped.
   - The ID token is checked by `kajero.jwt` (signature, algorithm
     allow-list) and `check-claims` (issuer, audience, authorized party,
     expiry, not-before, issue time, nonce, subject).

   Every request to the provider goes through briko.http: https only
   (plain http only to a loopback host, for a provider on the same
   machine), no redirects, bounded in time and size. Every refusal is an
   ex-info whose :reason is a keyword of this namespace or of kajero.jwt,
   and whose message names no token, code or secret."
  (:require [briko.clock :as clock]
            [briko.digest :as digest]
            [briko.fs :as bfs]
            [briko.http :as http]
            [briko.json :as json]
            [briko.net :as net]
            [clojure.string :as str]
            [kajero.jwt :as jwt])
  (:import (java.net URI URLEncoder)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files LinkOption Path)
           (java.security SecureRandom)
           (java.util Base64)))

(set! *warn-on-reflection* true)

(def metadata-ttl-ms
  "How long the provider's metadata is used before it is fetched again."
  3600000)

(def jwks-ttl-ms
  "How long the provider's keys are used before they are fetched again."
  3600000)

(def jwks-min-refresh-ms
  "The shortest time between two fetches of the keys that a token naming
   an unknown key can cause."
  60000)

(def skew-s
  "How far the provider's clock may be off from ours, in seconds."
  60)

(def max-age-s
  "How long ago an ID token may have been issued, in seconds. The token
   comes straight from the token endpoint, so an old one is a replay."
  600)

(def request-defaults
  "The bounds of every request to the provider."
  {:timeout-ms 10000 :connect-timeout-ms 5000 :max-bytes 262144 :max-redirects 0})

(defn- refuse!
  [reason message & [data]]
  (throw (ex-info message (assoc data :reason reason))))

;; ----------------------------------------------------------- configuration

(defn check-url
  "The URL text `s` of `variable` once it is absolute https, or http to a
   loopback host, without user info or fragment; refused otherwise."
  [variable s]
  (let [^URI u (try (URI. (str s)) (catch Exception _ nil))
        scheme (some-> u .getScheme str/lower-case)
        host (some-> u .getHost)]
    (when-not (and u host (#{"https" "http"} scheme)
                   (nil? (.getRawUserInfo u)) (nil? (.getRawFragment u))
                   (or (= "https" scheme) (net/loopback-host? host)))
      (refuse! :kajero.oidc/bad-config
               (str variable " must be an https URL (http only to a loopback host), without user info or fragment")))
    (str s)))

(defn- path-of ^Path [p] (.toPath (java.io.File. (str p))))

(defn read-secret-file
  "The client secret in the first line of the file at `path`, trimmed. The
   file must be a regular file of this user that neither its group nor
   others may reach, so the secret is never in the environment, the
   command line or a file other users can read."
  [path]
  (let [p (str path)]
    (when-not (Files/exists (path-of p) (make-array LinkOption 0))
      (refuse! :kajero.oidc/bad-config (str "client secret file " p " does not exist")))
    (when-let [problem (bfs/ownership-problem p {:type :file})]
      (refuse! :kajero.oidc/bad-config (str "client secret file " p " cannot be trusted: " (name problem))))
    (let [perms (bfs/permissions p)]
      (when (and perms (not (str/ends-with? perms "------")))
        (refuse! :kajero.oidc/bad-config
                 (str "client secret file " p " is " perms "; it must be accessible to its owner only"))))
    (when (< 65536 (Files/size (path-of p)))
      (refuse! :kajero.oidc/bad-config (str "client secret file " p " is too large")))
    (let [secret (some-> (slurp p :encoding "UTF-8") str/split-lines first str/trim)]
      (when (or (str/blank? secret) (< 4096 (count secret)) (re-find #"[\x00-\x1f\x7f]" secret))
        (refuse! :kajero.oidc/bad-config (str "client secret file " p " holds no usable secret on its first line")))
      secret)))

(def env-names
  "The variables of an OIDC login."
  ["KAJERO_OIDC_ISSUER" "KAJERO_OIDC_CLIENT_ID" "KAJERO_OIDC_CLIENT_SECRET_FILE"
   "KAJERO_OIDC_USERS" "KAJERO_OIDC_ALGS" "KAJERO_PUBLIC_URL"])

(def default-algs
  "The algorithms admitted unless KAJERO_OIDC_ALGS names others: every one
   kajero.jwt knows."
  (set (keys jwt/algorithms)))

(defn parse-algs
  "The algorithm names of KAJERO_OIDC_ALGS, comma-separated; each must be
   one kajero.jwt knows, so none and the HMAC algorithms are refused."
  [s]
  (if (str/blank? s)
    default-algs
    (let [names (set (map str/trim (str/split s #",")))]
      (when-let [unknown (seq (remove jwt/algorithms names))]
        (refuse! :kajero.oidc/bad-config
                 (str "KAJERO_OIDC_ALGS admits only " (str/join "," (sort (keys jwt/algorithms)))
                      ", not " (str/join "," (sort unknown)))))
      names)))

(defn settings
  "The OIDC settings of the environment `env` (a function of a variable's
   name), or nil when KAJERO_OIDC_ISSUER is not set. Setting any other
   variable of `env-names` without it is refused, so a half-configured
   login never leaves the pages open by accident."
  [env]
  (if-let [issuer (env "KAJERO_OIDC_ISSUER")]
    (let [public (some->> (env "KAJERO_PUBLIC_URL") (check-url "KAJERO_PUBLIC_URL"))
          public (some-> public (str/replace #"/+$" ""))
          client-id (env "KAJERO_OIDC_CLIENT_ID")]
      (check-url "KAJERO_OIDC_ISSUER" issuer)
      (when (str/includes? issuer "?")
        (refuse! :kajero.oidc/bad-config "KAJERO_OIDC_ISSUER must not carry a query"))
      (when-not public
        (refuse! :kajero.oidc/bad-config "an OIDC login needs KAJERO_PUBLIC_URL, the URL people open the pages at"))
      (when-not (re-matches #"https?://[^/?#]+" public)
        (refuse! :kajero.oidc/bad-config "KAJERO_PUBLIC_URL is a scheme and an authority only, without a path or query"))
      (when (str/blank? client-id)
        (refuse! :kajero.oidc/bad-config "an OIDC login needs KAJERO_OIDC_CLIENT_ID"))
      (when (str/blank? (env "KAJERO_OIDC_USERS"))
        (refuse! :kajero.oidc/bad-config "an OIDC login needs KAJERO_OIDC_USERS, the file mapping subjects to actors"))
      {:issuer issuer
       :client-id client-id
       :client-secret (some-> (env "KAJERO_OIDC_CLIENT_SECRET_FILE") read-secret-file)
       :algs (parse-algs (env "KAJERO_OIDC_ALGS"))
       :public-url public
       :redirect-uri (str public "/auth/callback")
       :post-logout-uri (str public "/auth/logged-out")
       :users (env "KAJERO_OIDC_USERS")})
    (when-let [stray (seq (filter env (remove #{"KAJERO_OIDC_ISSUER"} env-names)))]
      (refuse! :kajero.oidc/bad-config
               (str (str/join ", " stray) " " (if (next stray) "are" "is") " set, but KAJERO_OIDC_ISSUER is not")))))

;; ---------------------------------------------------------------- provider

(defn provider
  "The relying party of `settings`. `opts`: :http, options merged into
   every briko.http request (a :transport for tests); :clock, the
   briko.clock the caches age on."
  [settings & [{:keys [clock] http-opts :http}]]
  {:settings settings
   :http (merge request-defaults http-opts)
   :clock (clock/of clock)
   :state (atom {})})

(defn- fetch-json
  "The JSON object the provider answers to `method` on `url` with `opts`,
   or a refusal of `reason` that names `what`."
  [{:keys [http]} reason what method url & [opts]]
  (let [{:keys [status body]}
        (try (http/request method url (merge http opts {:as :text}))
             (catch clojure.lang.ExceptionInfo e
               (refuse! reason (str "the provider's " what " could not be fetched: "
                                    (some-> (:type (ex-data e)) name)))))]
    (when-not (= 200 status)
      (refuse! reason (str "the provider answered " status " for its " what)
               {:status status
                ;; an OAuth error code is a short token of the spec's
                ;; alphabet; nothing else of the body is passed on
                :error (try (let [e (get (json/parse-string body {:max-bytes 65536}) "error")]
                              (when (and (string? e) (re-matches #"[A-Za-z0-9_.-]{1,64}" e)) e))
                            (catch Exception _ nil))}))
    (let [v (try (json/parse-string body {:max-bytes (:max-bytes http)})
                 (catch clojure.lang.ExceptionInfo _
                   (refuse! reason (str "the provider's " what " is not strict JSON"))))]
      (when-not (map? v) (refuse! reason (str "the provider's " what " is not a JSON object")))
      v)))

(defn- check-metadata
  "The metadata `doc` once it fits the configured issuer and names the
   endpoints of the code flow."
  [{:keys [issuer]} doc]
  (when-not (= issuer (get doc "issuer"))
    (refuse! :kajero.oidc/bad-metadata "the provider's metadata names another issuer"))
  (doseq [k ["authorization_endpoint" "token_endpoint" "jwks_uri"]]
    (when-not (string? (get doc k))
      (refuse! :kajero.oidc/bad-metadata (str "the provider's metadata names no " k)))
    (check-url k (get doc k)))
  (when-let [e (get doc "end_session_endpoint")] (check-url "end_session_endpoint" e))
  (when-let [types (get doc "response_types_supported")]
    (when-not (and (sequential? types) (some #{"code"} types))
      (refuse! :kajero.oidc/bad-metadata "the provider does not offer the authorization code flow")))
  (when-let [methods (get doc "code_challenge_methods_supported")]
    (when-not (and (sequential? methods) (some #{"S256"} methods))
      (refuse! :kajero.oidc/bad-metadata "the provider does not offer PKCE with S256")))
  doc)

(defn- age-ms
  [p at]
  (quot (- (clock/mono-ns (:clock p)) (long at)) 1000000))

(defn metadata
  "The provider's metadata, fetched when there is none younger than
   `metadata-ttl-ms`. A refresh that fails keeps the last good copy."
  [{:keys [settings state] :as p}]
  (let [{:keys [doc at]} (:metadata @state)]
    (if (and doc (< (age-ms p at) metadata-ttl-ms))
      doc
      (try
        (let [url (str (str/replace (:issuer settings) #"/+$" "") "/.well-known/openid-configuration")
              doc (check-metadata settings (fetch-json p :kajero.oidc/metadata-unavailable "metadata" :get url))]
          (swap! state assoc :metadata {:doc doc :at (clock/mono-ns (:clock p))})
          doc)
        (catch clojure.lang.ExceptionInfo e
          (or doc (throw e)))))))

(defn- fetch-keys!
  [p]
  (let [jwks (fetch-json p :kajero.oidc/jwks-unavailable "keys" :get (get (metadata p) "jwks_uri"))
        ks (try (jwt/read-jwks jwks)
                (catch clojure.lang.ExceptionInfo _
                  (refuse! :kajero.oidc/jwks-unavailable "the provider's keys are not a JWK set")))]
    (swap! (:state p) assoc :jwks {:keys ks :at (clock/mono-ns (:clock p))})
    ks))

(defn signing-keys
  "The provider's keys, fetched when there are none younger than
   `jwks-ttl-ms`. A refresh that fails keeps the last good set."
  [{:keys [state] :as p}]
  (let [{ks :keys at :at} (:jwks @state)]
    (if (and ks (< (age-ms p at) jwks-ttl-ms))
      ks
      (try (fetch-keys! p)
           (catch clojure.lang.ExceptionInfo e
             (or ks (throw e)))))))

(defn key-of
  "The key that verifies a token signed with `alg` under `kid`. A kid the
   set lacks fetches the set again once `jwks-min-refresh-ms` have passed
   since the last fetch."
  [p alg kid]
  (or (jwt/key-for (signing-keys p) alg kid)
      (let [{:keys [at]} (:jwks @(:state p))]
        (when (or (nil? at) (<= jwks-min-refresh-ms (age-ms p at)))
          (jwt/key-for (fetch-keys! p) alg kid)))))

;; ------------------------------------------------------------------- login

(defn random-text
  "32 random bytes from SecureRandom as unpadded base64url text."
  []
  (let [b (byte-array 32)]
    (.nextBytes (SecureRandom.) b)
    (jwt/b64url-encode b)))

(defn challenge
  "The PKCE S256 challenge of `verifier`."
  [verifier]
  (jwt/b64url-encode (digest/sha256 (.getBytes ^String verifier StandardCharsets/US_ASCII))))

(defn- form-encode
  [m]
  (str/join "&" (for [[k v] m] (str (URLEncoder/encode (str k) StandardCharsets/UTF_8) "="
                                    (URLEncoder/encode (str v) StandardCharsets/UTF_8)))))

(defn authorization-request
  "A new login: {:url :state :nonce :verifier}, the URL to send the
   browser to and the secrets the callback is checked against."
  [{:keys [settings] :as p}]
  (let [endpoint (get (metadata p) "authorization_endpoint")
        state (random-text)
        nonce (random-text)
        verifier (random-text)]
    {:url (str endpoint (if (str/includes? endpoint "?") "&" "?")
               (form-encode [["response_type" "code"]
                             ["client_id" (:client-id settings)]
                             ["redirect_uri" (:redirect-uri settings)]
                             ["scope" "openid"]
                             ["state" state]
                             ["nonce" nonce]
                             ["code_challenge" (challenge verifier)]
                             ["code_challenge_method" "S256"]]))
     :state state
     :nonce nonce
     :verifier verifier}))

(defn- auth-method
  "How the token endpoint authenticates this client: :basic or :post with
   a secret, :none without one."
  [{:keys [client-secret]} doc]
  (let [offered (set (or (get doc "token_endpoint_auth_methods_supported") ["client_secret_basic"]))]
    (cond
      (nil? client-secret) :none
      (offered "client_secret_basic") :basic
      (offered "client_secret_post") :post
      :else (refuse! :kajero.oidc/bad-metadata
                     "the provider offers neither client_secret_basic nor client_secret_post"))))

(defn exchange!
  "The ID token the provider's token endpoint gives for `code` and its
   PKCE `verifier`."
  [{:keys [settings] :as p} code verifier]
  (let [doc (metadata p)
        {:keys [client-id client-secret redirect-uri]} settings
        method (auth-method settings doc)
        form (cond-> [["grant_type" "authorization_code"]
                      ["code" code]
                      ["redirect_uri" redirect-uri]
                      ["code_verifier" verifier]]
               (#{:none :post} method) (conj ["client_id" client-id])
               (= :post method) (conj ["client_secret" client-secret]))
        basic (when (= :basic method)
                (str "Basic " (.encodeToString (Base64/getEncoder)
                                               (.getBytes (str (URLEncoder/encode ^String client-id StandardCharsets/UTF_8) ":"
                                                               (URLEncoder/encode ^String client-secret StandardCharsets/UTF_8))
                                                          StandardCharsets/UTF_8))))
        answer (fetch-json p :kajero.oidc/token-refused "token answer" :post (get doc "token_endpoint")
                           {:body (form-encode form)
                            :headers (cond-> {"Content-Type" "application/x-www-form-urlencoded"
                                              "Accept" "application/json"}
                                       basic (assoc "Authorization" basic))})
        id-token (get answer "id_token")]
    (when-not (string? id-token)
      (refuse! :kajero.oidc/token-refused "the provider's token answer carries no ID token"))
    id-token))

(defn check-claims
  "The claims of a verified ID token once they hold for this client:
   `iss` is the issuer, `aud` names the client id (and, naming several
   audiences, `azp` is the client id), `exp` lies ahead and `nbf` and
   `iat` not ahead (each within `skew-s`), `iat` is at most `max-age-s`
   old, `nonce` is the login's, and `sub` is a non-blank string of at
   most 255 characters. `now-s` is the time in seconds since the epoch."
  [claims {:keys [issuer client-id nonce now-s]}]
  (let [{:strs [iss aud azp exp nbf iat sub]} claims
        auds (cond (string? aud) [aud] (and (sequential? aud) (every? string? aud)) aud :else nil)
        now (long now-s)
        bad (fn [reason message] (refuse! reason message))]
    (when-not (= issuer iss) (bad :kajero.oidc/bad-issuer "the ID token names another issuer"))
    (when-not (some #{client-id} auds) (bad :kajero.oidc/bad-audience "the ID token is not for this client"))
    (when (or (and (next auds) (not= client-id azp)) (and (some? azp) (not= client-id azp)))
      (bad :kajero.oidc/bad-audience "the ID token's authorized party is another client"))
    (when-not (number? exp) (bad :kajero.oidc/expired "the ID token has no expiry"))
    (when-not (> (double exp) (double (- now skew-s))) (bad :kajero.oidc/expired "the ID token has expired"))
    (when (and (some? nbf) (not (and (number? nbf) (<= (double nbf) (double (+ now skew-s))))))
      (bad :kajero.oidc/not-yet-valid "the ID token is not valid yet"))
    (when-not (number? iat) (bad :kajero.oidc/bad-issue-time "the ID token has no issue time"))
    (when (> (double iat) (double (+ now skew-s))) (bad :kajero.oidc/bad-issue-time "the ID token was issued in the future"))
    (when (< (double iat) (double (- now max-age-s skew-s))) (bad :kajero.oidc/bad-issue-time "the ID token was issued too long ago"))
    (when-not (jwt/same-text? nonce (get claims "nonce")) (bad :kajero.oidc/bad-nonce "the ID token's nonce is not this login's"))
    (when-not (and (string? sub) (<= 1 (count sub) 255) (not (str/blank? sub)))
      (bad :kajero.oidc/bad-subject "the ID token names no usable subject"))
    claims))

(defn validate
  "The claims of `id-token` once its signature verifies with a key of the
   provider under an admitted algorithm and `check-claims` holds for the
   login's `nonce`."
  [{:keys [settings clock] :as p} id-token nonce]
  (let [{:keys [claims]} (jwt/verify id-token {:allowed (:algs settings) :key-of #(key-of p %1 %2)})]
    (check-claims claims {:issuer (:issuer settings) :client-id (:client-id settings) :nonce nonce
                          :now-s (quot (clock/wall-ms clock) 1000)})))

(defn end-session-url
  "Where to send the browser to end the session at the provider too
   (RP-initiated logout 1.0), or nil when the provider offers none."
  [{:keys [settings] :as p} id-token]
  (when-let [endpoint (try (get (metadata p) "end_session_endpoint")
                           (catch clojure.lang.ExceptionInfo _ nil))]
    (str endpoint (if (str/includes? endpoint "?") "&" "?")
         (form-encode (cond-> [["client_id" (:client-id settings)]
                               ["post_logout_redirect_uri" (:post-logout-uri settings)]]
                        id-token (conj ["id_token_hint" id-token]))))))

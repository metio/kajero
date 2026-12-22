;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.test-oidc
  "An OpenID provider in the test's own process: keys generated for the
   run, a scripted briko.http transport that answers discovery, the JWK
   set and the token endpoint, and an authorization step the test drives
   by hand. Nothing leaves the process; a request the script does not
   know is refused by the fake transport."
  (:require [briko.digest :as digest]
            [briko.http.fake :as fake]
            [briko.json :as json]
            [clojure.string :as str]
            [kajero.jwt :as jwt])
  (:import (java.net URI URLDecoder)
           (java.nio.charset StandardCharsets)
           (java.security KeyPairGenerator Signature)
           (java.security.interfaces ECPublicKey RSAPublicKey)
           (java.security.spec ECGenParameterSpec)
           (java.util Arrays Base64)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

(def issuer "https://id.example.test")
(def client-id "kajero-test")

(defn- unsigned-bytes
  "The big-endian bytes of `n` without a sign byte, left-padded to `size`."
  ^bytes [^BigInteger n size]
  (let [b (.toByteArray n)
        b (if (and (> (alength b) 1) (zero? (aget b 0))) (Arrays/copyOfRange b 1 (alength b)) b)]
    (if (and size (< (alength b) (long size)))
      (byte-array (concat (repeat (- (long size) (alength b)) 0) b))
      b)))

(defn key-pair
  "A fresh key pair of `kind` (:rsa, :rsa-1024, :ec, :ec384 or :ed25519) with its
   public JWK under `kid`: {:kid :alg :private :jwk}."
  [kind kid]
  (case kind
    (:rsa :rsa-1024)
    (let [g (doto (KeyPairGenerator/getInstance "RSA") (.initialize (int (if (= kind :rsa) 2048 1024))))
          kp (.generateKeyPair g)
          ^RSAPublicKey pub (.getPublic kp)]
      {:kid kid :alg "RS256" :private (.getPrivate kp) :public pub
       :jwk {"kty" "RSA" "kid" kid "use" "sig"
             "n" (jwt/b64url-encode (unsigned-bytes (.getModulus pub) nil))
             "e" (jwt/b64url-encode (unsigned-bytes (.getPublicExponent pub) nil))}})
    (:ec :ec384)
    (let [[curve alg crv size] (if (= kind :ec) ["secp256r1" "ES256" "P-256" 32] ["secp384r1" "ES384" "P-384" 48])
          g (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. ^String curve)))
          kp (.generateKeyPair g)
          ^ECPublicKey pub (.getPublic kp)]
      {:kid kid :alg alg :private (.getPrivate kp) :public pub
       :jwk {"kty" "EC" "crv" crv "kid" kid
             "x" (jwt/b64url-encode (unsigned-bytes (.getAffineX (.getW pub)) size))
             "y" (jwt/b64url-encode (unsigned-bytes (.getAffineY (.getW pub)) size))}})
    :ed25519
    (let [kp (.generateKeyPair (KeyPairGenerator/getInstance "Ed25519"))
          enc (.getEncoded (.getPublic kp))]
      {:kid kid :alg "EdDSA" :private (.getPrivate kp) :public (.getPublic kp)
       :jwk {"kty" "OKP" "crv" "Ed25519" "kid" kid
             "x" (jwt/b64url-encode (Arrays/copyOfRange enc (- (alength enc) 32) (alength enc)))}})))

(defn public-bytes
  "The X.509 encoding of the public key of key pair `k`, the bytes an
   attacker would key an HMAC with."
  ^bytes [k]
  (.getEncoded ^java.security.PublicKey (:public k)))

(defn- part [m] (jwt/b64url-encode (.getBytes ^String (json/write-string m) StandardCharsets/UTF_8)))

(defn sign
  "The compact JWS of `claims` signed by key pair `k` (from `key-pair`);
   `header` is merged over {alg kid}."
  [k claims & [header]]
  (let [h (merge {"alg" (:alg k) "kid" (:kid k) "typ" "JWT"} header)
        input (str (part h) "." (part claims))
        jca (get-in jwt/algorithms [(get h "alg") :jca])
        sig (doto (Signature/getInstance jca) (.initSign (:private k)) (.update (.getBytes input StandardCharsets/US_ASCII)))]
    (str input "." (jwt/b64url-encode (.sign sig)))))

(defn sign-hmac
  "A compact JWS of `claims` with alg HS256 whose HMAC key is `secret`,
   as an attacker forges one with a provider's public key."
  [^bytes secret claims & [header]]
  (let [input (str (part (merge {"alg" "HS256" "typ" "JWT"} header)) "." (part claims))
        mac (doto (Mac/getInstance "HmacSHA256") (.init (SecretKeySpec. secret "HmacSHA256")))]
    (str input "." (jwt/b64url-encode (.doFinal mac (.getBytes input StandardCharsets/US_ASCII))))))

(defn unsigned
  "A token with alg none and an empty signature."
  [claims]
  (str (part {"alg" "none"}) "." (part claims) "."))

(defn query-params
  "The parameters of the query of URL `url` as a map."
  [url]
  (into {} (for [p (str/split (or (.getRawQuery (URI. url)) "") #"&")
                 :let [[k v] (str/split p #"=" 2)]]
             [(URLDecoder/decode ^String k StandardCharsets/UTF_8) (URLDecoder/decode (str v) StandardCharsets/UTF_8)])))

(defn provider
  "A fake provider: {:transport :state}. `state` is an atom of :keys (the
   key pairs in the JWK set), :signer (the key pair that signs ID
   tokens), :codes (code -> login), :claims (a function of the default
   claims returning the claims to sign), :token (a function of the
   claims returning the ID token, for forged tokens) and :end-session?
   (whether the metadata offers RP-initiated logout) and :reusable-codes?
   (whether a code works more than once, as at a broken provider). `now-s` is a
   function returning the provider's time in seconds."
  [now-s & [opts]]
  (let [k (key-pair :rsa "k1")
        state (atom (merge {:keys [k] :signer k :codes {} :claims identity :token nil :end-session? true
                            :auth-methods ["client_secret_basic" "client_secret_post"]}
                           opts))
        metadata (fn [_]
                   {:status 200
                    :body (json/write-string
                           (cond-> {"issuer" issuer
                                    "authorization_endpoint" (str issuer "/authorize")
                                    "token_endpoint" (str issuer "/token")
                                    "jwks_uri" (str issuer "/jwks")
                                    "response_types_supported" ["code"]
                                    "code_challenge_methods_supported" ["S256"]
                                    "id_token_signing_alg_values_supported" ["RS256" "ES256" "EdDSA"]
                                    "token_endpoint_auth_methods_supported" (:auth-methods @state)}
                             (:end-session? @state) (assoc "end_session_endpoint" (str issuer "/logout"))
                             (:issuer-override @state) (assoc "issuer" (:issuer-override @state))))})
        jwks (fn [_] {:status 200 :body (json/write-string {"keys" (mapv :jwk (:keys @state))})})
        token (fn [{:keys [body headers]}]
                (let [form (query-params (str "https://x/?" (if (bytes? body) (String. ^bytes body StandardCharsets/UTF_8) body)))
                      code (get form "code")
                      login (get-in @state [:codes code])]
                  (when-not (:reusable-codes? @state)
                    (swap! state update :codes dissoc code))
                  (swap! state update :token-requests (fnil conj [])
                         {:form form :headers (update-keys headers #(str/lower-case (name %)))})
                  (if (and login
                           (= (get form "redirect_uri") (:redirect-uri login))
                           (= (jwt/b64url-encode (digest/sha256 (.getBytes ^String (str (get form "code_verifier")) StandardCharsets/US_ASCII)))
                              (:challenge login)))
                    (let [now (long (now-s))
                          claims ((:claims @state) {"iss" issuer "aud" client-id "sub" (:sub login)
                                                    "exp" (+ now 300) "iat" now "nonce" (:nonce login)})]
                      {:status 200
                       :body (json/write-string {"access_token" "opaque" "token_type" "Bearer"
                                                 "id_token" (if-let [f (:token @state)]
                                                              (f claims)
                                                              (sign (:signer @state) claims))})})
                    {:status 400 :body (json/write-string {"error" "invalid_grant"})})))]
    {:state state
     :transport (fake/transport [[[:get (str issuer "/.well-known/openid-configuration")] metadata]
                                 [[:get (str issuer "/jwks")] jwks]
                                 [[:post (str issuer "/token")] token]])}))

(defn authorize!
  "What the provider does when the browser arrives at its authorization
   URL `url` and the person logs in as `sub`: it keeps a code for the
   login and returns the query of the redirect back to the client."
  [{:keys [state]} url sub]
  (let [q (query-params url)
        code (str "code-" (random-uuid))]
    (assert (= "S256" (get q "code_challenge_method")))
    (assert (= "openid" (get q "scope")))
    (swap! state assoc-in [:codes code] {:sub sub :nonce (get q "nonce") :challenge (get q "code_challenge")
                                         :redirect-uri (get q "redirect_uri")})
    (str "code=" code "&state=" (java.net.URLEncoder/encode ^String (get q "state") StandardCharsets/UTF_8))))

(defn basic-credentials
  "The client id and secret of a Basic Authorization header value."
  [header]
  (let [[id secret] (str/split (String. (.decode (Base64/getDecoder) ^String (subs header 6)) StandardCharsets/UTF_8) #":" 2)]
    [(URLDecoder/decode ^String id StandardCharsets/UTF_8) (URLDecoder/decode ^String secret StandardCharsets/UTF_8)]))

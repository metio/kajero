;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.jwt
  "Verifies a signed JWT (RFC 7515 compact serialisation, RFC 7519 claims)
   with the JDK's own signature algorithms, against public keys read from
   a JWK set (RFC 7517).

   Only asymmetric algorithms exist here: RS256, RS384, RS512, ES256,
   ES384, ES512 and EdDSA over Ed25519. `none` and the HMAC algorithms
   have no entry in `algorithms`, so no configuration can admit them, and
   a key is used only for the algorithm family of its key type: an RSA
   key never verifies an ES or EdDSA signature, and no public key ever
   serves as an HMAC secret. A token header that names `crit` is refused,
   since this verifier understands no extension, and `jku`, `x5u`, `jwk`
   and `x5c` are never read: the keys come from the caller's JWK set
   only.

   Every refusal is an ex-info whose :reason is one of `reasons`; no
   refusal carries the token or a piece of it."
  (:require [briko.digest :as digest]
            [briko.json :as json]
            [clojure.string :as str])
  (:import (java.math BigInteger)
           (java.nio.charset StandardCharsets)
           (java.security AlgorithmParameters KeyFactory MessageDigest PublicKey Signature)
           (java.security.spec ECGenParameterSpec ECParameterSpec ECPoint ECPublicKeySpec
                               RSAPublicKeySpec X509EncodedKeySpec)
           (java.util Base64)))

(set! *warn-on-reflection* true)

(def reasons
  "Every :reason a refusal carries."
  #{:kajero.jwt/malformed :kajero.jwt/alg-refused :kajero.jwt/crit :kajero.jwt/unknown-key
    :kajero.jwt/bad-signature :kajero.jwt/bad-key})

(def algorithms
  "The algorithms a token may be signed with, each with the key type and
   curve it needs and the JCA signature that checks it."
  {"RS256" {:kty "RSA" :jca "SHA256withRSA"}
   "RS384" {:kty "RSA" :jca "SHA384withRSA"}
   "RS512" {:kty "RSA" :jca "SHA512withRSA"}
   "ES256" {:kty "EC" :crv "P-256" :jca "SHA256withECDSAinP1363Format" :size 32}
   "ES384" {:kty "EC" :crv "P-384" :jca "SHA384withECDSAinP1363Format" :size 48}
   "ES512" {:kty "EC" :crv "P-521" :jca "SHA512withECDSAinP1363Format" :size 66}
   "EdDSA" {:kty "OKP" :crv "Ed25519" :jca "Ed25519"}})

(def max-token-chars
  "The longest token read; an ID token is a few kilobytes."
  16384)

(def min-rsa-bits
  "The smallest RSA modulus accepted."
  2048)

(defn- refuse!
  [reason message]
  (throw (ex-info message {:reason reason})))

(defn b64url-decode
  "The bytes of unpadded base64url text `s`, refusing padding and any
   character outside the alphabet."
  ^bytes [s]
  (when-not (and (string? s) (re-matches #"[A-Za-z0-9_-]*" s))
    (refuse! :kajero.jwt/malformed "a token part is not unpadded base64url"))
  (try (.decode (Base64/getUrlDecoder) ^String s)
       (catch IllegalArgumentException _
         (refuse! :kajero.jwt/malformed "a token part is not unpadded base64url"))))

(defn b64url-encode
  "`bs` as unpadded base64url text."
  [^bytes bs]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))

(defn- json-object
  "The JSON object of the UTF-8 bytes `bs`, or a refusal naming `what`."
  [what ^bytes bs]
  (let [v (try (json/parse-bytes bs {:max-bytes max-token-chars :max-depth 16})
               (catch clojure.lang.ExceptionInfo _
                 (refuse! :kajero.jwt/malformed (str "the token's " what " is not strict JSON"))))]
    (when-not (map? v)
      (refuse! :kajero.jwt/malformed (str "the token's " what " is not a JSON object")))
    v))

(defn decode
  "The parts of the compact JWS `token`, unverified: {:header :claims
   :signing-input :signature}, header and claims as maps with string keys."
  [token]
  (when-not (and (string? token) (<= 1 (count token) max-token-chars))
    (refuse! :kajero.jwt/malformed "the token is missing or too long"))
  (let [parts (str/split token #"\." -1)]
    (when-not (= 3 (count parts))
      (refuse! :kajero.jwt/malformed "a signed token has three parts"))
    (let [[h c s] parts]
      {:header (json-object "header" (b64url-decode h))
       :claims (json-object "claims" (b64url-decode c))
       :signing-input (.getBytes (str h "." c) StandardCharsets/US_ASCII)
       :signature (b64url-decode s)})))

;; ------------------------------------------------------------------- keys

(defn- big
  "The unsigned big-endian integer of base64url text `s`."
  ^BigInteger [s]
  (BigInteger. 1 (b64url-decode s)))

(defn- curve-spec
  ^ECParameterSpec [crv]
  (let [params (AlgorithmParameters/getInstance "EC")]
    (.init params (ECGenParameterSpec. (case crv "P-256" "secp256r1" "P-384" "secp384r1" "P-521" "secp521r1")))
    (.getParameterSpec params ECParameterSpec)))

(def ^:private ed25519-spki-prefix
  "The DER of an Ed25519 SubjectPublicKeyInfo up to its 32 key bytes."
  (byte-array [0x30 0x2a 0x30 0x05 0x06 0x03 0x2b 0x65 0x70 0x03 0x21 0x00]))

(defn- public-key
  "The PublicKey of JWK `jwk` (a map with string keys) of key type `kty`."
  ^PublicKey [{:strs [kty crv n e x y]}]
  (case kty
    "RSA" (let [modulus (big n)]
            (when (< (.bitLength modulus) (long min-rsa-bits))
              (refuse! :kajero.jwt/bad-key (str "an RSA key needs at least " min-rsa-bits " bits")))
            (.generatePublic (KeyFactory/getInstance "RSA") (RSAPublicKeySpec. modulus (big e))))
    "EC" (let [size (some #(when (= crv (:crv %)) (:size %)) (vals algorithms))
               xb (b64url-decode x)
               yb (b64url-decode y)]
           (when-not (and size (= size (alength xb) (alength yb)))
             (refuse! :kajero.jwt/bad-key "an EC key names an unknown curve or coordinates of the wrong size"))
           (.generatePublic (KeyFactory/getInstance "EC")
                            (ECPublicKeySpec. (ECPoint. (BigInteger. 1 xb) (BigInteger. 1 yb)) (curve-spec crv))))
    "OKP" (let [xb (b64url-decode x)]
            (when-not (and (= "Ed25519" crv) (= 32 (alength xb)))
              (refuse! :kajero.jwt/bad-key "an OKP key must be Ed25519 with 32 key bytes"))
            (.generatePublic (KeyFactory/getInstance "Ed25519")
                             (X509EncodedKeySpec. (byte-array (concat ed25519-spki-prefix xb)))))
    (refuse! :kajero.jwt/bad-key (str "unknown key type " (pr-str kty)))))

(defn- signing-key?
  "Whether the JWK may verify signatures by its `use` and `key_ops`."
  [{:strs [use key_ops]}]
  (and (or (nil? use) (= "sig" use))
       (or (nil? key_ops) (and (sequential? key_ops) (some #{"verify"} key_ops)))))

(defn read-jwks
  "The keys of the JWK set `jwks` (a map with string keys, as parsed from
   JSON) that can verify signatures: a vector of {:kid :kty :crv :alg
   :key}. A key that is not for signatures, of a type or curve no
   algorithm here uses, or that does not parse, is left out, so one odd
   key in a provider's set does not stop the others from working."
  [jwks]
  (when-not (and (map? jwks) (sequential? (get jwks "keys")))
    (refuse! :kajero.jwt/bad-key "a JWK set is an object with a keys array"))
  (into []
        (keep (fn [jwk]
                (when (and (map? jwk) (signing-key? jwk))
                  (try {:kid (get jwk "kid") :kty (get jwk "kty") :crv (get jwk "crv") :alg (get jwk "alg")
                        :key (public-key jwk)}
                       (catch Exception _ nil)))))
        (get jwks "keys")))

(defn key-for
  "The key of `keys` (from `read-jwks`) that verifies a token whose header
   names `alg` and `kid`, or nil. The key's type and curve must be the
   algorithm's, and a key that names its own alg must name this one. A
   header without a kid is matched only when exactly one key fits."
  [keys alg kid]
  (let [{:keys [kty crv]} (get algorithms alg)
        fits (filter #(and (= kty (:kty %))
                           (or (nil? crv) (= crv (:crv %)))
                           (or (nil? (:alg %)) (= alg (:alg %))))
                     keys)]
    (if (some? kid)
      (first (filter #(= kid (:kid %)) fits))
      (when (= 1 (count fits)) (first fits)))))

;; ----------------------------------------------------------------- verify

(defn verify-signature
  "Whether `signature` is a valid `alg` signature by PublicKey `k` over
   `signing-input`."
  [alg ^PublicKey k ^bytes signing-input ^bytes signature]
  (let [{:keys [jca size]} (get algorithms alg)]
    (and (or (nil? size) (= (* 2 (long size)) (alength signature)))
         (try (let [sig (Signature/getInstance ^String jca)]
                (.initVerify sig k)
                (.update sig signing-input)
                (.verify sig signature))
              (catch java.security.GeneralSecurityException _ false)))))

(defn verify
  "The header and claims of `token` once its signature verifies: {:header
   :claims}. `allowed` is the set of algorithm names the caller admits
   (each must be in `algorithms`); `key-of` is a function of [alg kid]
   returning the key of `read-jwks` to verify with, or nil for none, so
   the caller decides when to refresh its keys."
  [token {:keys [allowed key-of]}]
  (let [{:keys [header claims signing-input signature]} (decode token)
        alg (get header "alg")
        kid (get header "kid")]
    (when-not (and (string? alg) (contains? algorithms alg) (contains? (set allowed) alg))
      (refuse! :kajero.jwt/alg-refused "the token's algorithm is not admitted"))
    (when (contains? header "crit")
      (refuse! :kajero.jwt/crit "the token names critical header extensions"))
    (when-not (or (nil? kid) (string? kid))
      (refuse! :kajero.jwt/malformed "the token's kid is not a string"))
    (let [k (or (key-of alg kid)
                (refuse! :kajero.jwt/unknown-key "no key of the provider fits the token's kid and algorithm"))]
      (when-not (verify-signature alg (:key k) signing-input signature)
        (refuse! :kajero.jwt/bad-signature "the token's signature does not verify"))
      {:header header :claims claims})))

(defn same-text?
  "Whether two strings are equal, compared as SHA-256 digests with
   MessageDigest/isEqual, so the time taken depends neither on where they
   differ nor on their lengths."
  [a b]
  (boolean (and (string? a) (string? b)
                (MessageDigest/isEqual (digest/sha256 ^String a) (digest/sha256 ^String b)))))

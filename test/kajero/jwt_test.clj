;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.jwt-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [kajero.jwt :as jwt]
            [kajero.test-oidc :as idp]))

(def ^:private claims {"iss" "https://id.example.test" "sub" "s" "aud" "c" "exp" 2000000000 "iat" 1800000000})

(defn- verifier [pairs]
  (let [ks (jwt/read-jwks {"keys" (mapv :jwk pairs)})]
    {:allowed (set (keys jwt/algorithms)) :key-of (fn [alg kid] (jwt/key-for ks alg kid))}))

(defn- refusal [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(deftest every-asymmetric-algorithm-verifies-its-own-tokens
  (doseq [kind [:rsa :ec :ed25519]]
    (testing (name kind)
      (let [k (idp/key-pair kind "k")]
        (is (= claims (:claims (jwt/verify (idp/sign k claims) (verifier [k])))))))))

(deftest none-and-hmac-are-never-admitted
  (let [k (idp/key-pair :rsa "k")
        v (verifier [k])]
    (is (= :kajero.jwt/alg-refused (refusal #(jwt/verify (idp/unsigned claims) v))))
    (is (= :kajero.jwt/alg-refused
           (refusal #(jwt/verify (idp/sign-hmac (idp/public-bytes k) claims {"kid" "k"}) v))))
    (is (= :kajero.jwt/alg-refused
           (refusal #(jwt/verify (idp/sign-hmac (idp/public-bytes k) claims {"kid" "k"})
                                 (assoc v :allowed #{"HS256" "RS256"}))))
        "an allow-list naming HS256 still admits only algorithms the verifier knows")
    (is (not (contains? jwt/algorithms "none")))
    (is (not-any? #(str/starts-with? % "HS") (keys jwt/algorithms)))))

(deftest an-algorithm-outside-the-allow-list-is-refused
  (let [k (idp/key-pair :ec "k")]
    (is (= :kajero.jwt/alg-refused (refusal #(jwt/verify (idp/sign k claims) (assoc (verifier [k]) :allowed #{"RS256"})))))))

(deftest a-key-verifies-only-its-own-algorithm-family
  (let [rsa (idp/key-pair :rsa "same")
        ec (idp/key-pair :ec "same")
        ks (jwt/read-jwks {"keys" [(:jwk rsa)]})]
    (is (nil? (jwt/key-for ks "ES256" "same")) "an ES256 header does not get the RSA key of its kid")
    (is (nil? (jwt/key-for ks "EdDSA" "same")))
    (is (= :kajero.jwt/unknown-key (refusal #(jwt/verify (idp/sign ec claims) (verifier [rsa])))))
    (testing "a key that names its alg verifies only that one"
      (let [ks (jwt/read-jwks {"keys" [(assoc (:jwk rsa) "alg" "RS512")]})]
        (is (nil? (jwt/key-for ks "RS256" "same")))
        (is (some? (jwt/key-for ks "RS512" "same")))))))

(deftest a-header-without-kid-is-matched-only-to-a-single-fitting-key
  (let [a (idp/key-pair :rsa "a")
        b (idp/key-pair :rsa "b")]
    (is (some? (jwt/key-for (jwt/read-jwks {"keys" [(:jwk a)]}) "RS256" nil)))
    (is (nil? (jwt/key-for (jwt/read-jwks {"keys" [(:jwk a) (:jwk b)]}) "RS256" nil)))))

(deftest odd-keys-are-left-out-of-the-set
  (let [weak (idp/key-pair :rsa-1024 "weak")
        good (idp/key-pair :rsa "good")
        ks (jwt/read-jwks {"keys" [(:jwk weak)
                                   (assoc (:jwk good) "kid" "enc" "use" "enc")
                                   (assoc (:jwk good) "kid" "ops" "key_ops" ["encrypt"])
                                   {"kty" "oct" "k" "c2VjcmV0" "kid" "hmac"}
                                   {"kty" "EC" "crv" "P-256" "x" "AA" "y" "AA" "kid" "short"}
                                   "not a key"
                                   (:jwk good)]})]
    (is (= ["good"] (mapv :kid ks)))
    (is (= :kajero.jwt/unknown-key (refusal #(jwt/verify (idp/sign weak claims) (verifier [weak])))))))

(deftest tampering-is-detected
  (let [k (idp/key-pair :rsa "k")
        [h _ s] (str/split (idp/sign k claims) #"\.")
        [_ c2 _] (str/split (idp/sign k (assoc claims "sub" "other")) #"\.")]
    (is (= :kajero.jwt/bad-signature (refusal #(jwt/verify (str h "." c2 "." s) (verifier [k])))))
    (is (= :kajero.jwt/bad-signature (refusal #(jwt/verify (str h "." c2 "." (jwt/b64url-encode (byte-array 256))) (verifier [k])))))))

(deftest an-es256-signature-of-the-wrong-length-is-refused
  (let [k (idp/key-pair :ec "k")
        [h c _] (str/split (idp/sign k claims) #"\.")]
    (is (= :kajero.jwt/bad-signature (refusal #(jwt/verify (str h "." c "." (jwt/b64url-encode (byte-array 70))) (verifier [k])))))))

(deftest critical-extensions-are-refused
  (let [k (idp/key-pair :rsa "k")]
    (is (= :kajero.jwt/crit (refusal #(jwt/verify (idp/sign k claims {"crit" ["b64"] "b64" false}) (verifier [k])))))))

(deftest malformed-tokens-are-refused-without-quoting-them
  (let [k (idp/key-pair :rsa "k")
        v (verifier [k])
        good (idp/sign k claims)]
    (doseq [t [nil "" "a.b" "a.b.c.d" (str good "=") (str/replace good #"\." "..")
               (str (jwt/b64url-encode (.getBytes "[1]")) "." (second (str/split good #"\.")) ".")
               (str (jwt/b64url-encode (.getBytes "{\"alg\":\"RS256\",\"alg\":\"none\"}")) "." (second (str/split good #"\.")) ".")
               (str/join (repeat (inc jwt/max-token-chars) "a"))]]
      (let [e (try (jwt/verify t v) nil (catch clojure.lang.ExceptionInfo e e))]
        (is (= :kajero.jwt/malformed (:reason (ex-data e))) (pr-str (some-> t (subs 0 (min 40 (count t))))))
        (is (not (and (string? t) (seq t) (str/includes? (ex-message e) t))))))))

(deftest same-text-compares-whole-strings
  (is (jwt/same-text? "abc" "abc"))
  (is (not (jwt/same-text? "abc" "abd")))
  (is (not (jwt/same-text? "abc" "abcd")))
  (is (not (jwt/same-text? "abc" nil)))
  (is (not (jwt/same-text? nil nil))))

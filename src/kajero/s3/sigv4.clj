;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.s3.sigv4
  "AWS Signature Version 4 for S3 requests, on the JDK alone: HMAC-SHA256
   from javax.crypto and SHA-256 from java.security. Nothing here opens a
   connection or reads the environment; `sign` turns a request description
   and credentials into the headers that authenticate it.

   The payload is always hashed and the hash signed (never
   UNSIGNED-PAYLOAD), so the server refuses a body that differs from the
   one signed, a truncated upload included.

   S3 differs from the other services in two ways that matter here: the
   path is encoded once, not twice, and the x-amz-content-sha256 header is
   required on every request."
  (:require [clojure.string :as str])
  (:import (java.nio.charset StandardCharsets)
           (java.security MessageDigest)
           (java.time Instant ZoneOffset)
           (java.time.format DateTimeFormatter)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

(set! *warn-on-reflection* true)

(def ^:private hex-digits "0123456789abcdef")

(defn- hex
  ^String [^bytes bs]
  (let [sb (StringBuilder. (* 2 (alength bs)))]
    (doseq [b bs]
      (let [v (bit-and (int b) 0xff)]
        (.append sb (.charAt ^String hex-digits (bit-shift-right v 4)))
        (.append sb (.charAt ^String hex-digits (bit-and v 0xf)))))
    (str sb)))

(defn- utf-8 ^bytes [^String s] (.getBytes s StandardCharsets/UTF_8))

(defn sha256-hex
  "The lower-case hex SHA-256 of `bs`, bytes or a string."
  ^String [bs]
  (let [^bytes b (if (string? bs) (utf-8 bs) (or bs (byte-array 0)))]
    (hex (.digest (MessageDigest/getInstance "SHA-256") b))))

(defn- hmac
  ^bytes [^bytes k ^String data]
  (let [mac (Mac/getInstance "HmacSHA256")]
    (.init mac (SecretKeySpec. k "HmacSHA256"))
    (.doFinal mac (utf-8 data))))

(defn uri-encode
  "`s` percent-encoded as SigV4 wants it: every byte outside A-Z a-z 0-9
   - _ . ~ as %XY with upper-case hex, and `/` kept when `keep-slash?`."
  ^String [^String s keep-slash?]
  (let [sb (StringBuilder.)]
    (doseq [b (utf-8 s)]
      (let [c (bit-and (int b) 0xff)
            ch (char c)]
        (if (or (<= (int \A) c (int \Z)) (<= (int \a) c (int \z)) (<= (int \0) c (int \9))
                (#{\- \_ \. \~} ch) (and keep-slash? (= \/ ch)))
          (.append sb ch)
          (.append sb (format "%%%02X" c)))))
    (str sb)))

(defn canonical-query
  "The query parameters `params`, a map of string to string, as SigV4's
   canonical query string: each name and value encoded, sorted by name
   and then value, joined by &. A request sends exactly this string, so
   what is signed is what travels."
  ^String [params]
  (->> params
       (map (fn [[k v]] [(uri-encode (str k) false) (uri-encode (str v) false)]))
       (sort)
       (map (fn [[k v]] (str k "=" v)))
       (str/join "&")))

(def ^:private amz-date-format
  (.withZone (DateTimeFormatter/ofPattern "yyyyMMdd'T'HHmmss'Z'") ZoneOffset/UTC))

(defn amz-date
  "The instant `t` as x-amz-date writes it, 20130524T000000Z."
  ^String [^Instant t]
  (.format ^DateTimeFormatter amz-date-format t))

(defn- trim-value
  "A header value with surrounding space removed and inner runs of space
   folded to one, as the canonical headers want it."
  [v]
  (str/replace (str/trim (str v)) #"\s+" " "))

(defn canonical-request
  "The canonical request of `req` - {:method \"GET\" :path \"/bucket/key\"
   (already encoded) :query \"a=1\" (already canonical) :headers {lower-case
   name value} :payload-hash hex} - and the signed header names, as
   [text signed-headers]. Every header in :headers is signed."
  [{:keys [method path query headers payload-hash]}]
  (let [hs (sort-by first (map (fn [[k v]] [(str/lower-case (name k)) (trim-value v)]) headers))
        signed (str/join ";" (map first hs))]
    [(str/join "\n" [method
                     (if (str/blank? path) "/" path)
                     (or query "")
                     (str/join "" (map (fn [[k v]] (str k ":" v "\n")) hs))
                     signed
                     payload-hash])
     signed]))

(defn signing-key
  "The SigV4 signing key of the secret access key `secret` (a string) on
   `day` (yyyyMMdd) for `region` and the s3 service."
  ^bytes [^String secret day region]
  (-> (utf-8 (str "AWS4" secret))
      (hmac day)
      (hmac region)
      (hmac "s3")
      (hmac "aws4_request")))

(defn signature
  "The hex signature of the canonical request `creq` (text) at `date`
   (x-amz-date form) for `region`, with the secret `secret`; also the
   string to sign, for tests."
  [creq ^String date region secret]
  (let [day (subs date 0 8)
        scope (str day "/" region "/s3/aws4_request")
        sts (str/join "\n" ["AWS4-HMAC-SHA256" date scope (sha256-hex creq)])]
    {:scope scope
     :string-to-sign sts
     :signature (hex (hmac (signing-key secret day region) sts))}))

(defn sign
  "The headers to send with the request `req` - {:method :host :path
   :query :headers :payload} with :path encoded, :query canonical (see
   `canonical-query`) and :headers the extra headers to sign, such as
   If-None-Match or the server-side encryption ones - for the access key
   `access-key-id` and the secret `secret` (both strings, and `token` a
   session token or nil) in `region` at the instant `now`.

   The Host header is signed but left out of the result, because the HTTP
   client sets it itself from the URL; :host must be what it will send,
   the port included only when it is not the scheme's default."
  [{:keys [method host path query headers payload]} {:keys [access-key-id secret token]} region ^Instant now]
  (let [date (amz-date now)
        payload-hash (sha256-hex payload)
        own (cond-> {"x-amz-date" date "x-amz-content-sha256" payload-hash}
              token (assoc "x-amz-security-token" token))
        extra (into {} (map (fn [[k v]] [(str/lower-case (name k)) v])) headers)
        all (merge extra own {"host" host})
        [creq signed] (canonical-request {:method method :path path :query query
                                          :headers all :payload-hash payload-hash})
        {:keys [scope] sig :signature} (signature creq date region secret)]
    (-> (dissoc all "host")
        (assoc "authorization" (str "AWS4-HMAC-SHA256 Credential=" access-key-id "/" scope
                                    ", SignedHeaders=" signed ", Signature=" sig)))))

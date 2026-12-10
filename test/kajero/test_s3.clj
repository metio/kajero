;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.test-s3
  "An S3-compatible server for tests, in process on a loopback port
   (briko.http.fake-server): ListObjectsV2, GET, HEAD and PUT with
   If-None-Match, over buckets kept in an atom. Every request must carry a
   Signature Version 4 signature that verifies against the one key pair
   the server knows, its payload hash must match its body, and an
   unsigned or wrongly signed request is answered 403
   SignatureDoesNotMatch, so a test passes only when the client signs
   exactly what it sends.

   `fail-puts-after` makes the server answer 500 to every PUT after the
   first n, to cut a sync off midway; `fail-puts-matching` answers 500 to
   every PUT of a key a predicate accepts, to fail one upload in the
   middle of others; `in-flight-puts` tells the most PUTs it handled at
   once."
  (:require [briko.http.fake-server :as fake-server]
            [clojure.string :as str]
            [kajero.s3.sigv4 :as sigv4])
  (:import (java.net URLDecoder)
           (java.nio.charset StandardCharsets)))

(defn access-key-id
  "The access key the server accepts, built at run time so the source
   holds no credential-shaped literal."
  []
  (str "AKIA" "KAJEROTESTKEY01"))

(defn secret
  "The secret access key the server accepts."
  []
  (str "kajero-test-" "secret/" "0123456789abcdefghij"))

(defn new-state
  "The state of a fake server: buckets (bucket -> key -> bytes), PUT
   counting and failure injection, and the page size of listings."
  [& {:keys [buckets page-size conditional?] :or {page-size 1000 conditional? true}}]
  (atom {:buckets (or buckets {"backups" {}}) :puts 0 :fail-puts-after nil :page-size page-size
         :conditional? conditional? :fail-put? nil :put-ms 0 :in-flight 0 :peak 0}))

(defn fail-puts-matching
  "Makes every PUT of a key (without the bucket) that `pred` accepts
   answer 500; nil stops failing."
  [state pred]
  (swap! state assoc :fail-put? pred))

(defn slow-puts
  "Makes every PUT take `ms` milliseconds before it is answered."
  [state ms]
  (swap! state assoc :put-ms ms))

(defn in-flight-puts
  "The most PUTs the server handled at once."
  [state]
  (:peak @state))

(defn fail-puts-after
  "Makes every PUT after the next `n` answer 500; nil stops failing."
  [state n]
  (swap! state assoc :puts 0 :fail-puts-after n))

(defn objects
  "{key bytes} of `bucket`."
  [state bucket]
  (get-in @state [:buckets bucket]))

(defn- utf-8 [^String s] (.getBytes s StandardCharsets/UTF_8))

(defn- xml-escape
  [s]
  (-> (str s) (str/replace "&" "&amp;") (str/replace "<" "&lt;") (str/replace ">" "&gt;")))

(defn- url-encode
  [s]
  (str/replace (java.net.URLEncoder/encode (str s) "UTF-8") "%2F" "/"))

(defn- error
  [status code]
  {:status status :headers {"Content-Type" "application/xml"}
   :body (str "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>" code "</Code><Message>m</Message></Error>")})

(defn- query-map
  [q]
  (into {} (for [pair (str/split (str q) #"&") :when (seq pair)
                 :let [[k v] (str/split pair #"=" 2)]]
             [(URLDecoder/decode ^String k "UTF-8") (URLDecoder/decode (str v) "UTF-8")])))

(defn- verified?
  "Whether the request carries a SigV4 signature of what it sends."
  [{:keys [method path query headers body-bytes]}]
  (let [auth (get headers "authorization")
        [_ ak day region signed sig] (when auth
                                       (re-matches #"AWS4-HMAC-SHA256 Credential=([^/]+)/([0-9]{8})/([^/]+)/s3/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})" auth))
        payload-hash (get headers "x-amz-content-sha256")]
    (boolean
     (and sig
          (= ak (access-key-id))
          (= payload-hash (sigv4/sha256-hex (or body-bytes (byte-array 0))))
          (str/starts-with? (str (get headers "x-amz-date")) day)
          (let [names (str/split signed #";")
                hs (into {} (map (fn [n] [n (get headers n)])) names)
                [creq _] (sigv4/canonical-request {:method method :path path
                                                   :query (sigv4/canonical-query (query-map query))
                                                   :headers hs :payload-hash payload-hash})]
            (and (contains? (set names) "host")
                 (= sig (:signature (sigv4/signature creq (get headers "x-amz-date") region (secret))))))))))

(defn- route
  "[bucket key] of a path-style request path."
  [path]
  (let [[_ b k] (re-matches #"/([^/]+)(?:/(.*))?" (URLDecoder/decode (str/replace (str path) "+" "%2B") "UTF-8"))]
    [b (not-empty k)]))

(defn- list-objects
  [state bucket q]
  (let [{:keys [page-size]} @state
        prefix (get q "prefix" "")
        after (get q "continuation-token")
        ks (->> (keys (objects state bucket)) (filter #(str/starts-with? % prefix)) sort
                (drop-while #(and after (<= (compare % after) 0))))
        page (take page-size ks)
        more? (< (count page) (count ks))]
    {:status 200 :headers {"Content-Type" "application/xml"}
     :body (str "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult><Name>" bucket "</Name>"
                "<Prefix>" (xml-escape prefix) "</Prefix><KeyCount>" (count page) "</KeyCount>"
                "<IsTruncated>" more? "</IsTruncated>"
                (when more? (str "<NextContinuationToken>" (xml-escape (last page)) "</NextContinuationToken>"))
                (str/join (for [k page]
                            (str "<Contents><Key>" (xml-escape (url-encode k)) "</Key><Size>"
                                 (count (get (objects state bucket) k)) "</Size></Contents>")))
                "</ListBucketResult>")}))

(defn handler
  "The fake S3 server's answer to `req` over `state`."
  [state {:keys [method query headers body-bytes] :as req}]
  (let [[bucket key] (route (:path req))
        q (query-map query)]
    (cond
      (not (verified? req)) (error 403 "SignatureDoesNotMatch")
      (not (contains? (:buckets @state) bucket)) (error 404 "NoSuchBucket")

      (and (= "GET" method) (nil? key) (= "2" (get q "list-type"))) (list-objects state bucket q)

      (and (= "GET" method) key)
      (if-let [bs (get (objects state bucket) key)]
        {:status 200 :body bs}
        (error 404 "NoSuchKey"))

      (and (= "HEAD" method) key)
      {:status (if (contains? (objects state bucket) key) 200 404)}

      (and (= "PUT" method) key)
      (let [{:keys [puts fail-puts-after conditional? fail-put? put-ms]}
            (swap! state (fn [m]
                           (let [m (-> m (update :puts inc) (update :in-flight inc))]
                             (assoc m :peak (max (long (:peak m)) (long (:in-flight m)))))))]
        (try
          (when (pos? (long put-ms)) (Thread/sleep (long put-ms)))
          (cond
            (or (and fail-puts-after (< (long fail-puts-after) (long puts)))
                (and fail-put? (fail-put? key)))
            (error 500 "InternalError")
            (and (get headers "if-none-match") (not conditional?)) (error 501 "NotImplemented")
            (and (= "*" (get headers "if-none-match")) (contains? (objects state bucket) key))
            (error 412 "PreconditionFailed")
            :else (do (swap! state assoc-in [:buckets bucket key] (or body-bytes (byte-array 0)))
                      {:status 200}))
          (finally (swap! state update :in-flight dec))))

      :else (error 400 "InvalidRequest"))))

(defn with-s3
  "Calls (f {:state :url :requests}) with a fake S3 server on a loopback
   port, stopping it after."
  ([f] (with-s3 (new-state) f))
  ([state f]
   (fake-server/with-server
     (fn [req] (handler state req))
     (fn [server] (f {:state state :url (:url server) :requests #(fake-server/requests server)})))))

(defn env
  "An environment function for a fake server at `url`, credentials in
   the environment, merged with `extra`."
  [url & [extra]]
  (let [m (merge {"KAJERO_S3_ENDPOINT" url
                  "KAJERO_S3_REGION" "us-east-1"
                  "AWS_ACCESS_KEY_ID" (access-key-id)
                  "AWS_SECRET_ACCESS_KEY" (secret)
                  "HOME" "/nonexistent"}
                 extra)]
    (fn [k] (get m k))))

(defn utf-8-bytes
  "The UTF-8 bytes of `s`."
  [s]
  (utf-8 s))

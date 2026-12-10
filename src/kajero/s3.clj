;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.s3
  "S3-compatible object storage as kajero.blob/Blobs, so kajero.blob-store
   keeps a notebook's flat-file layout in a bucket: AWS S3, Hetzner Object
   Storage, Cloudflare R2, MinIO and anything else that speaks the S3 API
   with Signature Version 4.

   A location is written s3://<bucket>/<prefix>; every key of the layout
   is the object <prefix>/<key>. The environment configures the rest:

     KAJERO_S3_ENDPOINT    the service's base URL, such as
                           https://fsn1.your-objectstorage.com or
                           https://<account>.r2.cloudflarestorage.com;
                           else AWS_ENDPOINT_URL_S3, else AWS_ENDPOINT_URL,
                           else https://s3.<region>.amazonaws.com
     KAJERO_S3_REGION      the signing region (fsn1, auto, eu-central-1);
                           else AWS_REGION, AWS_DEFAULT_REGION, else the
                           profile's region in the AWS config file
     KAJERO_S3_PATH_STYLE  true for https://<endpoint>/<bucket>/<key>,
                           false for https://<bucket>.<endpoint>/<key>;
                           by default true with an endpoint named above,
                           false for AWS
     KAJERO_S3_SSE         server-side encryption asked of the service on
                           every upload: AES256, aws:kms or aws:kms:dsse
     KAJERO_S3_SSE_KMS_KEY_ID
                           the KMS key of aws:kms and aws:kms:dsse
     KAJERO_S3_PARALLELISM how many objects a listing reads at once (8)
     KAJERO_S3_UPLOAD_PARALLELISM
                           how many records a sync to the bucket uploads
                           at once, each with its signature first (8)

   Credentials come from the environment or the shared credentials file,
   never from the command line (see kajero.s3.credentials).

   Every request goes through briko.http: https only, except plain http
   to an endpoint written as a loopback address (127.0.0.1, ::1,
   localhost) for a local test server; no redirects; a bounded deadline
   and body. A refusal or an error names the method, the bucket and the
   key, and the S3 error code, never a header, so neither the signature
   nor the session token reaches a log.

   Listings are parsed by a bounded scan for the few elements
   ListObjectsV2 answers with, never by an XML parser, so no document type
   or entity in an answer is ever resolved; keys are asked for URL-encoded
   (encoding-type=url) and decoded after."
  (:require [briko.http :as http]
            [briko.net :as net]
            [clojure.string :as str]
            [kajero.blob :as blob]
            [kajero.s3.credentials :as creds]
            [kajero.s3.sigv4 :as sigv4])
  (:import (java.net URI URLDecoder)
           (java.nio.charset StandardCharsets)
           (java.time Instant)))

(set! *warn-on-reflection* true)

(def scheme "s3://")

(defn location?
  "Whether `s` names an S3 location, s3://bucket/prefix."
  [s]
  (and (string? s) (str/starts-with? s scheme)))

(defn- refuse!
  ([message] (refuse! message {}))
  ([message data] (throw (ex-info message (assoc data :reason :kajero/s3)))))

(def ^:private bucket-name #"[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]")

(defn parse-location
  "{:bucket :prefix} of the location `s`: s3://bucket or s3://bucket/a/b.
   The prefix ends in / unless it is empty, and every segment of it is a
   plain name (kajero.blob/safe-key?). Refused for a bucket name S3 does
   not allow, user info, a port, a query or a fragment."
  [s]
  (when-not (location? s) (refuse! (str "not an S3 location: " s)))
  (let [rest* (subs s (count scheme))
        [b p] (str/split rest* #"/" 2)
        p (str/replace (str p) #"/+$" "")]
    (when (re-find #"[@:?#]" rest*)
      (refuse! "an S3 location is s3://<bucket>/<prefix>, without credentials, port, query or fragment"))
    (when-not (re-matches bucket-name (str b))
      (refuse! (str "not a valid bucket name: " b)))
    (when (and (seq p) (not (blob/safe-key? p)))
      (refuse! (str "the prefix of " s " is not a plain relative path")))
    {:bucket b :prefix (if (seq p) (str p "/") "")}))

(defn- truthy
  [v default]
  (case (some-> v str/trim str/lower-case)
    ("true" "1" "yes") true
    ("false" "0" "no") false
    nil default
    (refuse! (str "not a boolean: " v))))

(defn parse-endpoint
  "{:scheme :host :authority} of the endpoint URL `s`: https, or http to a
   loopback address; no user info, path, query or fragment. :authority is
   the host with the port only when it is not the scheme's default - what
   the HTTP client sends as Host, and so what is signed."
  [s]
  (let [^URI u (try (URI. (str/replace (str s) #"/+$" ""))
                    (catch Exception _ (refuse! "the S3 endpoint is not a URL")))
        sch (some-> (.getScheme u) str/lower-case)
        host (.getHost u)
        port (.getPort u)]
    (when-not (and (#{"http" "https"} sch) (seq host))
      (refuse! "the S3 endpoint must be an http or https URL with a host"))
    (when (.getRawUserInfo u) (refuse! "the S3 endpoint carries user info; credentials come from the environment"))
    (when (or (seq (.getRawPath u)) (.getRawQuery u) (.getRawFragment u))
      (refuse! "the S3 endpoint is a base URL without path, query or fragment"))
    (when (and (= "http" sch) (not (net/loopback-host? host)))
      (refuse! (str "the S3 endpoint must use https; plain http is allowed only to a loopback address, not " host)))
    {:scheme sch
     :host host
     :authority (if (or (neg? port) (and (= "https" sch) (= 443 port)) (and (= "http" sch) (= 80 port)))
                  host
                  (str host ":" port))}))

(def ^:private sse-modes #{"AES256" "aws:kms" "aws:kms:dsse"})

(def default-upload-parallelism
  "How many records a sync to a bucket uploads at once unless
   KAJERO_S3_UPLOAD_PARALLELISM says otherwise."
  8)

(defn config
  "The S3 configuration of the environment `getenv` for the location
   `location` - see the namespace doc. Options for tests: :transport (a
   briko.http Transport), :now (a function returning the Instant to sign
   at), :sleep (a function of milliseconds, between retries)."
  ([getenv location] (config getenv location nil))
  ([getenv location {:keys [transport now sleep]}]
   (let [{:keys [bucket prefix]} (parse-location location)
         region (or (not-empty (getenv "KAJERO_S3_REGION"))
                    (not-empty (getenv "AWS_REGION"))
                    (not-empty (getenv "AWS_DEFAULT_REGION"))
                    (creds/profile-region getenv)
                    (refuse! "no S3 region: set KAJERO_S3_REGION (fsn1 for Hetzner, auto for R2, us-east-1 for MinIO)"))
         _ (when-not (re-matches #"[a-z0-9-]{1,32}" region) (refuse! (str "not a region: " region)))
         named (or (not-empty (getenv "KAJERO_S3_ENDPOINT"))
                   (not-empty (getenv "AWS_ENDPOINT_URL_S3"))
                   (not-empty (getenv "AWS_ENDPOINT_URL")))
         endpoint (parse-endpoint (or named (str "https://s3." region ".amazonaws.com")))
         path-style? (truthy (getenv "KAJERO_S3_PATH_STYLE") (boolean named))
         sse (not-empty (getenv "KAJERO_S3_SSE"))
         kms (not-empty (getenv "KAJERO_S3_SSE_KMS_KEY_ID"))
         par (some->> (getenv "KAJERO_S3_PARALLELISM") (re-matches #"[1-9][0-9]?") parse-long)
         uploads (if-let [v (not-empty (getenv "KAJERO_S3_UPLOAD_PARALLELISM"))]
                   (or (some->> v (re-matches #"[1-9]|[1-5][0-9]|6[0-4]") parse-long)
                       (refuse! "KAJERO_S3_UPLOAD_PARALLELISM must be a whole number from 1 to 64"))
                   default-upload-parallelism)]
     (when (and sse (not (sse-modes sse)))
       (refuse! (str "KAJERO_S3_SSE must be one of " (str/join ", " (sort sse-modes)))))
     (when (and kms (not (#{"aws:kms" "aws:kms:dsse"} sse)))
       (refuse! "KAJERO_S3_SSE_KMS_KEY_ID needs KAJERO_S3_SSE=aws:kms or aws:kms:dsse"))
     (when (and (not path-style?) (str/includes? bucket ".") (= "https" (:scheme endpoint)))
       (refuse! "a bucket name with a dot does not match the endpoint's certificate in virtual-hosted style; set KAJERO_S3_PATH_STYLE=true"))
     {:bucket bucket
      :prefix prefix
      :region region
      :endpoint endpoint
      :path-style? path-style?
      :sse (cond-> {}
             sse (assoc "x-amz-server-side-encryption" sse)
             kms (assoc "x-amz-server-side-encryption-aws-kms-key-id" kms))
      :parallelism par
      :upload-parallelism uploads
      :credentials (creds/resolve-credentials getenv)
      :transport transport
      :now (or now #(Instant/now))
      :sleep (or sleep #(Thread/sleep (long %)))})))

(defn- target
  "[url host canonical-path] of the object `key` (nil for the bucket
   itself) under the configuration `cfg`."
  [{:keys [bucket path-style?] {:keys [scheme authority]} :endpoint} key]
  (let [k (when key (sigv4/uri-encode key true))
        host (if path-style? authority (str bucket "." authority))
        path (if path-style?
               (str "/" bucket (when k (str "/" k)))
               (str "/" k))]
    [(str scheme "://" host path) host path]))

(def ^:private retry-statuses #{429 500 502 503 504})

(def ^:private retry-refusals
  #{::http/connect-failed ::http/connect-timeout ::http/timeout ::http/failed ::http/idle-timeout})

(def ^:private attempts 3)

(defn- error-code
  "The <Code> of an S3 error body, when it is a short token."
  [body]
  (let [^bytes bs (if (bytes? body) body (byte-array 0))]
    (some->> (String. bs StandardCharsets/UTF_8)
             (re-find #"<Code>([A-Za-z0-9.]{1,64})</Code>")
             second)))

(defn- describe-object
  [{:keys [bucket]} key]
  (str scheme bucket "/" key))

(defn- send!
  "Sends one signed request and returns briko.http's answer, retrying a
   transient failure (5xx, 429, a failed or timed-out connection) up to
   `attempts` times, each signed afresh."
  [{:keys [credentials region transport now sleep] :as cfg} method key {:keys [query headers body]}]
  (let [[url host path] (target cfg key)
        q (sigv4/canonical-query query)
        url (if (seq q) (str url "?" q) url)]
    (loop [attempt 1]
      (let [signed (sigv4/sign {:method (str/upper-case (name method)) :host host :path path :query q
                                :headers headers :payload body}
                               (creds/for-signing credentials) region ^Instant (now))
            result (try
                     (http/request method url (cond-> {:headers signed :timeout-ms 120000 :max-bytes (* 64 1024 1024)}
                                                body (assoc :body body)
                                                transport (assoc :transport transport)))
                     (catch clojure.lang.ExceptionInfo e
                       (if (and (retry-refusals (:type (ex-data e))) (< attempt (long attempts)))
                         ::retry
                         (refuse! (str "S3 request " (str/upper-case (name method)) " " (describe-object cfg key)
                                       " failed: " (ex-message e))
                                  {:type (:type (ex-data e))}))))]
        (if (or (= ::retry result)
                (and (retry-statuses (:status result)) (< attempt (long attempts))))
          (do (sleep (* 250 attempt attempt)) (recur (inc attempt)))
          result)))))

(defn- fail!
  [cfg method key {:keys [status body]}]
  (refuse! (str "S3 answered " status (some->> (error-code body) (str " ")) " to "
                (str/upper-case (name method)) " " (describe-object cfg key))
           {:status status :code (error-code body)}))

(defn- unescape
  "The XML character data `s` with its five predefined entities and
   numeric character references replaced."
  [s]
  (str/replace s #"&(amp|lt|gt|quot|apos|#[0-9]{1,7}|#x[0-9a-fA-F]{1,6});"
               (fn [[_ e]]
                 (case e
                   "amp" "&" "lt" "<" "gt" ">" "quot" "\"" "apos" "'"
                   (let [cp (if (str/starts-with? e "#x") (Integer/parseInt (subs e 2) 16) (Integer/parseInt (subs e 1)))]
                     (if (Character/isValidCodePoint (int cp)) (String. (Character/toChars (int cp))) ""))))))

(defn parse-listing
  "{:keys [...] :next token-or-nil} of one ListObjectsV2 answer `text`
   asked with encoding-type=url."
  [text]
  (let [text (str text)
        ks (keep (fn [chunk]
                   (when-let [[_ k] (re-find #"<Key>([^<]*)</Key>" chunk)]
                     (URLDecoder/decode ^String (unescape k) StandardCharsets/UTF_8)))
                 (rest (str/split text #"<Contents>")))
        truncated? (= "true" (some-> (re-find #"<IsTruncated>([a-z]+)</IsTruncated>" text) second))
        token (some-> (re-find #"<NextContinuationToken>([^<]*)</NextContinuationToken>" text) second unescape)]
    {:keys (vec ks)
     :next (when (and truncated? (seq token)) token)}))

(def ^:private max-pages
  "The most listing pages one listing reads: a million keys and more."
  100000)

(defn list-keys
  "Every key under `prefix` (relative to the bucket) in the bucket of
   `cfg`, sorted."
  [cfg prefix]
  (loop [token nil acc (transient []) page 0]
    (when (<= (long max-pages) page) (refuse! "an S3 listing ran past its page limit"))
    (let [query (cond-> {"list-type" "2" "prefix" prefix "encoding-type" "url"}
                  token (assoc "continuation-token" token))
          resp (send! cfg :get nil {:query query})]
      (when-not (http/ok? resp) (fail! cfg :get (str prefix "?list") resp))
      (let [{:keys [keys next]} (parse-listing (String. ^bytes (:body resp) StandardCharsets/UTF_8))
            acc (reduce conj! acc keys)]
        (if next
          (recur next acc (inc page))
          (vec (sort (persistent! acc))))))))

(defn- get-object
  [cfg key]
  (let [resp (send! cfg :get key {})]
    (case (long (:status resp))
      200 (:body resp)
      404 nil
      (fail! cfg :get key resp))))

(defn- head-object
  [cfg key]
  (let [resp (send! cfg :head key {})]
    (case (long (:status resp))
      200 true
      404 false
      (fail! cfg :head key resp))))

(defn- not-implemented?
  [{:keys [status body]}]
  (or (= 501 status) (= "NotImplemented" (error-code body))))

(defn- put-object
  "Uploads `bytes` as `key`, with If-None-Match: * when `if-absent?`. A
   service that does not implement the condition (501 NotImplemented) is
   asked with a HEAD first instead; that leaves a window in which two
   writers both upload, which is harmless since a key names its content."
  [{:keys [sse] :as cfg} key ^bytes bytes if-absent?]
  (let [put (fn [conditional?]
              (send! cfg :put key {:body bytes
                                   :headers (cond-> sse conditional? (assoc "if-none-match" "*"))}))
        resp (put if-absent?)]
    (cond
      (http/ok? resp) :written
      (and if-absent? (= 412 (:status resp))) :exists
      (and if-absent? (not-implemented? resp))
      (if (head-object cfg key)
        :exists
        (let [r (put false)] (if (http/ok? r) :written (fail! cfg :put key r))))
      :else (fail! cfg :put key resp))))

(defrecord Bucket [cfg base]
  blob/Blobs
  (keys-under [_ prefix]
    (into [] (keep #(when (str/starts-with? % base) (subs % (count base))))
          (list-keys cfg (str base prefix))))
  (fetch [_ key] (get-object cfg (str base key)))
  (present? [_ key] (head-object cfg (str base key)))
  (put-blob! [_ key bytes if-absent?] (put-object cfg (str base key) bytes if-absent?))
  (describe [_] (str scheme (:bucket cfg) "/" base)))

(defn bucket
  "The blobs under `sub` (\"\" or a prefix ending in /) below the location
   of the configuration `cfg`."
  ([cfg] (bucket cfg ""))
  ([cfg sub] (->Bucket cfg (str (:prefix cfg) sub))))

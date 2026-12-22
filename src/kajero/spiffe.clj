;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.spiffe
  "JWT-SVIDs on /mcp: a workload presents the SVID its SPIFFE agent gave
   it, and kajero admits it as the actor the principal map names for its
   SPIFFE ID, signing with that actor's key.

   Three settings come together, or none of them:
     - KAJERO_SPIFFE_BUNDLE, the pinned SPIFFE bundle of the trust domain
       (JSON, as `spire-server bundle show -format spiffe` prints it),
       written by `kajero spiffe pin`; only its jwt-svid keys are read;
     - KAJERO_SPIFFE_PRINCIPALS, the principal map:

         {:kajero/principals 1
          :trust-domain \"metio.business\"
          :principals [{:spiffe-id \"spiffe://metio.business/agent/x\"
                        :actor \"x\" :key \"/var/db/kajero/keys/x\"
                        :svid-only true}]}

     - KAJERO_SPIFFE_AUDIENCE, the one `aud` an SVID must carry: this
       notebook's MCP URL.

   Both files belong to the service user and nobody else may reach them;
   they are read again whenever their file status changes, never fetched.
   The bundle holds public keys only, so notebooks of one trust domain may
   share it; each keeps its own audience and principal map.

   An SVID is checked cheapest first, and everything before the signature
   is a check of public facts: its shape, header, audience, times, issuer
   and the grammar of its subject. Only after the signature verifies is
   the subject looked up in the principal map, so the time taken tells
   nobody which SPIFFE IDs are mapped, and only then may the SPIFFE ID
   appear in a log. A principal's key must be granted to its actor by the
   notebook's actors file, exactly as a token record's is."
  (:require [briko.digest :as digest]
            [briko.fs :as bfs]
            [briko.json :as json]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [kajero.jwt :as jwt]
            [kajero.tokens :as tokens]
            [kajero.verify :as verify]
            [malli.core :as m]
            [malli.error :as me])
  (:import (java.net URI URISyntaxException)
           (java.nio.file Files LinkOption Path)))

(set! *warn-on-reflection* true)

(def max-bundle-bytes
  "The largest bundle read."
  (* 1024 1024))

(def max-svid-chars
  "The longest SVID read; SPIRE's are well under a kilobyte."
  8192)

(def skew-seconds
  "How far the clocks of SPIRE and kajero may disagree."
  60)

(def max-lifetime-seconds
  "The longest an SVID may be valid, from iat to exp."
  900)

(def max-spiffe-id-bytes
  "The longest SPIFFE ID, as the SPIFFE ID specification bounds it."
  2048)

(defn- refuse!
  [reason message & [data]]
  (throw (ex-info message (assoc data :reason reason))))

(defn- path-of ^Path [p] (.toPath (java.io.File. (str p))))

(defn- owner-only!
  "Refuses the file `path`, described as `what`, unless it exists, is no
   link, belongs to this user, nobody else may reach it, and its directory
   is one only this user may write."
  [what path]
  (when (str/blank? (str path))
    (refuse! :spiffe/no-file (str "no " what " is named")))
  (when-not (Files/exists (path-of path) (make-array LinkOption 0))
    (refuse! :spiffe/no-file (str what " " path " does not exist") {:path (str path)}))
  (when-let [dir (.getParent (.toAbsolutePath (path-of path)))]
    (when-let [problem (bfs/ownership-problem (str dir) {:type :directory})]
      (refuse! :spiffe/insecure-file
               (str "the directory of " what " " path " cannot be trusted: " (name problem))
               {:path (str path) :problem problem})))
  (when-let [problem (bfs/ownership-problem (str path) {:type :file})]
    (refuse! :spiffe/insecure-file (str what " " path " cannot be trusted: " (name problem))
             {:path (str path) :problem problem}))
  (let [perms (bfs/permissions (str path))]
    (when (and perms (not (str/ends-with? perms "------")))
      (refuse! :spiffe/insecure-file
               (str what " " path " is " perms "; it must be accessible to its owner only")
               {:path (str path) :permissions perms}))))

;; ------------------------------------------------------------ the bundle

(def ^:private curve-alg {"P-256" "ES256" "P-384" "ES384"})

(defn- bad-bundle! [message] (refuse! :spiffe/bad-bundle (str "SPIFFE bundle: " message)))

(defn- svid-key
  "The key of the jwt-svid JWK `jwk`, or a refusal naming its kid."
  [jwk]
  (let [kid (get jwk "kid")
        crv (get jwk "crv")
        alg (get jwk "alg")
        ops (get jwk "key_ops")
        about (str "the jwt-svid key " (pr-str kid))]
    (when-not (and (string? kid) (seq kid))
      (bad-bundle! "a jwt-svid key has no kid"))
    (when-not (and (= "EC" (get jwk "kty")) (contains? curve-alg crv))
      (bad-bundle! (str about " is not an EC key on P-256 or P-384")))
    (when-not (or (nil? alg) (= alg (curve-alg crv)))
      (bad-bundle! (str about " names alg " (pr-str alg) ", not its curve's " (curve-alg crv))))
    (when-not (or (nil? ops) (and (sequential? ops) (some #{"verify"} ops)))
      (bad-bundle! (str about " does not name verify among its key_ops")))
    {:kid kid :kty "EC" :crv crv :alg (curve-alg crv)
     :key (try (jwt/public-key jwk)
               (catch Exception e (bad-bundle! (str about " does not parse: " (ex-message e)))))
     :id [kid "EC" crv (get jwk "x") (get jwk "y")]}))

(defn parse-bundle
  "The SPIFFE bundle of the bytes `bs`: {:sequence :keys :digest}, :keys
   its jwt-svid keys as kajero.jwt/key-for takes them. Keys of any other
   use are ignored; a jwt-svid key that is not a well-formed EC key on
   P-256 or P-384 with a kid of its own refuses the whole bundle."
  [^bytes bs]
  (when (> (alength bs) (long max-bundle-bytes))
    (bad-bundle! (str "more than " max-bundle-bytes " bytes")))
  (let [v (try (json/parse-bytes bs {:max-bytes max-bundle-bytes :max-depth 16})
               (catch clojure.lang.ExceptionInfo e (bad-bundle! (str "not strict JSON: " (ex-message e)))))]
    (when-not (and (map? v) (sequential? (get v "keys")))
      (bad-bundle! "not an object with a keys array"))
    (let [sequence (get v "spiffe_sequence")]
      (when-not (and (int? sequence) (<= 0 (long sequence)))
        (bad-bundle! "spiffe_sequence is not an integer of at least 0"))
      (let [svid-keys (mapv svid-key (filter #(and (map? %) (= "jwt-svid" (get % "use"))) (get v "keys")))
            kids (map :kid svid-keys)]
        (when (empty? svid-keys)
          (bad-bundle! "no jwt-svid key"))
        (when-not (= (count kids) (count (set kids)))
          (bad-bundle! "a kid is named twice"))
        {:sequence (long sequence) :keys svid-keys :digest (str "sha256:" (digest/sha256-hex bs))}))))

(defn read-bundle
  "The bundle file at `path`, checked owner-only and parsed."
  [path]
  (owner-only! "SPIFFE bundle" path)
  (parse-bundle (Files/readAllBytes (path-of path))))

;; ------------------------------------------------------------ the principal map

(def trust-domain-pattern #"^[a-z0-9._-]+$")

(defn spiffe-id?
  "Whether `s` is a SPIFFE ID of the trust domain `td`: spiffe://<td>
   and one or more path segments of [A-Za-z0-9._-], none empty, . or ..,
   at most 2048 bytes in all."
  [td s]
  (boolean
   (and (string? s) (string? td)
        (<= (count s) (long max-spiffe-id-bytes))
        (str/starts-with? s (str "spiffe://" td "/"))
        (let [segments (str/split (subs s (count (str "spiffe://" td))) #"/" -1)]
          (and (= "" (first segments))
               (seq (rest segments))
               (every? #(and (re-matches #"[A-Za-z0-9._-]+" %) (not (#{"." ".."} %))) (rest segments)))))))

(def ^:private principal-schema
  [:map {:closed true}
   [:spiffe-id [:string {:min 1 :max max-spiffe-id-bytes}]]
   [:actor [:and :string [:re #"^\S+$"]]]
   [:key [:and :string [:fn {:error/message "a non-blank path"} (complement str/blank?)]]]
   [:svid-only {:optional true} :boolean]])

(def ^:private principals-schema
  [:map {:closed true}
   [:kajero/principals [:= 1]]
   [:trust-domain [:re trust-domain-pattern]]
   [:principals [:vector principal-schema]]])

(defn parse-principals
  "The principal map of the EDN text `text`, read from `path`: closed
   schema, every SPIFFE ID in the trust domain, SPIFFE IDs and actors
   each named once."
  [path text]
  (let [bad! #(refuse! :spiffe/bad-principals (str "principal map " path " " %) {:path (str path)})
        v (try (edn/read-string {:readers {} :default (fn [tag _] (throw (ex-info (str "unknown tag " tag) {})))} text)
               (catch Exception e (bad! (str "is not readable EDN: " (ex-message e)))))]
    (when-let [errors (some-> (m/explain principals-schema v) me/humanize)]
      (bad! (str "does not fit its schema: " (pr-str errors))))
    (let [td (:trust-domain v)
          ps (:principals v)]
      (doseq [{:keys [spiffe-id]} ps]
        (when-not (spiffe-id? td spiffe-id)
          (bad! (str "names " (pr-str spiffe-id) ", which is no SPIFFE ID of spiffe://" td))))
      (doseq [k [:spiffe-id :actor]]
        (let [vs (map k ps)]
          (when-not (= (count vs) (count (set vs)))
            (bad! (str "names a" (when (= k :actor) "n") " " (name k) " twice")))))
      (assoc v :by-id (into {} (map (juxt :spiffe-id identity)) ps)))))

(defn read-principals
  "The principal map file at `path`, checked owner-only and parsed."
  [path]
  (owner-only! "principal map" path)
  (parse-principals path (String. (Files/readAllBytes (path-of path)) "UTF-8")))

;; ------------------------------------------------------------ sources

(defn source
  "The file at `path` as the server reads it with `read-fn`: re-read
   whenever its file status changes."
  [path read-fn]
  {:path (str path) :read read-fn :cache (atom nil)})

(defn current
  "What the source `src` holds as its file is now, keeping the last good
   read in the source; a file that cannot be read throws its refusal."
  [{:keys [path cache] read-fn :read}]
  (let [status (verify/file-status (path-of path))
        cur @cache]
    (if (and cur (some? status) (= status (:status cur)))
      (:value cur)
      (let [v (read-fn path)]
        (reset! cache {:status status :value v})
        v))))

(defn- last-good
  "What the source `src` last read successfully, or nil."
  [src]
  (:value @(:cache src)))

;; ------------------------------------------------------------ the SVID check

(defn- no! [reason] (throw (ex-info "svid refused" {::refused reason})))

(defn- check-claims!
  [{:strs [aud exp iat nbf iss sub]} {:keys [audience td now]}]
  (let [aud (if (and (sequential? aud) (= 1 (count aud))) (first aud) aud)
        now (long now)
        skew (long skew-seconds)]
    (when-not (jwt/same-text? aud audience) (no! :svid-audience))
    (when-not (and (int? exp) (int? iat)) (no! :svid-time))
    (let [exp (long exp) iat (long iat)]
      (when-not (and (<= iat (+ now skew)) (< now (+ exp skew)) (< iat exp)
                     (<= (- exp iat) (long max-lifetime-seconds)))
        (no! :svid-time))
      (when (some? nbf)
        (when-not (and (int? nbf) (<= (long nbf) (+ now skew))) (no! :svid-time)))
      (when-not (or (nil? iss) (= iss (str "spiffe://" td))) (no! :svid-issuer))
      (when-not (spiffe-id? td sub) (no! :svid-subject))
      {:spiffe-id sub :iat iat :exp exp})))

(defn check-svid
  "What the SVID `token` proves under `{:bundle :principals :audience
   :now}` (a parsed bundle and principal map, the audience and a function
   answering epoch seconds): {:principal <entry> :spiffe-id :iat :exp},
   or {:refused <reason>}, with :spiffe-id only once the signature has
   verified."
  [token {:keys [bundle principals audience now]}]
  (try
    (when-not (and (string? token) (<= (count token) (long max-svid-chars)) (tokens/jws? token))
      (no! :svid-malformed))
    (let [{:keys [header claims signing-input signature]}
          (try (jwt/decode token) (catch clojure.lang.ExceptionInfo _ (no! :svid-malformed)))
          alg (get header "alg")
          kid (get header "kid")]
      (when-not (#{"ES256" "ES384"} alg) (no! :svid-refused))
      (when (contains? header "crit") (no! :svid-refused))
      (when-not (contains? #{nil "JWT" "JOSE"} (get header "typ")) (no! :svid-refused))
      (when (nil? kid) (no! :svid-unknown-key))
      (when-not (string? kid) (no! :svid-malformed))
      (let [proved (check-claims! claims {:audience audience :td (:trust-domain principals) :now (now)})
            k (or (jwt/key-for (:keys bundle) alg kid) (no! :svid-unknown-key))]
        (when-not (jwt/verify-signature alg (:key k) signing-input signature)
          (no! :svid-bad-signature))
        (if-let [p (get (:by-id principals) (:spiffe-id proved))]
          (assoc proved :principal p)
          {:refused :svid-unmapped :spiffe-id (:spiffe-id proved)})))
    (catch clojure.lang.ExceptionInfo e
      (if-let [reason (::refused (ex-data e))]
        {:refused reason}
        (throw e)))))

(defn authenticator-options
  "The :svid and :svid-only? options of kajero.tokens/authenticator for
   the settings `cfg` (from `settings`) and the notebook's verifier.
   An SVID is refused :bundle-unreadable while either file cannot be
   read; svid-only keeps the last principal map that read, so a broken
   map never lets a token back in."
  [{:keys [bundle principals audience]} verifier & [{:keys [now check]
                                                     :or {now #(quot (System/currentTimeMillis) 1000)
                                                          check (tokens/key-checker)}}]]
  {:svid (fn [token]
           (let [[b p failure] (try [(current bundle) (current principals) nil]
                                    (catch clojure.lang.ExceptionInfo e [nil nil (ex-message e)]))]
             (if failure
               {:refused :bundle-unreadable :message failure}
               (let [{:keys [principal refused] :as r} (check-svid token {:bundle b :principals p :audience audience :now now})]
                 (cond
                   refused r
                   (check (verify/registry verifier) (:actor principal) (:key principal))
                   {:writer {:actor (:actor principal) :key (:key principal)} :id :svid :auth :svid
                    :svid (select-keys r [:spiffe-id :iat :exp])}
                   :else {:refused :key-not-granted :actor (:actor principal) :spiffe-id (:spiffe-id r)})))))
   :svid-only? (fn [actor]
                 (let [p (or (try (current principals) (catch clojure.lang.ExceptionInfo _ nil))
                             (last-good principals))]
                   (boolean (some #(and (= actor (:actor %)) (:svid-only %)) (:principals p)))))})

;; ------------------------------------------------------------ settings

(defn canonical-audience
  "The canonical form of the URL `s`: scheme and host lower-case, no
   default port, no trailing slash; nil when it is no absolute https URL
   (http only on a loopback host) without userinfo, query or fragment."
  [s]
  (when-let [^URI u (try (URI. s) (catch URISyntaxException _ nil))]
    (let [scheme (some-> (.getScheme u) str/lower-case)
          host (some-> (.getHost u) str/lower-case)
          port (.getPort u)
          path (str/replace (str (.getRawPath u)) #"/+$" "")]
      (when (and (#{"https" "http"} scheme) host
                 (or (= "https" scheme) (#{"127.0.0.1" "localhost" "[::1]"} host))
                 (nil? (.getRawUserInfo u)) (nil? (.getRawQuery u)) (nil? (.getRawFragment u)))
        (str scheme "://" host
             (when-not (or (= -1 port) (and (= 443 port) (= "https" scheme)) (and (= 80 port) (= "http" scheme)))
               (str ":" port))
             path)))))

(defn- check-audience!
  [audience nb-name]
  (let [c (canonical-audience audience)
        suffix (if nb-name (str "/n/" nb-name "/mcp") "/mcp")]
    (when-not c
      (refuse! :spiffe/bad-audience
               (str "KAJERO_SPIFFE_AUDIENCE " (pr-str audience) " is no https URL (http only on 127.0.0.1,"
                    " localhost or [::1]) without userinfo, query or fragment")))
    (when-not (= c audience)
      (refuse! :spiffe/bad-audience (str "KAJERO_SPIFFE_AUDIENCE must be written as " c)))
    (when-not (str/ends-with? (.getRawPath (URI. c)) suffix)
      (refuse! :spiffe/bad-audience (str "KAJERO_SPIFFE_AUDIENCE " c " must end in " suffix)))
    c))

(defn settings
  "The SVID settings of the environment `env` (a function of a
   variable's name) for the notebook `nb-name` (nil on a server of one
   notebook): nil when none of the three variables is set, else {:bundle
   :principals :audience}, the two files read once here so a missing,
   insecure or malformed one fails the start."
  [env nb-name]
  (let [vars ["KAJERO_SPIFFE_BUNDLE" "KAJERO_SPIFFE_PRINCIPALS" "KAJERO_SPIFFE_AUDIENCE"]
        given (filter env vars)]
    (when (seq given)
      (when-not (= (count given) (count vars))
        (refuse! :spiffe/incomplete
                 (str "SVIDs need KAJERO_SPIFFE_BUNDLE, KAJERO_SPIFFE_PRINCIPALS and KAJERO_SPIFFE_AUDIENCE together;"
                      " missing " (str/join ", " (remove env vars)))))
      (let [bundle (source (env "KAJERO_SPIFFE_BUNDLE") read-bundle)
            principals (source (env "KAJERO_SPIFFE_PRINCIPALS") read-principals)]
        (current bundle)
        (current principals)
        {:bundle bundle :principals principals
         :audience (check-audience! (env "KAJERO_SPIFFE_AUDIENCE") nb-name)}))))

(defn ready?
  "Whether both files of `cfg` read now; throws the refusal otherwise."
  [{:keys [bundle principals]}]
  (current bundle)
  (current principals)
  true)

;; ------------------------------------------------------------ kajero spiffe pin

(defn pin!
  "Replaces the bundle file `path` with the bundle of the bytes `bs`,
   under an exclusive lock: {:bundle :outcome :sequence :previous :kids
   :digest}. A first pin writes whatever sequence it is given and a
   higher sequence replaces the file (:pinned); an equal sequence with
   the same jwt-svid keys writes nothing (:unchanged), with other keys it
   is refused; a lower one is refused unless `rollback?` (:rolled-back).
   A current file that cannot be read is refused, never overwritten."
  [path ^bytes bs {:keys [rollback?]}]
  (when (str/blank? (str path))
    (refuse! :spiffe/no-file "KAJERO_SPIFFE_BUNDLE must name the bundle file to pin"))
  (let [given (parse-bundle bs)
        dir (or (.getParent (.toAbsolutePath (path-of path)))
                (refuse! :spiffe/no-file (str "SPIFFE bundle " path " has no directory")))]
    (when-let [problem (bfs/ownership-problem (str dir) {:type :directory})]
      (refuse! :spiffe/insecure-file
               (str "the directory of SPIFFE bundle " path " cannot be trusted: " (name problem))))
    (tokens/with-lock path
      (fn []
        (let [cur (when (Files/exists (path-of path) (make-array LinkOption 0))
                    (try (read-bundle path)
                         (catch clojure.lang.ExceptionInfo e
                           (refuse! :spiffe/broken-current
                                    (str "the pinned bundle cannot be read (" (ex-message e) "); remove " path
                                         " to pin afresh")))))
              n (:sequence given)
              p (:sequence cur)
              outcome (cond
                        (or (nil? cur) (> n p)) :pinned
                        (= n p) (if (= (set (map :id (:keys given))) (set (map :id (:keys cur))))
                                  :unchanged
                                  (refuse! :spiffe/sequence-conflict
                                           (str "the pinned bundle has sequence " p " with other keys; two bundles"
                                                " under one sequence were not both written by SPIRE")))
                        rollback? :rolled-back
                        :else (refuse! :spiffe/rollback
                                       (str "sequence " n " is lower than the pinned " p
                                            "; --rollback replaces it, for a SPIRE server restored from a backup")))]
          (when-not (= :unchanged outcome)
            (bfs/atomic-write! (str path) bs {:private? true}))
          (cond-> {:bundle (str path) :outcome outcome :sequence n
                   :kids (mapv :kid (:keys given)) :digest (:digest given)}
            cur (assoc :previous p)))))))

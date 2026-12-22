;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.tokens
  "Per-agent bearer tokens for MCP over HTTP: each agent presents its own
   token, which maps to exactly one actor and that actor's signing key,
   and is revoked without touching any other agent.

   The token store is one EDN file that KAJERO_MCP_TOKENS names, outside
   the notebook and outside anything that replicates it, readable and
   writable by the service user only:

     {:kajero/token-store 1
      :tokens [{:id \"3f9a0c1b2d4e\" :actor \"claude-ci\"
                :key \"/home/kajero/.config/kajero/keys/claude-ci\"
                :digest \"sha256:<hex>\" :issued \"2026-12-06T03:00:00Z\"
                :note \"optional\"
                :revoked \"2026-12-07T09:00:00Z\" :revoked-reason \"optional\"}]}

   It holds the SHA-256 of each token, never the token. A token is
   `kajero_<id>_<secret>`: the id is public and names the record, the
   secret is 32 bytes from SecureRandom, so a digest without a key is
   enough: nobody can search a 256-bit space for a preimage, and a slow
   hash would only make every request slower. The `kajero_` prefix lets
   a scanner recognise a leaked token.

   A presented token is digested and compared with the digest of every
   live record through briko.digest/constant-time=, without stopping at a
   match, so the time taken says nothing about which record matched or
   where two digests differ.

   A token authenticates only while
     - its record is in the store and not revoked, and
     - the actors file grants the record's key to the record's actor for
       the kajero namespace, judged by signing a random challenge with the
       key and verifying it the way every record is verified.
   Removing the actor's line from the actors file therefore also locks
   the token out, and a record whose key the actors file does not grant
   never authenticates, so every write made with a token is signed by a
   key the notebook vouches for.

   The store is read again whenever its file status changes (see
   kajero.verify/file-status), so `kajero token revoke` applies to the
   next request without a restart. A store that cannot be read, is
   reachable by group or others, or does not parse admits no token: the
   server fails closed and says why in its log."
  (:require [briko.digest :as digest]
            [briko.fs :as bfs]
            [briko.ssh-sign :as ssh-sign]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [kajero.print :as kp]
            [kajero.record :as record]
            [kajero.verify :as verify]
            [malli.core :as m]
            [malli.error :as me])
  (:import (java.nio.channels FileChannel)
           (java.nio.file Files LinkOption Path StandardOpenOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.security SecureRandom)
           (java.time Instant)
           (java.util Base64 HexFormat)))

(set! *warn-on-reflection* true)

(def prefix
  "The text every token starts with."
  "kajero_")

(def ^:private record-schema
  [:map {:closed true}
   [:id [:re #"^[0-9a-f]{12}$"]]
   [:actor [:and :string [:re #"^\S+$"]]]
   [:key [:and :string [:fn {:error/message "a non-blank path"} (complement str/blank?)]]]
   [:digest [:re #"^sha256:[0-9a-f]{64}$"]]
   [:issued :string]
   [:note {:optional true} :string]
   [:revoked {:optional true} :string]
   [:revoked-reason {:optional true} :string]])

(def ^:private store-schema
  [:map {:closed true}
   [:kajero/token-store [:= 1]]
   [:tokens [:vector record-schema]]])

(def ^:private empty-store {:kajero/token-store 1 :tokens []})

(defn- refuse!
  [reason message data]
  (throw (ex-info message (assoc data :reason reason))))

(defn- path-of ^Path [p] (.toPath (java.io.File. (str p))))

;; ------------------------------------------------------------ tokens

(defn- random-bytes ^bytes [n]
  (let [b (byte-array n)]
    (.nextBytes (SecureRandom.) b)
    b))

(defn mint
  "A fresh token and its id: {:id :token}."
  []
  (let [id (.formatHex (HexFormat/of) (random-bytes 6))
        secret (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) (random-bytes 32))]
    {:id id :token (str prefix id "_" secret)}))

(defn digest-of
  "The digest a store keeps of `token`."
  [token]
  (str "sha256:" (digest/sha256-hex (str token))))

(defn- digest-bytes ^bytes [d]
  (.parseHex (HexFormat/of) (subs d (count "sha256:"))))

(defn live?
  "Whether the record has not been revoked."
  [rec]
  (nil? (:revoked rec)))

(defn- scan
  "The first record of `records` that `keep?` admits and whose digest is
   `given`, a digest of a presented token. Every admitted record is
   compared, through briko.digest/constant-time=, whether or not an
   earlier one matched."
  [records keep? ^bytes given]
  (reduce (fn [found rec]
            (if (and (keep? rec) (digest/constant-time= given (digest-bytes (:digest rec))))
              (or found rec)
              found))
          nil records))

(defn match
  "The live record of `records` whose digest is the digest of `presented`,
   or nil."
  [records presented]
  (when (and (string? presented) (str/starts-with? presented prefix))
    (scan records live? (digest/sha256 presented))))

(defn presented
  "The credential an Authorization header value presents with the Bearer
   scheme (matched without regard to case), or nil."
  [authorization]
  (when (string? authorization)
    (when-let [[_ scheme credential] (re-matches #"(?s)(\S+) +(\S+)\s*" authorization)]
      (when (.equalsIgnoreCase ^String scheme "bearer") credential))))

;; ------------------------------------------------------------ the store

(defn- check-file!
  "Refuses a store file that is a link, not owned by this user, or that
   its group or others may reach in any way."
  [path]
  (when-let [problem (bfs/ownership-problem path {:type :file})]
    (refuse! :kajero/insecure-token-store
             (str "token store " path " cannot be trusted: " (name problem))
             {:path (str path) :problem problem}))
  (let [perms (bfs/permissions path)]
    (when (and perms (not (str/ends-with? perms "------")))
      (refuse! :kajero/insecure-token-store
               (str "token store " path " is " perms "; it must be accessible to its owner only")
               {:path (str path) :permissions perms}))))

(defn- parse-store
  [path text]
  (let [store (try (edn/read-string {:readers {} :default (fn [tag _] (throw (ex-info (str "unknown tag " tag) {})))} text)
                   (catch Exception e
                     (refuse! :kajero/bad-token-store
                              (str "token store " path " is not readable EDN: " (ex-message e))
                              {:path (str path)})))]
    (when-let [errors (some-> (m/explain store-schema store) me/humanize)]
      (refuse! :kajero/bad-token-store
               (str "token store " path " does not fit its schema: " (pr-str errors))
               {:path (str path) :errors errors}))
    (let [ids (map :id (:tokens store))]
      (when-not (= (count ids) (count (set ids)))
        (refuse! :kajero/bad-token-store (str "token store " path " names an id twice") {:path (str path)})))
    store))

(defn- check-directory!
  "Refuses a store directory another user could write into, where a file
   could be replaced under the store's name."
  [path]
  (let [dir (or (.getParent (.toAbsolutePath (path-of path)))
                (refuse! :kajero/no-token-store (str "token store " path " has no directory") {:path (str path)}))]
    (when-let [problem (bfs/ownership-problem dir {:type :directory})]
      (refuse! :kajero/insecure-token-store
               (str "the directory of token store " path " cannot be trusted: " (name problem))
               {:path (str path) :problem problem}))))

(defn read-store
  "The token store at `path`, checked: in a directory only this user may
   write, owner-only, parsed as EDN without tags, and fitting its schema.
   A missing file is refused."
  [path]
  (when (str/blank? (str path))
    (refuse! :kajero/no-token-store "KAJERO_MCP_TOKENS names no token store" {}))
  (when-not (Files/exists (path-of path) (make-array LinkOption 0))
    (refuse! :kajero/no-token-store
             (str "token store " path " does not exist; `kajero token issue` creates it")
             {:path (str path)}))
  (check-directory! path)
  (check-file! path)
  (parse-store path (String. (Files/readAllBytes (path-of path)) "UTF-8")))

(defn- write-store!
  [path store]
  (bfs/atomic-write! (str path) (str (kp/pretty store)) {:private? true}))

(defn with-lock
  "Calls f while holding an exclusive lock on `<path>.lock`, so two
   commands changing the store never lose each other's change."
  [path f]
  (let [lock (path-of (str path ".lock"))
        attrs (into-array FileAttribute [(PosixFilePermissions/asFileAttribute
                                          (PosixFilePermissions/fromString "rw-------"))])]
    (with-open [ch (FileChannel/open lock
                                     (let [opts [StandardOpenOption/CREATE StandardOpenOption/WRITE]]
                                       (java.util.HashSet. ^java.util.Collection opts))
                                     ^"[Ljava.nio.file.attribute.FileAttribute;" attrs)]
      (with-open [_ (.lock ch)]
        (f)))))

(defn- update-store!
  "Applies f to the store at `path` under the lock and writes the result;
   returns what f returns as [new-store result]."
  [path f]
  (check-directory! path)
  (with-lock path
    (fn []
      (let [store (if (Files/exists (path-of path) (make-array LinkOption 0))
                    (read-store path)
                    empty-store)
            [store' result] (f store)]
        (when-let [errors (some-> (m/explain store-schema store') me/humanize)]
          (refuse! :kajero/bad-token-store (str "refusing to write an invalid token store: " (pr-str errors)) {}))
        (write-store! path store')
        result))))

(defn- now-text [] (str (Instant/now)))

(defn- public
  "A record as a listing shows it: everything but the digest."
  [rec]
  (-> rec (dissoc :digest) (assoc :status (if (live? rec) :live :revoked))))

;; ------------------------------------------------------------ key checks

(defn key-granted?
  "Whether the actors file `reg` (a kajero.verify registry, nil for none)
   grants the private key in `key-file` to `actor` for kajero signatures:
   a random challenge signed with the key must verify as `actor`, exactly
   as a record's signature does. Any failure to sign answers false."
  [reg actor key-file]
  (boolean
   (when (and reg (record/principal? actor) (not (str/blank? key-file)))
     (let [challenge (.getBytes (str "kajero token check " (.formatHex (HexFormat/of) (random-bytes 32))) "UTF-8")
           sig (try (ssh-sign/sign-bytes key-file challenge record/signature-namespace)
                    (catch Exception _ nil))]
       (and sig (verify/check-signature reg challenge sig actor))))))

(defn key-checker
  "key-granted?, remembered per actor, key file status and actors file
   digest, so a request costs a stat of each file and no signature until
   one of them changes."
  []
  (let [cache (atom {})]
    (fn [reg actor key-file]
      (let [k [actor key-file (verify/file-status (path-of key-file)) (:digest reg)]]
        (if (contains? @cache k)
          (get @cache k)
          (let [v (key-granted? reg actor key-file)]
            ;; one entry per actor and key is all a cache needs: the old
            ;; ones describe files as they no longer are
            (swap! cache (fn [c] (assoc (into {} (remove (fn [[[a kf]]] (and (= a actor) (= kf key-file)))) c) k v)))
            v))))))

;; ------------------------------------------------------------ commands

(defn issue!
  "Adds a token for `actor`, signing with `key`, to the store at `path`
   (created owner-only when missing) and returns {:id :actor :key :issued
   :token}; the token is returned here and never again. Refused unless the
   actors file `actors` grants the key to the actor."
  [path {:keys [actor key note actors check] :or {check key-granted?}}]
  (when-not (and (string? actor) (re-matches #"\S+" actor))
    (refuse! :kajero/no-actor "a token needs an actor without whitespace" {}))
  (when (str/blank? key)
    (refuse! :kajero/no-key "a token needs the actor's signing key (--key)" {:actor actor}))
  (let [key (str (.toAbsolutePath (path-of key)))
        reg (when-not (str/blank? actors) (verify/registry (verify/verifier actors)))]
    (when-not reg
      (refuse! :kajero/no-actors "KAJERO_ACTORS must name the actors file the key is checked against" {:actor actor}))
    (when-not (check reg actor key)
      (refuse! :kajero/key-not-granted
               (str "the actors file does not grant " key " to " actor " for kajero signatures")
               {:actor actor :key key}))
    (update-store! path
                   (fn [store]
                     (let [taken (set (map :id (:tokens store)))
                           {:keys [id token]} (first (remove (comp taken :id) (repeatedly mint)))
                           rec (cond-> {:id id :actor actor :key key :digest (digest-of token) :issued (now-text)}
                                 (not (str/blank? note)) (assoc :note note))]
                       [(update store :tokens conj rec)
                        (assoc (public rec) :token token)])))))

(defn revoke!
  "Marks the token `id` of the store at `path` revoked, keeping its record
   for the audit trail; returns the record without its digest."
  [path id {:keys [reason]}]
  (update-store! path
                 (fn [store]
                   (let [rec (some #(when (= id (:id %)) %) (:tokens store))]
                     (cond
                       (nil? rec) (refuse! :kajero/no-token (str "the token store holds no token " id) {:id id})
                       (not (live? rec)) (refuse! :kajero/already-revoked
                                                  (str "token " id " was revoked at " (:revoked rec))
                                                  {:id id :revoked (:revoked rec)})
                       :else
                       (let [rec' (cond-> (assoc rec :revoked (now-text))
                                    (not (str/blank? reason)) (assoc :revoked-reason reason))]
                         [(update store :tokens (fn [ts] (mapv #(if (= id (:id %)) rec' %) ts)))
                          (public rec')]))))))

(defn listing
  "Every record of the store at `path`, oldest first, without digests."
  [path]
  (mapv public (:tokens (read-store path))))

;; ------------------------------------------------------------ serving

(defn source
  "The token store at `path` as the server reads it: re-read whenever its
   file status changes."
  [path]
  {:path (str path) :cache (atom nil)})

(defn records
  "The records of the store `src` as its file is now. A store that cannot
   be read throws its refusal."
  [{:keys [path cache]}]
  (let [status (verify/file-status (path-of path))
        cur @cache]
    (if (and cur (some? status) (= status (:status cur)))
      (:tokens cur)
      (let [store (read-store path)]
        (reset! cache {:status status :tokens (:tokens store)})
        (:tokens store)))))

(defn jws?
  "Whether `credential` has the shape of a compact JWS: three non-empty
   base64url parts joined by dots."
  [credential]
  (boolean (and (string? credential) (re-matches #"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+" credential))))

(defn authenticator
  "A function from an Authorization header value to who it authenticates:
   {:writer {:actor :key} :id <token id> :auth :token} for a token of the
   store, {:writer <legacy writer> :id :legacy :auth :legacy} for the
   single token of KAJERO_MCP_TOKEN_FILE, or what :svid answers for an
   SVID; otherwise {:refused <reason>}, with :id and :actor when the token
   named a record. Reasons: :no-token, :unknown, :revoked,
   :key-not-granted, :store-unreadable (with :message), :svid-only and
   those of :svid.

   `opts`: :store, a `source` or nil; :legacy {:token :writer} or nil;
   :verifier, the notebook's kajero.verify verifier, whose actors file
   decides which keys are granted; :svid, a function from a credential of
   JWS shape to its result (see kajero.spiffe/authenticator-options), or
   nil, which makes every such credential :unknown; :svid-only?, a
   function from an actor to whether its tokens are refused.

   The digest of every presented credential is compared with the legacy
   token's first, since a legacy token may have a JWS's shape. A
   `kajero_` token goes to the store, any other credential of JWS shape
   to :svid, before the store is read, so a broken store does not lock
   SVIDs out."
  [{:keys [store legacy verifier check svid svid-only?] :or {check (key-checker)}}]
  (let [only? (or svid-only? (constantly false))
        gate (fn [{:keys [writer id] :as who}]
               (if (and writer (only? (:actor writer)))
                 {:refused :svid-only :id id :actor (:actor writer)}
                 who))]
    (fn [authorization]
      (let [token (presented authorization)
            legacy? (boolean (and legacy token
                                  (digest/constant-time= (digest/sha256 token) (digest/sha256 (:token legacy)))))]
        (cond
          (nil? token) {:refused :no-token}
          legacy? (gate {:writer (:writer legacy) :id :legacy :auth :legacy})
          (str/starts-with? token prefix)
          (let [[recs failure] (if store
                                 (try [(records store) nil]
                                      (catch clojure.lang.ExceptionInfo e [nil (ex-message e)]))
                                 [nil nil])
                rec (match recs token)]
            (cond
              rec (if (check (verify/registry verifier) (:actor rec) (:key rec))
                    (gate {:writer {:actor (:actor rec) :key (:key rec)} :id (:id rec) :auth :token})
                    {:refused :key-not-granted :id (:id rec) :actor (:actor rec)})
              failure {:refused :store-unreadable :message failure}
              :else (if-let [revoked (scan recs (complement live?) (digest/sha256 token))]
                      {:refused :revoked :id (:id revoked) :actor (:actor revoked)}
                      {:refused :unknown})))
          (and svid (jws? token)) (svid token)
          :else {:refused :unknown})))))

(defn refusal-line
  "The log line of a refused authentication: its reason and, when the
   token named a record, that record's id and actor, and the SPIFFE ID of
   an SVID whose signature verified. Never the token."
  [{:keys [refused id actor spiffe-id message]}]
  (str "mcp: refused a bearer token: " (name refused)
       (cond (string? id) (str " (token " id " of " actor ")")
             (= :legacy id) (str " (the token of KAJERO_MCP_TOKEN_FILE, of " actor ")")
             actor (str " (of " actor ")"))
       (when spiffe-id (str " (SVID of " spiffe-id ")"))
       (when message (str ": " message))))

(defn refusal-event
  "The event of kajero.log for a refused authentication: `refusal-line`
   as its text, and the reason, token id, actor and verified SPIFFE ID as
   fields. Never the token."
  [{:keys [refused id actor spiffe-id] :as who}]
  {:event "mcp-auth-refused" :level "warning" :msg (refusal-line who)
   :reason (name refused) :token-id (when (string? id) id) :actor actor :spiffe-id spiffe-id})

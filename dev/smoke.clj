;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns smoke
  "A smoke test of a built kajero: bb dev/smoke.clj [COMMAND...]

   COMMAND is how to start kajero, target/kajero by default, or for example
   `java -jar target/kajero.jar`. Everything runs against a notebook in a
   temporary directory, with ed25519 keys and an actors file minted for the
   run, so it touches no notebook, key or port of the host but the free
   port it picks. It checks that

   - serve answers GET / and, over MCP on /mcp, initialize, tools/list,
     kajero_write signed as the MCP actor, kajero_search and kajero_get,
     which marks the written revision verified;
   - the entry pages render Markdown: a task list as disabled checkboxes, a
     [[...]] reference to an entry of the notebook as a link to its page and
     one to no entry of it as unavailable;
   - serve and the stdio MCP server serve the kajero skill through the MCP
     Skills extension, to a client of the initialize handshake and to one of
     revision 2026-07-28: initialize and server/discover declare it and name
     the SKILL.md URI,
     skills/list lists it with a manifest signed by the MCP actor, and every
     file read with resources/read is the repository's skills/kajero byte
     for byte, with the digest and size of the manifest; `kajero skill
     verify` accepts the signed listing and the repository's files;
   - the stdio MCP server answers initialize;
   - the command line runs search and labels, and an argument beginning
     with -D or -XX: reaches it instead of the runtime;
   - a SQLite notebook takes a signed write from the command line, checks
     its tik: citation against a file-backed and a SQLite-backed tik store
     (copies of dev/smoke-tik), shows the ticket's verified stage, and
     refuses a citation of a ticket the store does not hold;
   - a revision changed on disk after it was signed reads as bad-signature;
   - store verify judges the composite signatures of a copy of
     test/golden/composite-records, and one with a changed byte as bad;
   - serve signs a checkpoint with a key of its own and reports it over
     MCP, a SIGTERM ends it with 143 after its shutdown hooks signed a last
     checkpoint, and the command line reports the changed revision's signed
     bytes as a missing record;
   - with an OIDC login, serve sends a page to the login, completes the
     authorization code flow against an OpenID provider smoke runs on
     loopback (discovery, the JWK set and the token endpoint, signing ID
     tokens with an Ed25519 key minted for the run), serves the pages to
     the session, writes an entry from the form as the server's actor for
     the logged-in person, refuses a subject the users file does not name,
     and answers /healthz and /readyz on its operator listener;
   - a sync from an https S3 endpoint offers the key exchange groups of
     kajero.tls/named-groups in their order;
   - serve with a certificate of its own, made with openssl, answers its
     pages and its operator listener over https and nothing in plain text,
     and both listeners accept the group SecP384r1MLKEM1024;
   - a key ended with valid-before on its line of the actors file keeps
     vouching for the record it signed before, which reads as verified, and
     signs no new one;
   - the command line checks a git: citation against a clone the evidence
     configuration names, verified for a commit the clone holds and failed
     for one it does not.

   It exits 0 when every check held and 1 naming the first that failed.
   Whatever ends the run - a check that failed, a kajero that died, an
   exception, or SIGTERM or SIGINT to smoke itself - the processes it
   started are stopped and its temporary directory is deleted.
   KAJERO_SMOKE_TMPDIR names the directory the temporary one is made in,
   the system's default otherwise."
  (:require [babashka.fs :as fs]
            [babashka.http-client :as http]
            [babashka.process :as p]
            [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [org.httpkit.server :as hk]))

(defn- words
  "The parts of msg that print as something."
  [msg] (remove #(or (nil? %) (str/blank? (str %))) msg))

(defn- fail!
  "Ends the run as failed: throws, so the cleanup of -main runs before
   smoke exits 1."
  [& msg]
  (throw (ex-info (str/join " " (map str (words msg))) {::failed true})))

(defn- check!
  "Prints the check named by msg as passed when ok?, else fails the run with it."
  [ok? & msg]
  (if ok? (apply println "smoke: ok:" (words msg)) (apply fail! msg)))

(defn- free-port
  "A TCP port free on this host when asked."
  []
  (with-open [s (java.net.ServerSocket. 0)] (.getLocalPort s)))

(defn- keypair!
  "A fresh ed25519 key of actor in dir: its private key file and public key line."
  [dir actor]
  (let [key (str (fs/path dir actor))]
    (p/shell {:out :string :err :string} "ssh-keygen" "-q" "-t" "ed25519" "-N" "" "-C" actor "-f" key)
    {:actor actor :key key :public (str/trim (slurp (str key ".pub")))}))

(defn- checkpoint-key!
  "A fresh composite checkpoint key in `dir`, made by `kajero key generate`
   run with `command`: its private key file and public key line."
  [command dir]
  (let [key (str (fs/path dir "checkpoint.pem"))
        {:keys [exit out err]} (apply p/shell {:out :string :err :string :continue true}
                                      (concat command ["key" "generate" key]))
        made (when (zero? exit) (edn/read-string out))]
    (check! (and (= key (:file made)) (str/starts-with? (str (:public-key made)) "mldsa87-p384 ")
                 (= "rw-------" (fs/posix->str (fs/posix-file-permissions key))))
            "kajero key generate wrote an owner-only composite checkpoint key" err)
    {:key key :public (:public-key made)}))

(defn- wait-for
  "Whether `url` answers 200 within `deadline-ms`; fails at once when the
   process `proc` serving it has ended."
  [proc url deadline-ms]
  (let [until (+ (System/currentTimeMillis) deadline-ms)]
    (loop []
      (let [status (try (:status (http/get url {:throw false :timeout 1000}))
                        (catch Exception _ nil))]
        (cond
          (= 200 status) true
          (not (p/alive? proc)) (fail! "serve ended with" (:exit @proc) "before it answered")
          (> (System/currentTimeMillis) until) false
          :else (do (Thread/sleep 100) (recur)))))))

(defn- stop!
  "Stops every process of `procs` still running and waits for it, so none
   writes into the temporary directory while it is deleted."
  [procs]
  (doseq [proc procs :when (p/alive? proc)]
    (p/destroy-tree proc))
  (doseq [proc procs]
    (deref proc 10000 nil)))

(defn- cleanup!
  "Stops the processes and deletes the temporary directory, once."
  [{:keys [done procs tmp]}]
  (when (compare-and-set! done false true)
    (try (stop! @procs)
         (finally (fs/delete-tree tmp)))))

(defn- rpc
  "The session id and parsed body of the answer of /mcp at url to body, sent with the bearer token and the session when given; fails the run unless it answers 200."
  [url token session body]
  (let [response (http/post url {:throw false
                                 :headers (cond-> {"Authorization" (str "Bearer " token)
                                                   "Content-Type" "application/json"}
                                            session (assoc "Mcp-Session-Id" session))
                                 :body (json/generate-string body)})]
    (when-not (= 200 (:status response))
      (fail! "MCP" (:method body) "answered" (:status response) (:body response)))
    {:session (get-in response [:headers "mcp-session-id"])
     :body (json/parse-string (:body response) true)}))

(def ^:private unknown-ref
  "An entry id no notebook of the run holds, for a reference that renders as unavailable."
  "00000000-0000-0000-0000-000000000000")

(def ^:private modern-meta
  {"io.modelcontextprotocol/protocolVersion" "2026-07-28"
   "io.modelcontextprotocol/clientInfo" {"name" "smoke" "version" "1"}
   "io.modelcontextprotocol/clientCapabilities" {}})

(defn- modern
  "msg as a request of revision 2026-07-28, its _meta naming the revision and the client."
  [msg]
  (update msg :params #(assoc (or % {}) :_meta modern-meta)))

(defn- modern-rpc
  "A request of MCP revision 2026-07-28 on /mcp, with the headers it
   mirrors; the response body."
  [url token msg]
  (let [{:keys [method params] :as msg} (modern msg)
        response (http/post url {:throw false
                                 :headers (cond-> {"Authorization" (str "Bearer " token)
                                                   "Content-Type" "application/json"
                                                   "Accept" "application/json, text/event-stream"
                                                   "MCP-Protocol-Version" "2026-07-28"
                                                   "Mcp-Method" method}
                                            (:uri params) (assoc "Mcp-Name" (:uri params)))
                                 :body (json/generate-string msg)})]
    (when-not (= 200 (:status response))
      (fail! "MCP 2026-07-28" method "answered" (:status response) (:body response)))
    (when (get-in response [:headers "mcp-session-id"])
      (fail! "MCP 2026-07-28" method "minted a session"))
    (json/parse-string (:body response) true)))

(defn- tool
  "The parsed result text of tool name called with args over /mcp; fails the run when the call is refused."
  [url token session id name args]
  (let [{:keys [body]} (rpc url token session {:jsonrpc "2.0" :id id :method "tools/call"
                                               :params {:name name :arguments args}})
        result (:result body)]
    (when (or (nil? result) (:isError result))
      (fail! name "was refused:" (pr-str body)))
    (json/parse-string (get-in result [:content 0 :text]) true)))

(defn- sha256
  "The sha256 digest of b as a manifest writes it."
  [^bytes b]
  (str "sha256:" (apply str (map #(format "%02x" %) (.digest (java.security.MessageDigest/getInstance "SHA-256") b)))))

(defn- check-skills!
  "Checks the skill a transport serves. `init` is the initialize result,
   `call` sends a request map and returns the response body, `skills-dir`
   is the repository's skills/ and `signer` the actor whose key signs the
   manifest. Returns the skills/list result."
  [transport init call skills-dir signer]
  (check! (contains? (get-in init [:capabilities :extensions]) :io.modelcontextprotocol/skills)
          transport "the server declares the skills extension")
  (check! (str/includes? (str (:instructions init)) "skill://kajero/SKILL.md")
          transport "the server instructions name skill://kajero/SKILL.md")
  (let [listed (:result (call {:jsonrpc "2.0" :id 101 :method "skills/list" :params {}}))
        [entry :as entries] (:skills listed)
        repo (->> (fs/glob (fs/path skills-dir "kajero") "**")
                  (filter fs/regular-file?)
                  (map #(str (fs/relativize (fs/path skills-dir "kajero") %)))
                  sort)
        meta (get-in entry [:_meta :wtf.metio/skill-manifest])]
    (check! (= ["skill://kajero/SKILL.md"] (map :uri entries)) transport "skills/list lists the kajero skill")
    (check! (= (map #(str "skill://kajero/" %) repo) (sort (map :uri (:resources entry))))
            transport "the manifest lists every file of skills/kajero")
    (check! (and (true? (:signed meta)) (= signer (:actor meta)) (= "kajero-skill-manifest" (:namespace meta)))
            transport "the manifest is signed by" signer (pr-str meta))
    (doseq [{:keys [uri digest size]} (:resources entry)]
      (let [read (:result (call {:jsonrpc "2.0" :id 102 :method "resources/read" :params {:uri uri}}))
            served (.getBytes ^String (get-in read [:contents 0 :text]) "UTF-8")
            file (fs/read-all-bytes (fs/path skills-dir "kajero" (subs uri (count "skill://kajero/"))))]
        (check! (java.util.Arrays/equals served file) transport uri "is the repository's file byte for byte")
        (check! (and (= size (alength served)) (= digest (sha256 served))) transport uri "matches its digest and size")))
    listed))

(defn- stdio-replies
  "A `call` for check-skills! over the answers a stdio server wrote to
   `requests`. The server runs requests side by side, so answers come in
   any order and are matched by id: skills/list by its id, and
   resources/read by the id of the request for the same URI."
  [requests answers]
  (let [by-id (into {} (map (juxt :id identity)) answers)
        read-ids (into {} (for [r requests :when (= "resources/read" (:method r))]
                            [(get-in r [:params :uri]) (:id r)]))]
    (fn [msg]
      (let [id (if (= "resources/read" (:method msg)) (read-ids (get-in msg [:params :uri])) (:id msg))]
        (or (by-id id) (fail! "stdio MCP wrote no answer to" (pr-str msg)))))))

(defn- b64url
  "The unpadded base64url text of the bytes b."
  [^bytes b]
  (.encodeToString (.withoutPadding (java.util.Base64/getUrlEncoder)) b))

(defn- query-params
  "The parameters of the query of URL u as a map."
  [u]
  (into {} (for [kv (str/split (or (.getRawQuery (java.net.URI. u)) "") #"&")
                 :let [[k v] (str/split kv #"=" 2)]
                 :when (seq k)]
             [(java.net.URLDecoder/decode ^String k "UTF-8") (java.net.URLDecoder/decode (str v) "UTF-8")])))

(defn- form-body
  "The body of a request as a parameter map, for a form-encoded POST."
  [body]
  (query-params (str "http://x/?" (if (string? body) body (slurp body)))))

(defn- start-provider!
  "An OpenID provider on loopback for the login check: it answers
   discovery, the JWK set and the token endpoint, and signs ID tokens with
   an Ed25519 key minted for the run. `logins` is an atom of code to
   {:sub :nonce :challenge :redirect-uri}, filled by `authorize!`.
   Returns {:issuer :stop :logins}."
  [client-id]
  (let [kp (.generateKeyPair (java.security.KeyPairGenerator/getInstance "Ed25519"))
        enc (.getEncoded (.getPublic kp))
        jwk {"kty" "OKP" "crv" "Ed25519" "kid" "smoke-1" "use" "sig"
             "x" (b64url (java.util.Arrays/copyOfRange enc (- (alength enc) 32) (alength enc)))}
        logins (atom {})
        issuer (promise)
        sign (fn [claims]
               (let [part #(b64url (.getBytes (json/generate-string %) "UTF-8"))
                     input (str (part {"alg" "EdDSA" "kid" "smoke-1" "typ" "JWT"}) "." (part claims))
                     sig (doto (java.security.Signature/getInstance "Ed25519")
                           (.initSign (.getPrivate kp))
                           (.update (.getBytes input "US-ASCII")))]
                 (str input "." (b64url (.sign sig)))))
        json-response (fn [status m] {:status status :headers {"Content-Type" "application/json"}
                                      :body (json/generate-string m)})
        handler (fn [{:keys [uri request-method body]}]
                  (case [request-method uri]
                    [:get "/.well-known/openid-configuration"]
                    (json-response 200 {"issuer" @issuer
                                        "authorization_endpoint" (str @issuer "/authorize")
                                        "token_endpoint" (str @issuer "/token")
                                        "jwks_uri" (str @issuer "/jwks")
                                        "response_types_supported" ["code"]
                                        "code_challenge_methods_supported" ["S256"]
                                        "id_token_signing_alg_values_supported" ["EdDSA"]
                                        "token_endpoint_auth_methods_supported" ["none"]})
                    [:get "/jwks"] (json-response 200 {"keys" [jwk]})
                    [:post "/token"]
                    (let [form (form-body body)
                          login (get @logins (get form "code"))
                          verifier (str (get form "code_verifier"))
                          challenge (b64url (.digest (java.security.MessageDigest/getInstance "SHA-256")
                                                     (.getBytes verifier "US-ASCII")))]
                      (swap! logins dissoc (get form "code"))
                      (if (and login (= challenge (:challenge login)) (= (get form "redirect_uri") (:redirect-uri login)))
                        (let [now (quot (System/currentTimeMillis) 1000)]
                          (json-response 200 {"access_token" "opaque" "token_type" "Bearer"
                                              "id_token" (sign {"iss" @issuer "aud" client-id "sub" (:sub login)
                                                                "iat" now "exp" (+ now 300) "nonce" (:nonce login)})}))
                        (json-response 400 {"error" "invalid_grant"})))
                    {:status 404 :body "unknown"}))
        server (hk/run-server handler {:ip "127.0.0.1" :port 0 :legacy-return-value? false})]
    (deliver issuer (str "http://127.0.0.1:" (hk/server-port server)))
    {:issuer @issuer :logins logins :stop #(hk/server-stop! server)}))

(defn- authorize!
  "What the provider does when the browser arrives at its authorization
   URL `url` and the person logs in as `sub`: it keeps a code for the
   login and returns the query of the redirect back to the client."
  [{:keys [logins]} url sub]
  (let [q (query-params url)
        code (str "code-" (random-uuid))]
    (swap! logins assoc code {:sub sub :nonce (get q "nonce") :challenge (get q "code_challenge")
                              :redirect-uri (get q "redirect_uri")})
    (str "code=" code "&state=" (java.net.URLEncoder/encode ^String (get q "state") "UTF-8"))))

(def ^:private no-redirects
  (delay (http/client {:follow-redirects :never})))

(defn- fetch
  "The answer of `method` on `url` with the cookie header `cookie`, the
   form `form` and the headers `headers`, without following a redirect."
  [method url & [{:keys [cookie form headers]}]]
  (http/request {:method method :uri url :throw false :client @no-redirects
                 :headers (cond-> (or headers {})
                            cookie (assoc "Cookie" cookie)
                            form (assoc "Content-Type" "application/x-www-form-urlencoded"))
                 :body (when form
                         (str/join "&" (for [[k v] form]
                                         (str (java.net.URLEncoder/encode (str k) "UTF-8") "="
                                              (java.net.URLEncoder/encode (str v) "UTF-8")))))}))

(defn- set-cookies
  "The cookies an answer sets, name to value."
  [response]
  (let [v (get-in response [:headers "set-cookie"])]
    (into {} (for [c (if (string? v) [v] v)
                   :let [[_ n value] (re-find #"^([^=;]+)=([^;]*)" c)]
                   :when n]
               [n value]))))

(defn- log-in!
  "Runs the login of `sub` at the server on `base` through `provider`;
   the callback's answer."
  [base provider sub]
  (let [start (fetch :get (str base "/auth/login?next=%2F"))
        login-cookie (get (set-cookies start) "__Host-kajero-login")
        location (get-in start [:headers "location"])]
    (check! (and (= 303 (:status start)) (str/starts-with? (str location) (str (:issuer provider) "/authorize?"))
                 (some? login-cookie))
            "the login sends the browser to the provider with a login cookie" (:status start) location)
    (let [params (query-params location)]
      (check! (and (= "S256" (get params "code_challenge_method")) (= "openid" (get params "scope"))
                   (seq (get params "state")) (seq (get params "nonce")))
              "the authorization request carries PKCE S256, state and nonce"))
    (fetch :get (str base "/auth/callback?" (authorize! provider location sub))
           {:cookie (str "__Host-kajero-login=" login-cookie)})))

(defn- check-oidc-login!
  "The login checks: a serve with an OIDC login against a provider on
   loopback, and its operator listener."
  [run env tmp]
  (let [client-id "kajero-smoke"
        provider (start-provider! client-id)
        port (free-port)
        ops-port (free-port)
        base (str "http://127.0.0.1:" port)
        users (str (fs/path tmp "users.edn"))]
    (try
      (fs/create-file users {:posix-file-permissions "rw-------"})
      (spit users (pr-str {:users [{:subject "smoke-person" :actor "person"}]}))
      (let [server (run {:env (-> env
                                  (dissoc "KAJERO_DIR")
                                  (assoc "KAJERO_DB" (str (fs/path tmp "notes-oidc.db"))
                                         "KAJERO_PORT" (str port)
                                         "KAJERO_OPS_PORT" (str ops-port)
                                         "KAJERO_OIDC_ISSUER" (:issuer provider)
                                         "KAJERO_OIDC_CLIENT_ID" client-id
                                         "KAJERO_OIDC_USERS" users
                                         "KAJERO_PUBLIC_URL" base))
                         :out :inherit :err :inherit}
                        "serve")]
        (check! (wait-for server (str "http://127.0.0.1:" ops-port "/healthz") 60000)
                "serve with an OIDC login answered /healthz on its operator listener")
        (let [ready (http/get (str "http://127.0.0.1:" ops-port "/readyz") {:throw false})]
          (check! (and (= 200 (:status ready)) (str/includes? (str (:body ready)) "notebook ok"))
                  "the operator listener answers /readyz" (:body ready)))
        (let [home (fetch :get (str base "/"))]
          (check! (and (= 303 (:status home)) (str/starts-with? (str (get-in home [:headers "location"])) "/auth/login"))
                  "a page without a session is sent to the login" (:status home)))
        (check! (= 401 (:status (fetch :get (str base "/labels.edn")))) "an EDN read without a session is refused with 401")
        (let [callback (log-in! base provider "smoke-person")
              session (get (set-cookies callback) "__Host-kajero-session")
              cookie (str "__Host-kajero-session=" session)]
          (check! (and (= 303 (:status callback)) (some? session) (seq session))
                  "the callback exchanged the code, verified the ID token and started a session" (:status callback)
                  (:body callback))
          (let [new-page (fetch :get (str base "/new") {:cookie cookie})
                csrf (second (re-find #"<input[^>]*name=\"token\"[^>]*value=\"([^\"]+)\"" (str (:body new-page))))]
            (check! (and (= 200 (:status new-page)) (some? csrf)) "the session reads the pages, with its own form token"
                    (:status new-page))
            (let [posted (fetch :post (str base "/new") {:cookie cookie :headers {"Origin" base}
                                                         :form {"token" csrf "title" "Written after an OIDC login"
                                                                "body" "From the smoke test." "labels" "kind=fact\nsystem=smoke-oidc"
                                                                "evidence" "dev/smoke.clj"}})
                  id (second (re-matches #"/e/(.+)" (str (get-in posted [:headers "location"]))))
                  edn (when id (fetch :get (str base "/e/" id ".edn") {:cookie cookie}))
                  got (when (= 200 (:status edn)) (edn/read-string (:body edn)))]
              (check! (some? id) "the form wrote an entry for the logged-in person" (:status posted) (:body posted))
              (check! (and (= "person" (:for got)) (= (get env "KAJERO_ACTOR") (:actor got)) (= "verified" (name (:signature got))))
                      "the entry is signed by the pages' actor for the person, verified"
                      (pr-str (select-keys got [:actor :for :signature]))))))
        (let [refused (log-in! base provider "smoke-stranger")]
          (check! (and (= 403 (:status refused)) (nil? (get (set-cookies refused) "__Host-kajero-session")))
                  "a subject the users file does not name is refused without a session" (:status refused)))
        (p/destroy server)
        (deref server 10000 nil))
      (finally ((:stop provider))))))

(def ^:private named-groups
  "The key exchange groups kajero offers, in order, with their TLS code points."
  [["SecP384r1MLKEM1024" 0x11ed] ["X25519MLKEM768" 0x11ec] ["x25519" 0x001d]
   ["secp384r1" 0x0018] ["secp256r1" 0x0017] ["secp521r1" 0x0019]])

(defn- u16
  "The two bytes of `n`, high byte first."
  [n]
  [(bit-shift-right n 8) (bit-and n 0xff)])

(defn- at16
  "The 16-bit number at index `i` of the byte values `v`."
  [v i]
  (+ (* 256 (nth v i)) (nth v (inc i))))

(defn- read-record
  "The next TLS record of the stream `in`: its content type and its payload
   as a vector of byte values."
  [in]
  (let [in (java.io.DataInputStream. in)
        type (.readUnsignedByte in)
        _version (.readUnsignedShort in)
        payload (byte-array (.readUnsignedShort in))]
    (.readFully in payload)
    {:type type :payload (mapv #(bit-and % 0xff) payload)}))

(defn- extensions
  "The extensions of a hello message from index `i` of `v`, where their
   total length stands: extension type to its byte values."
  [v i]
  (let [end (+ i 2 (at16 v i))]
    (loop [i (+ i 2) found {}]
      (if (>= i end)
        found
        (let [from (+ i 4)
              to (+ from (at16 v (+ i 2)))]
          (recur to (assoc found (at16 v i) (subvec v from to))))))))

(defn- offered-groups
  "The code points of the supported_groups extension of the ClientHello in
   the handshake payload `v`, in order."
  [v]
  ;; message type, length, version and random take 38 bytes; the session
  ;; id, the cipher suites and the compression methods follow
  (let [suites (+ 39 (nth v 38))
        compression (+ suites 2 (at16 v suites))
        groups (get (extensions v (+ compression 1 (nth v compression))) 10)]
    (mapv #(at16 groups %) (range 2 (count groups) 2))))

(defn- check-offered-groups!
  "The groups of the TLS connections kajero opens: a sync from an https S3
   endpoint on loopback, whose ClientHello is read before the connection is
   closed. The sync fails and tries again, so connections are taken until
   it ends. The binary has its groups from its build and ignores
   JDK_JAVA_OPTIONS, which hands them to a kajero on a JVM."
  [run env tmp]
  (with-open [listener (java.net.ServerSocket. 0 50 (java.net.InetAddress/getByName "127.0.0.1"))]
    (let [hello (promise)
          _ (future
              (try
                (while true
                  (with-open [s (.accept listener)]
                    (.setSoTimeout s 10000)
                    (try (deliver hello (offered-groups (:payload (read-record (.getInputStream s)))))
                         (catch Exception e (deliver hello (str "no readable ClientHello: " (ex-message e)))))))
                ;; closing the listener ends the loop
                (catch java.io.IOException _ nil)))
          target (str (fs/create-dir (fs/path tmp "offered-groups")))
          senv (-> env
                   (dissoc "KAJERO_DIR" "AWS_SESSION_TOKEN" "AWS_PROFILE")
                   (assoc "KAJERO_S3_ENDPOINT" (str "https://127.0.0.1:" (.getLocalPort listener))
                          "KAJERO_S3_REGION" "us-east-1" "AWS_ACCESS_KEY_ID" "smoke" "AWS_SECRET_ACCESS_KEY" "smoke"
                          "JDK_JAVA_OPTIONS" (str "-Djdk.tls.namedGroups=" (str/join "," (map first named-groups)))))
          proc (run {:env senv :out :string :err :string} "sync" "s3://smoke/notes" target "--dry-run")
          ended (deref proc 60000 nil)
          offered (deref hello 0 nil)]
      (check! ended "a sync from an S3 endpoint that closes every connection ends")
      (check! (= (map second named-groups) offered)
              "a TLS connection kajero opens offers" (str/join ", " (map first named-groups))
              (when-not (= (map second named-groups) offered)
                (str "but offered " (pr-str offered) " " (:err ended)))))))

(def ^:private retry-random
  "The random of a ServerHello that is a HelloRetryRequest (RFC 8446, 4.1.3)."
  "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

(defn- answer-to-group
  "What the TLS listener on loopback `port` answers a TLS 1.3 ClientHello
   that lists only the group `code` and brings no key share, so that no
   cryptography is needed here: [:retry group] from a listener that
   supports the group and asks for its share, [:alert description] from one
   that does not."
  [port code]
  (let [extension (fn [type body] (concat (u16 type) (u16 (count body)) body))
        exts (concat (extension 43 [2 3 4])                        ; supported_versions: TLS 1.3
                     (extension 10 (concat [0 2] (u16 code)))      ; supported_groups
                     (extension 13 [0 6 4 3 5 3 8 4])              ; signature_algorithms
                     (extension 51 [0 0]))                         ; key_share: none
        body (concat [3 3] (repeatedly 32 #(rand-int 256))
                     [0]                                           ; session id
                     [0 4 0x13 1 0x13 2]                           ; cipher suites
                     [1 0]                                         ; compression methods
                     (u16 (count exts)) exts)
        message (concat [1 0] (u16 (count body)) body)]
    (with-open [s (java.net.Socket. "127.0.0.1" (int port))]
      (.setSoTimeout s 10000)
      (doto (.getOutputStream s)
        (.write (byte-array (map unchecked-byte (concat [22 3 1] (u16 (count message)) message))))
        (.flush))
      (let [{:keys [type payload]} (read-record (.getInputStream s))]
        (cond
          (= 21 type) [:alert (second payload)]
          (= retry-random (str/join (map #(format "%02x" %) (subvec payload 6 38))))
          ;; the session id, the cipher suite and the compression method
          ;; stand before the extensions
          [:retry (at16 (get (extensions payload (+ 39 (nth payload 38) 3)) 51) 0)]
          :else [:record type])))))

(defn- check-tls!
  "The TLS check: serve with a certificate of its own on loopback, made
   for the run with openssl, answers its pages and its operator listener
   over https, and both accept SecP384r1MLKEM1024. Skipped with a line
   when openssl is missing."
  [run env tmp]
  (let [cert (str (fs/path tmp "tls-cert.pem"))
        key (str (fs/path tmp "tls-key.pem"))
        made (try (p/shell {:out :string :err :string :continue true}
                           "openssl" "req" "-x509" "-newkey" "ec" "-pkeyopt" "ec_paramgen_curve:P-256" "-nodes"
                           "-keyout" key "-out" cert "-days" "1" "-subj" "/CN=127.0.0.1"
                           "-addext" "subjectAltName=IP:127.0.0.1")
                  (catch Exception _ nil))]
    (if-not (and made (zero? (:exit made)))
      (println "smoke: skipped: TLS, since openssl could not make a certificate")
      (let [_ (fs/set-posix-file-permissions key "rw-------")
            port (free-port)
            ops-port (free-port)
            insecure (http/client {:ssl-context {:insecure true}})
            get-tls (fn [url] (try (http/get url {:client insecure :throw false :timeout 1000})
                                   (catch Exception _ nil)))
            server (run {:env (-> env
                                  (dissoc "KAJERO_DIR")
                                  (assoc "KAJERO_DB" (str (fs/path tmp "notes-tls.db"))
                                         "KAJERO_PORT" (str port) "KAJERO_OPS_PORT" (str ops-port)
                                         "KAJERO_TLS_CERT" cert "KAJERO_TLS_KEY" key))
                         :out :inherit :err :inherit}
                        "serve")
            until (+ (System/currentTimeMillis) 60000)
            health (loop []
                     (let [r (get-tls (str "https://127.0.0.1:" ops-port "/healthz"))]
                       (cond
                         (= 200 (:status r)) r
                         (not (p/alive? server)) (fail! "serve with TLS ended with" (:exit @server))
                         (> (System/currentTimeMillis) until) r
                         :else (do (Thread/sleep 100) (recur)))))]
        (check! (= 200 (:status health)) "serve with TLS answers /healthz on its operator listener over https")
        (check! (= 200 (:status (get-tls (str "https://127.0.0.1:" port "/")))) "and its pages over https")
        (check! (nil? (try (http/get (str "http://127.0.0.1:" port "/") {:throw false :timeout 1000})
                           (catch Exception _ nil)))
                "and nothing in plain text")
        (let [[group code] (first named-groups)]
          (doseq [[what p] [["its pages" port] ["its operator listener" ops-port]]
                  :let [answer (answer-to-group p code)]]
            (check! (= [:retry code] answer) "and accepts" group "on" what
                    (when-not (= [:retry code] answer) (pr-str answer)))))
        (p/destroy server)
        (deref server 10000 nil)))))

(defn- check-composite-records!
  "A copy of the notebook of test/golden/composite-records, one record of
   each kind with an ML-DSA-87 and P-384 signature: the kajero under test
   judges every one, and a changed record as bad."
  [run env tmp]
  (let [dir (fs/path tmp "composite-records")
        _ (fs/copy-tree (fs/path "test" "golden" "composite-records") dir)
        cenv (assoc env "KAJERO_DIR" (str (fs/path dir "notes")) "KAJERO_ACTORS" (str (fs/path dir "actors")))
        verify (fn []
                 (let [{:keys [exit out err]} @(run {:env cenv :out :string :err :string} "store" "verify")]
                   {:exit exit :report (edn/read-string out) :err err}))]
    (let [{:keys [exit report err]} (verify)]
      (check! (and (zero? exit) (= {:mldsa87-p384 4} (:schemes report)))
              "store verify judges a composite signature of each kind of record as verified" (pr-str report) err))
    (let [page (fs/file (first (fs/glob (fs/path dir "notes" "pages") "*.edn.sig")))
          sig (fs/read-all-bytes page)
          i (- (alength sig) 1)]
      (aset-byte sig i (unchecked-byte (bit-xor 1 (aget sig i))))
      (fs/write-bytes page sig)
      (let [{:keys [exit report err]} (verify)]
        (check! (and (= 1 exit) (= {:mldsa87-p384 3} (:schemes report)) (= {:bad-signature 1 :verified 3} (:signatures report)))
                "and one with a changed byte as bad" (pr-str report) err)))))

(defn- check-git-evidence!
  "The git evidence checks: a SQLite notebook whose evidence configuration
   names a clone made for the run."
  [run env tmp]
  (let [repo (str (fs/path tmp "evidence-repo"))
        config (str (fs/path tmp "evidence.edn"))
        genv {"GIT_CONFIG_GLOBAL" "/dev/null" "GIT_CONFIG_NOSYSTEM" "1"
              "GIT_AUTHOR_NAME" "smoke" "GIT_AUTHOR_EMAIL" "smoke@example.invalid"
              "GIT_COMMITTER_NAME" "smoke" "GIT_COMMITTER_EMAIL" "smoke@example.invalid"}
        git (fn [& args] (:out (apply p/shell {:dir repo :extra-env genv :out :string :err :string} "git" args)))
        _ (fs/create-dirs repo)
        _ (git "init" "-q" "-b" "main")
        _ (spit (str (fs/path repo "README")) "evidence\n")
        _ (git "add" "README")
        _ (git "commit" "-q" "-m" "evidence")
        commit (str/trim (git "rev-parse" "HEAD"))
        missing (apply str (repeat 40 "e"))
        _ (spit config (pr-str {:git {:repositories {"smoke/evidence" {:path repo :branch "main"}}}}))
        nenv (-> env
                 (dissoc "KAJERO_DIR")
                 (assoc "KAJERO_DB" (str (fs/path tmp "notes-evidence.db")) "KAJERO_EVIDENCE" config))
        cite (fn [c]
               (let [{:keys [exit out err]} @(run {:env nenv :out :string :err :string}
                                                  "write" "Git evidence" "--label" "kind=fact" "--label" "system=smoke-evidence"
                                                  "--evidence" (str "git:smoke/evidence@" c))
                     id (when (zero? exit) (:entry (edn/read-string out)))
                     _ (check! (string? id) "the CLI wrote an entry citing a commit" err)
                     got @(run {:env nenv :out :string :err :string} "get" id "--verify")]
                 (:evidence-checks (edn/read-string (:out got)))))]
    (let [[c] (cite commit)]
      (check! (= "verified" (some-> (:verification c) name)) "get --verify reads a commit the clone holds as verified"
              (pr-str c)))
    (let [[c] (cite missing)]
      (check! (= "failed" (some-> (:verification c) name)) "and one it does not hold as failed" (pr-str c)))))

(defn- check-retired-key!
  "The end of a signing key: a notebook and a key of its own, whose line
   gets a valid-before at the second of the record it signed."
  [run env tmp]
  (let [retiree (keypair! tmp "retiree")
        actors (str (fs/path tmp "allowed_signers_retired"))
        grant! (fn [options] (spit actors (str (:actor retiree) " namespaces=\"kajero\"" options " " (:public retiree) "\n")))
        nenv (assoc env "KAJERO_DIR" (str (fs/path tmp "notes-retired")) "KAJERO_ACTORS" actors
                    "KAJERO_ACTOR" (:actor retiree) "KAJERO_KEY" (:key retiree))
        kajero (fn [& args] @(apply run {:env nenv :out :string :err :string} args))
        write #(kajero "write" % "--label" "kind=fact")
        read-entry #(edn/read-string (:out (kajero "get" %)))
        _ (grant! "")
        {:keys [exit out err]} (write "Before the end")
        id (when (zero? exit) (:entry (edn/read-string out)))
        _ (check! (string? id) "the CLI wrote an entry with a key that is about to end" err)
        end (.truncatedTo (java.time.Instant/parse (:at (read-entry id))) java.time.temporal.ChronoUnit/SECONDS)]
    (grant! (str ",valid-before=\"" (str/replace (str end) #"[-:T]" "") "\""))
    (while (not (.isAfter (java.time.Instant/now) (.plusSeconds end 1))) (Thread/sleep 50))
    (let [got (read-entry id)]
      (check! (= "verified" (some-> (:signature got) name)) "a record signed before its key ended reads as verified"
              (pr-str (:signature got))))
    (let [{:keys [exit err]} (write "After the end")]
      (check! (= 1 exit) "and the ended key signs no new record" err))))

(defn- check-rechecks!
  "The re-checks: a SQLite notebook whose KAJERO_RECHECKS lists one check
   running test(1), first through `recheck run`, then on serve's schedule."
  [run env tmp human]
  (let [test-bin (first (filter #(fs/executable? %) ["/usr/bin/test" "/bin/test"]))
        checker (keypair! tmp "rechecker")
        actors (str (fs/path tmp "allowed_signers_rechecks"))
        dir (str (fs/path tmp "rechecks"))
        config (str (fs/path dir "rechecks.edn"))
        _ (spit actors (str (:actor human) " " (:public human) "\n"
                            (:actor checker) " namespaces=\"kajero\" " (:public checker) "\n"))
        _ (fs/create-dirs dir {:posix-file-permissions "rwx------"})
        _ (fs/create-file config {:posix-file-permissions "rw-------"})
        _ (spit config (pr-str {:kajero/rechecks 1 :actor (:actor checker) :key (:key checker) :tick-ms 1000
                                :checks {"equals" {:argv [test-bin {:param "a"} "=" {:param "b"}]
                                                   :params {"a" {:re "[a-z]+"} "b" {:re "[a-z]+"}}}}}))
        renv (-> env
                 (dissoc "KAJERO_DIR")
                 (assoc "KAJERO_DB" (str (fs/path tmp "notes-rechecks.db")) "KAJERO_ACTORS" actors
                        "KAJERO_RECHECKS" config))
        write (fn [a b]
                (let [{:keys [exit out err]} @(run {:env renv :out :string :err :string}
                                                   "write" (str "the words " a " and " b " are the same")
                                                   "--label" "kind=fact" "--label" "recheck=equals"
                                                   "--label" (str "recheck.a=" a) "--label" (str "recheck.b=" b))]
                  (when-not (zero? exit) (fail! "the CLI did not write an entry naming a re-check:" err))
                  (:entry (edn/read-string out))))
        observed (fn [id]
                   (->> (edn/read-string (:out @(run {:env renv :out :string :err :string} "history" id)))
                        (filter #(and (= :observation (:kind %)) (= (:actor checker) (:actor %))))))
        same (write "same" "same")
        differ (write "one" "two")]
    (let [{:keys [exit out err]} @(run {:env renv :out :string :err :string} "recheck" "run")
          runs (when (zero? exit) (:runs (edn/read-string out)))]
      (check! (= {same :held differ :failed} (into {} (map (juxt :entry :outcome)) runs))
              "kajero recheck run ran test(1) and judged held and failed" out err))
    (let [[o] (observed same)]
      (check! (and (= "held" (:outcome o)) (= :verified (keyword (name (:signature o)))))
              "the held observation is signed by the re-check actor" (pr-str o)))
    (check! (= ["failed"] (map :outcome (observed differ))) "and the failed one recorded")
    (let [scheduled (write "later" "later")
          port (free-port)
          server (run {:env (assoc renv "KAJERO_PORT" (str port)) :out :string :err :string} "serve")]
      (check! (wait-for server (str "http://127.0.0.1:" port "/healthz") 60000) "serve started with re-checks")
      (let [until (+ (System/currentTimeMillis) 60000)]
        (loop []
          (cond
            (seq (observed scheduled)) (check! true "serve's scheduler recorded the re-check of a new entry")
            (> (System/currentTimeMillis) until) (fail! "serve's scheduler recorded nothing within 60 s")
            :else (do (Thread/sleep 500) (recur)))))
      (p/destroy server)
      (let [out (str (:out (deref server 10000 nil)))]
        (check! (re-find #"scan budget \d+ permits \(from heap \d+ MB\)" out)
                "the start line names the scan budget the heap gives" out)))
    (let [scheduled (write "apart" "apart")
          notebooks (str (fs/path dir "notebooks.edn"))
          _ (fs/create-file notebooks {:posix-file-permissions "rw-------"})
          _ (spit notebooks (pr-str {:kajero/notebooks 1
                                     :notebooks [{:name "checked" :db (renv "KAJERO_DB") :actors actors
                                                  :rechecks config}]}))
          port (free-port)
          server (run {:env (-> (apply dissoc renv (filter #(str/starts-with? % "KAJERO_") (keys renv)))
                                (assoc "KAJERO_NOTEBOOKS" notebooks "KAJERO_PORT" (str port)))
                       :out :string :err :string}
                      "serve")]
      (check! (wait-for server (str "http://127.0.0.1:" port "/healthz") 60000)
              "serve started several notebooks, one with re-checks")
      (let [until (+ (System/currentTimeMillis) 60000)]
        (loop []
          (cond
            (seq (observed scheduled)) (check! true "the notebook's own scheduler recorded the re-check")
            (> (System/currentTimeMillis) until) (fail! "the notebook's scheduler recorded nothing within 60 s")
            :else (do (Thread/sleep 500) (recur)))))
      (p/destroy server)
      (deref server 10000 nil))))

(defn- run-checks
  "Every check, run with `command` in the temporary directory `tmp`;
   each process started is added to `procs`."
  [command tmp procs skills-dir]
  (let [notes (str (fs/path tmp "notes"))
        human (keypair! tmp "human")
        agent (keypair! tmp "agent")
        courier (keypair! tmp "courier")
        verifier (checkpoint-key! command tmp)
        actors (str (fs/path tmp "allowed_signers"))
        token-file (str (fs/path tmp "mcp-token"))
        token-store (str (fs/path tmp "mcp-tokens.edn"))
        courier-file (str (fs/path tmp "courier.token"))
        metrics-file (str (fs/path tmp "metrics-token"))
        token (apply str (repeatedly 48 #(rand-nth "0123456789abcdef")))
        metrics-token (apply str (repeatedly 48 #(rand-nth "0123456789abcdef")))
        port (free-port)
        base (str "http://127.0.0.1:" port)
        env (merge (into {} (System/getenv))
                   {"KAJERO_DIR" notes "KAJERO_SIGNING" "required" "KAJERO_ACTORS" actors
                    "KAJERO_ACTOR" (:actor human) "KAJERO_KEY" (:key human)})
        run (fn [opts & args]
              (let [proc (apply p/process (merge {:dir (str tmp) :extra-env {} :env env} opts) (concat command args))]
                (swap! procs conj proc)
                proc))]
    (spit actors (str (:actor human) " " (:public human) "\n" (:actor agent) " " (:public agent) "\n"
                      (:actor courier) " namespaces=\"kajero\" " (:public courier) "\n"))
    ;; a per-agent token, written to a file and never printed
    (let [{:keys [exit out err]} @(run {:env (assoc env "KAJERO_MCP_TOKENS" token-store) :out :string :err :string}
                                       "token" "issue" (:actor courier) "--key" (:key courier)
                                       "--token-file" courier-file)]
      (check! (zero? exit) "kajero token issue wrote a token for" (:actor courier) err)
      (check! (not (str/includes? out (str/trim (slurp courier-file)))) "and did not print it"))
    ;; serve refuses a token file its group or others can read
    (fs/create-file token-file {:posix-file-permissions "rw-------"})
    (spit token-file token)
    (fs/create-file metrics-file {:posix-file-permissions "rw-------"})
    (spit metrics-file metrics-token)
    ;; serve, with the pages and MCP on /mcp
    (let [server (run {:env (assoc env "KAJERO_PORT" (str port) "KAJERO_MCP_TOKEN_FILE" token-file
                                   "KAJERO_MCP_TOKENS" token-store
                                   "KAJERO_METRICS_TOKEN_FILE" metrics-file
                                   "KAJERO_MCP_ACTOR" (:actor agent) "KAJERO_MCP_KEY" (:key agent)
                                   "KAJERO_CHECKPOINT_KEY" (:key verifier))
                       :out :inherit :err :inherit}
                      "serve")
          entry (do
                  (check! (wait-for server (str base "/") 60000) "serve answered GET / with 200")
                  (let [url (str base "/mcp")
                        {:keys [session body]} (rpc url token nil {:jsonrpc "2.0" :id 1 :method "initialize"
                                                                   :params {:protocolVersion "2025-06-18"}})
                        _ (check! (= "kajero" (get-in body [:result :serverInfo :name])) "MCP initialize over HTTP")
                        tools (get-in (rpc url token session {:jsonrpc "2.0" :id 2 :method "tools/list"}) [:body :result :tools])
                        _ (check! (some #(= "kajero_write" (:name %)) tools) "MCP tools/list names kajero_write")
                        listed (check-skills! "MCP over HTTP:" (:result body)
                                              (fn [msg] (:body (rpc url token session msg)))
                                              skills-dir (:actor agent))
                        _ (check-skills! "MCP 2026-07-28 over HTTP:"
                                         (:result (modern-rpc url token {:jsonrpc "2.0" :id 100 :method "server/discover"}))
                                         (fn [msg] (modern-rpc url token msg))
                                         skills-dir (:actor agent))
                        listing (str (fs/path tmp "skills-list.json"))
                        _ (spit listing (json/generate-string listed))
                        verified @(run {:out :string :err :string} "skill" "verify" listing "--root" skills-dir)
                        _ (check! (zero? (:exit verified)) "kajero skill verify accepts the served listing and the repository's files"
                                  (:out verified) (:err verified))
                        written (tool url token session 3 "kajero_write"
                                      {:title "Smoke test entry" :body "Written by dev/smoke.clj.\n\n- [x] written\n- [ ] rendered"
                                       :labels {:kind "fact" :system "smoke"}
                                       :evidence ["dev/smoke.clj"]
                                       :data_edn "[{:host \"w-1\" :cpus 8}]"})
                        id (:entry written)
                        _ (check! (string? id) "MCP kajero_write wrote entry" id)
                        found (tool url token session 4 "kajero_search" {:selector "label:system=smoke ~smoke"})
                        _ (check! (= [id] (map :entry (:entries found))) "MCP kajero_search found it")
                        got (tool url token session 5 "kajero_get" {:entry id})]
                    (check! (and (= "verified" (:signature got)) (= (:actor agent) (:actor got)))
                            "MCP kajero_get reads it as verified, written by" (:actor got))
                    (check! (= [{:host "w-1" :cpus 8}] (edn/read-string (:data_edn got))) "the data came back as written")
                    (let [ctoken (str/trim (slurp courier-file))
                          csession (:session (rpc url ctoken nil {:jsonrpc "2.0" :id 1 :method "initialize"
                                                                  :params {:protocolVersion "2025-06-18"}}))
                          cid (:entry (tool url ctoken csession 2 "kajero_write"
                                            {:title "Courier entry" :labels {:kind "fact" :system "smoke-courier"}
                                             :body (str "Builds on [[" id "]], not on [[" unknown-ref "]].")
                                             :evidence ["dev/smoke.clj"]}))
                          cgot (tool url ctoken csession 3 "kajero_get" {:entry cid})
                          refused (http/post url {:throw false
                                                  :headers {"Authorization" (str "Bearer kajero_000000000000_" (subs ctoken 20))
                                                            "Content-Type" "application/json"}
                                                  :body "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"})]
                      (check! (and (= "verified" (:signature cgot)) (= (:actor courier) (:actor cgot)))
                              "a per-agent token writes as its own actor, verified:" (:actor cgot))
                      (check! (= 401 (:status refused)) "an unknown per-agent token is refused with 401")
                      (let [{:keys [status body]} (http/get (str base "/e/" cid) {:throw false})]
                        (check! (= 200 status) "the page of an entry citing others renders")
                        (check! (str/includes? body (str "<a rel=\"nofollow\" href=\"/e/" id "\">[[" id "]]</a>"))
                                "it links a reference to an entry of the notebook to that entry's page")
                        (check! (str/includes? body (str "[[" unknown-ref "]] <em>(unavailable)</em>"))
                                "and marks a reference to no entry of it as unavailable")))
                    (let [{:keys [status body]} (http/get (str base "/e/" id) {:throw false})]
                      (check! (= 200 status) "the entry page renders")
                      (check! (and (str/includes? body "<input type=\"checkbox\" disabled=\"\" checked=\"\"> written")
                                   (str/includes? body "<input type=\"checkbox\" disabled=\"\"> rendered"))
                              "the entry page renders its task list as disabled checkboxes"))
                    (let [until (+ (System/currentTimeMillis) 30000)
                          status (loop [i 6]
                                   (let [status (tool url token session i "kajero_checkpoint" {})]
                                     (if (or (= "ready" (get-in status [:warm-up :state]))
                                             (> (System/currentTimeMillis) until))
                                       status
                                       (do (Thread/sleep 100) (recur (inc i))))))]
                      (check! (and (:enabled? status) (:signing? status)) "MCP kajero_checkpoint reports checkpoints signed"
                              (pr-str status))
                      (check! (= "ready" (get-in status [:warm-up :state])) "the checkpoint warm-up ended"
                              (pr-str status)))
                    (let [health (http/get (str base "/healthz") {:throw false})
                          ready (http/get (str base "/readyz") {:throw false})
                          unauthorized (http/get (str base "/metrics") {:throw false})
                          scraped (http/get (str base "/metrics") {:throw false
                                                                   :headers {"Authorization" (str "Bearer " metrics-token)}})]
                      (check! (= [200 "ok\n"] [(:status health) (:body health)]) "GET /healthz answers ok")
                      (check! (and (= 200 (:status ready)) (str/includes? (:body ready) "tokens ok"))
                              "GET /readyz answers ready with the token store read" (:body ready))
                      (check! (= 401 (:status unauthorized)) "GET /metrics without its token is refused with 401")
                      (check! (and (= 200 (:status scraped))
                                   (str/includes? (:body scraped) (str "kajero_mcp_requests_total{actor=\"" (:actor agent) "\"}"))
                                   (str/includes? (:body scraped) "kajero_mcp_tool_calls_total{tool=\"kajero_write\",outcome=\"ok\"}")
                                   (str/includes? (:body scraped) "kajero_auth_refusals_total{reason=\"unknown\"} 1"))
                              "GET /metrics with its token counts requests by actor, tool calls and token refusals")
                      (check! (not-any? #(str/includes? (:body scraped) %) ["Smoke test entry" "Courier entry" token metrics-token])
                              "the metrics hold no title and no token"))
                    id))
          ;; a check that failed above leaves serve to the cleanup
          _ (p/destroy server)
          _ (check! (= 143 (:exit @server)) "serve stopped on SIGTERM with 143")]
      (let [{:keys [exit out err]} @(run {:env (assoc env "KAJERO_CHECKPOINT_PUBKEY" (:public verifier))
                                          :out :string :err :string}
                                         "checkpoint")
            latest (when (zero? exit) (:latest (edn/read-string out)))]
        (check! (= 2 (:leaves latest)) "serve ran its shutdown hooks on SIGTERM: its last checkpoint holds both entries"
                (pr-str latest) err)
        (check! (= "mldsa87-p384" (:key-type (edn/read-string out))) "kajero checkpoint reports the composite key type" out))
        ;; the stdio MCP server
      (let [requests (concat [{:jsonrpc "2.0" :id 1 :method "initialize" :params {:protocolVersion "2025-06-18"}}
                              {:jsonrpc "2.0" :id 101 :method "skills/list" :params {}}]
                             (map-indexed (fn [i f]
                                            {:jsonrpc "2.0" :id (+ 1000 i) :method "resources/read"
                                             :params {:uri (str "skill://kajero/" (fs/relativize (fs/path skills-dir "kajero") f))}})
                                          (->> (fs/glob (fs/path skills-dir "kajero") "**") (filter fs/regular-file?))))
            mcp (run {:in (str/join (map #(str (json/generate-string %) "\n") requests))
                      :out :string :err :string}
                     "mcp")
            {:keys [exit out err]} (deref mcp 60000 nil)
            answers (some->> out str/split-lines (mapv #(json/parse-string % true)))
            answer (some #(when (= 1 (:id %)) %) answers)
            call (stdio-replies requests answers)]
        (check! (and (zero? exit) (= "kajero" (get-in answer [:result :serverInfo :name])))
                "the stdio MCP server answered initialize and ended with stdin" (when-not (zero? exit) err))
        (check-skills! "MCP over stdio:" (:result answer) call skills-dir (:actor human)))
      (let [requests (map modern
                          (concat [{:jsonrpc "2.0" :id 100 :method "server/discover"}
                                   {:jsonrpc "2.0" :id 101 :method "skills/list" :params {}}]
                                  (map-indexed (fn [i f]
                                                 {:jsonrpc "2.0" :id (+ 1000 i) :method "resources/read"
                                                  :params {:uri (str "skill://kajero/" (fs/relativize (fs/path skills-dir "kajero") f))}})
                                               (->> (fs/glob (fs/path skills-dir "kajero") "**") (filter fs/regular-file?)))))
            {:keys [exit out err]} (deref (run {:in (str/join (map #(str (json/generate-string %) "\n") requests))
                                                :out :string :err :string}
                                               "mcp")
                                          60000 nil)
            answers (some->> out str/split-lines (mapv #(json/parse-string % true)))
            discovered (some #(when (= 100 (:id %)) %) answers)
            call (stdio-replies requests answers)]
        (check! (and (zero? exit) (some #{"2026-07-28"} (get-in discovered [:result :supportedVersions])))
                "the stdio MCP server answered server/discover" (when-not (zero? exit) err))
        (check-skills! "MCP 2026-07-28 over stdio:" (:result discovered) call skills-dir (:actor human)))
        ;; the command line
      (let [{:keys [exit out err]} @(run {:out :string :err :string} "search" "label:system=smoke")
            found (when (zero? exit) (edn/read-string out))]
        (check! (= [entry] (map :entry found)) "the CLI search found the entry" err))
        ;; a native executable would take these for itself unless it is
        ;; built not to parse runtime options; the command line reads a
        ;; positional starting with - only after --
      (let [title "-Dorg.sqlite.lib.path=/nonexistent -XX:+PrintGC"
            {:keys [exit out err]} @(run {:out :string :err :string} "write" "--label" "kind=fact"
                                         "--label" "system=smoke-args" "--" title)
            id (when (zero? exit) (:entry (edn/read-string out)))
            got (when id (edn/read-string (:out @(run {:out :string :err :string} "get" id))))]
        (check! (= title (:title got)) "an argument beginning with -D reached the CLI as the title" err))
      (let [{:keys [exit out err]} @(run {:out :string :err :string} "labels")]
        (check! (and (zero? exit) (str/includes? out "smoke")) "the CLI labels lists system=smoke" err))
        ;; a SQLite notebook bound to a tik store, written from the command
        ;; line: copies of the tik stores in dev/smoke-tik, one file-backed
        ;; and one SQLite-backed, each holding one signed ticket at :done
      (doseq [[backend known] [["file" "42dc530c-ef7d-41e4-a14c-45c55e3b29e6"]
                               ["sqlite" "6eaaeb75-4581-4447-a636-1f57f1c7ba15"]]]
        (let [store (fs/path tmp (str "tik-" backend))
              _ (fs/copy-tree (fs/path "dev" "smoke-tik" backend) store)
              unknown "00000000-0000-4000-8000-000000000002"
              sqlite (-> env
                         (dissoc "KAJERO_DIR")
                         (assoc "KAJERO_DB" (str (fs/path tmp (str "notes-" backend ".db")))
                                "KAJERO_TIK_ROOT" (str store)))
              write (fn [ticket]
                      @(run {:env sqlite :out :string :err :string}
                            "write" "SQLite smoke entry" "--body" "On SQLite." "--label" "kind=fact"
                            "--label" "system=smoke" "--evidence" (str "tik:" ticket)))
              what (str "(" backend " tik store)")]
          (let [{:keys [exit out err]} (write known)
                id (when (zero? exit) (:entry (edn/read-string out)))]
            (check! (string? id) "the CLI wrote to SQLite citing a ticket tik knows" what err)
            (let [{:keys [out err]} @(run {:env sqlite :out :string :err :string} "get" id)
                  got (edn/read-string out)]
              (check! (= :verified (keyword (name (:signature got)))) "it reads from SQLite as verified" what err)
              ;; A plain get never waits for tik, but the background worker
              ;; starts before the ticket is derived and may finish first on
              ;; a fast machine, so either answer keeps the contract: pending
              ;; with no stage, or verified with the stage tik derives.
              (check! (contains? #{[{:ticket known :title "Smoke ticket" :process "citation" :verification :pending}]
                                   [{:ticket known :title "Smoke ticket" :process "citation" :verification :verified :current ["done"]}]}
                                 (:tickets got))
                      "a plain get shows the ticket's title at once, with a stage only once verified" what (pr-str (:tickets got))))
            (let [{:keys [out err]} @(run {:env sqlite :out :string :err :string} "get" id "--verify")
                  got (edn/read-string out)]
              (check! (= [{:ticket known :title "Smoke ticket" :current ["done"] :process "citation" :verification :verified}]
                         (:tickets got))
                      "get --verify shows the stage tik derives, verified" what (str (pr-str (:tickets got)) err))))
          (let [{:keys [exit err]} (write unknown)]
            (check! (and (= 1 exit) (str/includes? err unknown)) "a citation of a ticket tik does not know is refused" what))))
        ;; a revision changed after it was signed
      (let [file (fs/file (first (fs/glob (fs/file notes "entries" entry "revisions") "sha256-*.edn")))]
        (spit file (str/replace (slurp file) "Smoke test entry" "Tampered entry"))
        (let [{:keys [exit out err]} @(run {:out :string :err :string} "get" entry)
              got (when (zero? exit) (edn/read-string out))]
          (check! (= "Tampered entry" (:title got)) "the CLI reads the changed revision" err)
          (check! (= :bad-signature (keyword (name (:signature got)))) "it reads as bad-signature"))
        (let [pinned (assoc env "KAJERO_CHECKPOINT_PUBKEY" (:public verifier))
              {:keys [exit out err]} @(run {:env pinned :out :string :err :string} "checkpoint")
              status (when (zero? exit) (edn/read-string out))
              found @(run {:env pinned :out :string :err :string} "search" "missing-records")]
          (check! (and (:latest status) (= 1 (:missing status))) "the CLI reports the signed revision as missing" err)
          (check! (= [entry] (map :entry (edn/read-string (:out found)))) "missing-records finds its entry" (:err found))))
      (check-composite-records! run env tmp)
      (check-oidc-login! run env tmp)
      (check-offered-groups! run env tmp)
      (check-tls! run env tmp)
      (check-git-evidence! run env tmp)
      (check-retired-key! run env tmp)
      (check-rechecks! run env tmp human))
    (println "smoke: every check held")))

(defn -main
  "Runs every check against the kajero command, the binary target/kajero
   unless given: 0 when every check held, 1 when one failed."
  [& command]
  (let [;; kajero runs in the temporary directory, so a relative path to
        ;; the program or its jar is resolved against the directory smoke
        ;; started in
        command (map #(if (fs/exists? %) (str (fs/absolutize %)) %) (or (seq command) ["target/kajero"]))
        parent (System/getenv "KAJERO_SMOKE_TMPDIR")
        tmp (fs/create-temp-dir (cond-> {:prefix "kajero-smoke"} parent (assoc :dir parent)))
        run-state {:done (atom false) :procs (atom []) :tmp tmp}]
    ;; SIGTERM and SIGINT end smoke through the shutdown hooks
    (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable (fn [] (cleanup! run-state))))
    (try
      (run-checks command tmp (:procs run-state) (str (fs/absolutize "skills")))
      0
      (catch Exception e
        (binding [*out* *err*]
          (println "smoke: FAILED:" (or (ex-message e) (str (class e)))))
        1)
      (finally (cleanup! run-state)))))

(System/exit (apply -main *command-line-args*))

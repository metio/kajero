;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.tokens-test
  (:require [briko.digest :as digest]
            [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.mcp :as mcp]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.tokens :as tokens]
            [kajero.verify :as verify]
            [kajero.web :as web]))

(use-fixtures :each temp/each)

(defn- set-mode!
  [path mode]
  (java.nio.file.Files/setPosixFilePermissions (java.nio.file.Path/of (str path) (make-array String 0))
                                               (java.nio.file.attribute.PosixFilePermissions/fromString mode)))

(defn- mode-of [path]
  (java.nio.file.attribute.PosixFilePermissions/toString
   (java.nio.file.Files/getPosixFilePermissions (java.nio.file.Path/of (str path) (make-array String 0))
                                                (make-array java.nio.file.LinkOption 0))))

(defn- setup
  "Two agents with their own keys, an actors file granting each its key,
   and the path of a token store not yet created; nil without ssh-keygen."
  []
  (when-let [ka (keys/key-file)]
    (let [kb (keys/key-file)
          dir (temp/temp-dir)]
      {:ka ka :kb kb
       :actors (keys/write-actors! (str dir "/actors") [["agent-a" ka] ["agent-b" kb]])
       :store (str dir "/tokens.edn")})))

(defn- issue! [{:keys [store actors]} actor key]
  (tokens/issue! store {:actor actor :key key :actors actors}))

(defn- authenticator [{:keys [store actors]} & [legacy]]
  (tokens/authenticator {:store (tokens/source store) :legacy legacy
                         :verifier (verify/verifier actors)}))

(defn- bearer [token] (str "Bearer " token))

;; ------------------------------------------------------------ tokens

(deftest a-token-is-random-prefixed-and-a-valid-bearer-token
  (let [{:keys [id token]} (tokens/mint)
        other (tokens/mint)]
    (is (re-matches #"[0-9a-f]{12}" id))
    (is (str/starts-with? token (str "kajero_" id "_")))
    (is (re-matches #"[A-Za-z0-9._~+/-]+=*" token) "an RFC 6750 b64token")
    (is (>= (count token) 60))
    (is (not= token (:token other)))
    (is (= (tokens/digest-of token) (str "sha256:" (digest/sha256-hex token))))))

(deftest the-store-keeps-only-a-digest-of-each-token
  (when-let [s (setup)]
    (let [{:keys [token id]} (issue! s "agent-a" (:ka s))
          text (slurp (:store s))
          stored (edn/read-string text)]
      (is (not (str/includes? text token)) "the token itself is never written")
      (is (not (str/includes? text (subs token (- (count token) 20)))) "nor any tail of it")
      (is (= (tokens/digest-of token) (:digest (first (:tokens stored)))))
      (is (= id (:id (first (:tokens stored)))))
      (is (= "rw-------" (mode-of (:store s))) "the store is the owner's alone")
      (is (= 1 (:kajero/token-store stored))))))

(deftest issuing-needs-a-key-the-actors-file-grants-to-the-actor
  (when-let [s (setup)]
    (testing "a key granted to somebody else"
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not grant"
                            (issue! s "agent-a" (:kb s)))))
    (testing "an actor the actors file does not name, so no key of its own"
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not grant"
                            (issue! s "agent-c" (:ka s)))))
    (testing "no key at all"
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"signing key"
                            (tokens/issue! (:store s) {:actor "agent-a" :actors (:actors s)}))))
    (testing "no actors file"
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"KAJERO_ACTORS"
                            (tokens/issue! (:store s) {:actor "agent-a" :key (:ka s)}))))
    (testing "an actor with whitespace"
      (is (thrown? clojure.lang.ExceptionInfo (issue! s "agent a" (:ka s)))))
    (is (not (.exists (java.io.File. ^String (:store s)))) "no refused issue creates the store")))

(deftest the-store-is-refused-unless-it-is-the-owners-alone-and-well-formed
  (when-let [s (setup)]
    (issue! s "agent-a" (:ka s))
    (set-mode! (:store s) "rw-r-----")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"owner only" (tokens/read-store (:store s))))
    (set-mode! (:store s) "rw-------")
    (is (= 1 (count (:tokens (tokens/read-store (:store s))))))
    (spit (:store s) "{:kajero/token-store 1 :tokens [#=(java.lang.System/exit 1)]}")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"not readable EDN" (tokens/read-store (:store s))))
    (spit (:store s) "{:kajero/token-store 1 :tokens [{:id \"x\"}]}")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not fit its schema" (tokens/read-store (:store s))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not exist"
                          (tokens/read-store (str (temp/temp-dir) "/none.edn"))))))

(deftest listing-and-revoking-keep-the-record-and-never-show-a-digest
  (when-let [s (setup)]
    (let [a (issue! s "agent-a" (:ka s))
          b (issue! s "agent-b" (:kb s))
          revoked (tokens/revoke! (:store s) (:id a) {:reason "left the team"})
          listed (tokens/listing (:store s))]
      (is (= :revoked (:status revoked)))
      (is (= "left the team" (:revoked-reason revoked)))
      (is (= [(:id a) (:id b)] (map :id listed)))
      (is (= [:revoked :live] (map :status listed)) "revoking one leaves the other alone")
      (is (not-any? :digest listed))
      (is (not-any? :token listed))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"was revoked" (tokens/revoke! (:store s) (:id a) {})))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"holds no token" (tokens/revoke! (:store s) "000000000000" {}))))))

;; ------------------------------------------------------------ authenticating

(deftest two-agents-authenticate-as-their-own-actors
  (when-let [s (setup)]
    (let [a (issue! s "agent-a" (:ka s))
          b (issue! s "agent-b" (:kb s))
          auth (authenticator s)]
      (is (= {:writer {:actor "agent-a" :key (:key a)} :id (:id a)} (auth (bearer (:token a)))))
      (is (= {:writer {:actor "agent-b" :key (:key b)} :id (:id b)} (auth (bearer (:token b)))))
      (is (= "agent-a" (get-in (auth (str "bearer  " (:token a))) [:writer :actor])) "the scheme ignores case"))))

(deftest unknown-malformed-and-revoked-tokens-are-refused
  (when-let [s (setup)]
    (let [a (issue! s "agent-a" (:ka s))
          b (issue! s "agent-b" (:kb s))
          auth (authenticator s)
          forged (str "kajero_" (:id a) "_" (subs (:token (tokens/mint)) 20))]
      (is (= {:refused :no-token} (auth nil)))
      (is (= {:refused :no-token} (auth (str "Basic " (:token a)))))
      (is (= {:refused :unknown} (auth (bearer (:token (tokens/mint))))))
      (is (= {:refused :unknown} (auth (bearer forged))) "a known id with a wrong secret is unknown")
      (tokens/revoke! (:store s) (:id a) {})
      (is (= {:refused :revoked :id (:id a) :actor "agent-a"} (auth (bearer (:token a))))
          "revocation applies to the next request, without a restart")
      (is (= "agent-b" (get-in (auth (bearer (:token b))) [:writer :actor])) "the other agent is untouched"))))

(deftest a-token-whose-actor-has-no-granted-key-is-refused
  (when-let [s (setup)]
    (let [a (issue! s "agent-a" (:ka s))
          b (issue! s "agent-b" (:kb s))
          auth (authenticator s)]
      (is (some? (:writer (auth (bearer (:token a))))))
      ;; the actors file drops agent-a's line: its key is nobody's now
      (Thread/sleep 10)
      (keys/write-actors! (:actors s) [["agent-b" (:kb s)]])
      (is (= {:refused :key-not-granted :id (:id a) :actor "agent-a"} (auth (bearer (:token a)))))
      (is (= "agent-b" (get-in (auth (bearer (:token b))) [:writer :actor]))))))

(deftest a-token-of-a-retired-key-is-refused
  (when-let [s (setup)]
    (let [a (issue! s "agent-a" (:ka s))
          auth (authenticator s)]
      (is (some? (:writer (auth (bearer (:token a))))))
      (spit (:actors s) (str (str/replace (keys/actors-line "agent-a" (:ka s)) "\"kajero\"" "\"kajero\",valid-before=\"20260101000000Z\"") "\n"))
      (is (= :key-not-granted (:refused (auth (bearer (:token a))))))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not grant" (issue! s "agent-a" (:ka s)))))))

(deftest an-unreadable-store-admits-no-token-but-the-legacy-one
  (when-let [s (setup)]
    (let [a (issue! s "agent-a" (:ka s))
          legacy-token (str/join (repeat 40 "q"))
          auth (authenticator s {:token legacy-token :writer {:actor "claude" :key nil}})]
      (is (= "agent-a" (get-in (auth (bearer (:token a))) [:writer :actor])))
      (is (= {:writer {:actor "claude" :key nil} :id :legacy} (auth (bearer legacy-token)))
          "the single token of KAJERO_MCP_TOKEN_FILE keeps working beside the store")
      (set-mode! (:store s) "rw-rw-rw-")
      (let [r (auth (bearer (:token a)))]
        (is (= :store-unreadable (:refused r)) "the server fails closed")
        (is (not (str/includes? (tokens/refusal-line r) (:token a)))))
      (is (= :legacy (:id (auth (bearer legacy-token))))))))

(deftest every-live-record-is-compared-in-constant-time
  (when-let [s (setup)]
    (let [a (issue! s "agent-a" (:ka s))
          b (issue! s "agent-b" (:kb s))
          c (issue! s "agent-b" (:kb s))
          recs (tokens/records (tokens/source (:store s)))
          calls (atom 0)
          real digest/constant-time=]
      (with-redefs [digest/constant-time= (fn [x y] (swap! calls inc) (real x y))]
        (doseq [t [a b c]]
          (reset! calls 0)
          (is (= (:id t) (:id (tokens/match recs (:token t)))))
          (is (= 3 @calls) "no early exit: the first record costs as many comparisons as the last"))
        (reset! calls 0)
        (is (nil? (tokens/match recs (:token (tokens/mint)))))
        (is (= 3 @calls))))))

;; ------------------------------------------------------------ over /mcp

(defn- post [handler token body & [headers]]
  (handler {:method "POST"
            :headers (merge (when token {"authorization" (bearer token)}) headers)
            :body (json/generate-string body)}))

(defn- session! [handler token]
  (get-in (post handler token {:jsonrpc "2.0" :id 0 :method "initialize"
                               :params {:protocolVersion "2025-11-25"}})
          [:headers "Mcp-Session-Id"]))

(defn- write-call [title]
  {:jsonrpc "2.0" :id 1 :method "tools/call"
   :params {:name "kajero_write" :arguments {:title title :labels {"kind" "fact"}}}})

(defn- endpoint [nb s logged]
  (mcp/http-endpoint nb {:authenticate (authenticator s) :port 7270 :log #(swap! logged conj %)}))

(deftest agents-over-mcp-write-signed-as-their-own-actors
  (when-let [s (setup)]
    (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :actors (:actors s) :signing :required})
          a (issue! s "agent-a" (:ka s))
          b (issue! s "agent-b" (:kb s))
          logged (atom [])
          handler (endpoint nb s logged)
          sa (session! handler (:token a))
          sb (session! handler (:token b))
          ra (post handler (:token a) (write-call "from a") {"mcp-session-id" sa})
          rb (post handler (:token b) (write-call "from b") {"mcp-session-id" sb})]
      (is (= 200 (:status ra)))
      (is (= 200 (:status rb)))
      (is (= "agent-a" (:kajero/actor ra)) "the request log learns the actor")
      (let [written (map #(k/entry nb (:entry %)) (k/search nb "label:kind=fact"))]
        (is (= {"from a" "agent-a" "from b" "agent-b"} (into {} (map (juxt :title :actor)) written)))
        (is (= [:verified :verified] (map :signature written))
            "each write verifies against the actors file as its own actor"))
      (testing "a session belongs to the agent that opened it"
        (is (= 404 (:status (post handler (:token b) (write-call "b in a's session") {"mcp-session-id" sa}))))
        (is (= 2 (count (k/search nb "label:kind=fact"))) "nothing was written")))))

(deftest refused-tokens-get-one-answer-and-a-log-line-without-the-token
  (when-let [s (setup)]
    (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :actors (:actors s)})
          a (issue! s "agent-a" (:ka s))
          unknown (:token (tokens/mint))
          logged (atom [])
          handler (endpoint nb s logged)
          err (java.io.StringWriter.)
          answers (binding [*err* err]
                    (let [u (post handler unknown (write-call "u"))
                          none (post handler nil (write-call "n"))
                          _ (tokens/revoke! (:store s) (:id a) {})
                          r (post handler (:token a) (write-call "r"))]
                      [u none r]))]
      (is (= [401 401 401] (map :status answers)))
      (is (apply = (map :body answers)) "unknown, missing and revoked read alike to the client")
      (is (every? #(= "Bearer" (get-in % [:headers "WWW-Authenticate"])) answers))
      (is (= ["mcp: refused a bearer token: unknown"
              "mcp: refused a bearer token: no-token"
              (str "mcp: refused a bearer token: revoked (token " (:id a) " of agent-a)")]
             (map :msg @logged)))
      (is (= [["unknown" nil nil] ["no-token" nil nil] ["revoked" (:id a) "agent-a"]]
             (map (juxt :reason :token-id :actor) @logged))
          "the event's fields carry the reason, token id and actor")
      (doseq [t [unknown (:token a)]]
        (is (not-any? #(str/includes? (pr-str %) t) @logged))
        (is (not (str/includes? (str err) t)))
        (is (not-any? #(str/includes? (str (:body %)) t) answers)))
      (is (empty? (k/search nb "label:kind=fact"))))))

(deftest a-foreign-origin-is-refused-before-the-token-is-looked-at
  (when-let [s (setup)]
    (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :actors (:actors s)})
          a (issue! s "agent-a" (:ka s))
          logged (atom [])
          handler (endpoint nb s logged)]
      (is (= 403 (:status (post handler (:token a) (write-call "x") {"origin" "http://evil.example"}))))
      (is (empty? @logged)))))

;; ------------------------------------------------------------ configuration

(deftest the-server-reads-the-store-and-the-legacy-token-file
  (when-let [s (setup)]
    (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :actors (:actors s)})
          token-file (str (temp/temp-dir) "/mcp-token")
          legacy (str/join (repeat 40 "z"))]
      (spit token-file (str legacy "\n"))
      (set-mode! token-file "rw-------")
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not exist"
                            (web/mcp-config nb {"KAJERO_MCP_TOKENS" (:store s)}))
          "a missing store fails the start")
      (let [a (issue! s "agent-a" (:ka s))
            cfg (web/mcp-config nb {"KAJERO_MCP_TOKENS" (:store s) "KAJERO_MCP_TOKEN_FILE" token-file
                                    "KAJERO_MCP_ACTOR" "claude" "KAJERO_ACTOR" "seb"})]
        (is (= "agent-a" (get-in ((:authenticate cfg) (bearer (:token a))) [:writer :actor])))
        (is (= "claude" (get-in ((:authenticate cfg) (bearer legacy)) [:writer :actor])))
        (is (= "claude" (get-in cfg [:sign-as :actor])) "the manifest is signed as the MCP actor when set"))
      (let [cfg (web/mcp-config nb {"KAJERO_MCP_TOKENS" (:store s) "KAJERO_ACTOR" "seb"})]
        (is (= "seb" (get-in cfg [:sign-as :actor])) "else as the pages' actor")
        (is (= {:refused :unknown} ((:authenticate cfg) (bearer legacy))) "no token file, no legacy token"))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"KAJERO_MCP_TOKENS or KAJERO_MCP_TOKEN_FILE"
                            (web/mcp-config nb {})))
      (is (= #{"http" "mcp"} (web/surfaces nil true))))))

(deftest the-command-line-prints-a-new-token-once
  (when-let [s (setup)]
    (let [env {"KAJERO_MCP_TOKENS" (:store s) "KAJERO_ACTORS" (:actors s)}
          issued (cli/token-command env ["issue" "agent-a" "--key" (:ka s) "--note" "ci runner"])
          listed (cli/token-command env ["list"])
          out (str (temp/temp-dir) "/agent-b.token")
          to-file (cli/token-command env ["issue" "agent-b" "--key" (:kb s) "--token-file" out])
          auth (authenticator s)]
      (is (str/starts-with? (:token issued) "kajero_"))
      (is (= "ci runner" (:note issued)))
      (is (not-any? #(or (:token %) (:digest %)) listed) "listing never shows a token again")
      (is (nil? (:token to-file)) "a token written to a file is not printed")
      (is (= out (:token-file to-file)))
      (is (= "rw-------" (mode-of out)))
      (is (= "agent-b" (get-in (auth (bearer (str/trim (slurp out)))) [:writer :actor])))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"exists"
                            (cli/token-command env ["issue" "agent-b" "--key" (:kb s) "--token-file" out])))
      (is (= :revoked (:status (cli/token-command env ["revoke" (:id issued) "--reason" "rotated"]))))
      (is (= {:refused :revoked :id (:id issued) :actor "agent-a"} (auth (bearer (:token issued)))))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"KAJERO_MCP_TOKENS"
                            (cli/token-command {} ["list"]))))))

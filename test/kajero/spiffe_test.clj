;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.spiffe-test
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.jwt :as jwt]
            [kajero.mcp :as mcp]
            [kajero.metrics :as metrics]
            [kajero.notebooks :as notebooks]
            [kajero.spiffe :as spiffe]
            [kajero.test-keys :as keys]
            [kajero.test-oidc :as oidc]
            [kajero.test-temp :as temp]
            [kajero.tokens :as tokens]
            [kajero.verify :as verify]
            [kajero.web :as web])
  (:import (java.nio.file Files LinkOption Path)
           (java.nio.file.attribute PosixFilePermissions)))

(use-fixtures :each temp/each)

(def ^:private td "metio.example")
(def ^:private audience "https://kajero.example/mcp")
(def ^:private now 1800000000)

(defn- sid [s] (str "spiffe://" td "/" s))

(defn- path-of ^Path [p] (Path/of (str p) (make-array String 0)))

(defn- set-mode! [path mode]
  (Files/setPosixFilePermissions (path-of path) (PosixFilePermissions/fromString mode)))

(defn- private-file!
  "Writes `content` (a string or bytes) to `path`, owner-only."
  [path content]
  (if (string? content)
    (spit (str path) content)
    (Files/write (path-of path) ^bytes content ^"[Ljava.nio.file.OpenOption;" (make-array java.nio.file.OpenOption 0)))
  (set-mode! path "rw-------")
  (str path))

(defn- svid-jwk [k] (assoc (:jwk k) "use" "jwt-svid"))

(defn- bundle-bytes
  "The bytes of a SPIFFE bundle of the key pairs `ks` at `sequence`, with
   `extra` keys beside them."
  ^bytes [ks sequence & [extra]]
  (.getBytes ^String (json/generate-string (cond-> {"keys" (into (mapv svid-jwk ks) extra)}
                                             sequence (assoc "spiffe_sequence" sequence)))
             "UTF-8"))

(defn- refusal [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

;; ------------------------------------------------------------ the bundle

(def ^:private k256 (oidc/key-pair :ec "k256"))
(def ^:private k384 (oidc/key-pair :ec384 "k384"))

(deftest a-bundle-yields-its-jwt-svid-keys
  (let [x509 {"use" "x509-svid" "kty" "RSA" "n" "AQAB" "e" "AQAB"}
        b (spiffe/parse-bundle (bundle-bytes [k256 k384] 7 [x509]))]
    (is (= 7 (:sequence b)))
    (is (= [["k256" "ES256" "P-256"] ["k384" "ES384" "P-384"]] (map (juxt :kid :alg :crv) (:keys b)))
        "the x509-svid key is ignored")
    (is (re-matches #"sha256:[0-9a-f]{64}" (:digest b)))))

(deftest a-bundle-that-is-not-a-trust-root-is-refused-whole
  (let [refused? #(= :spiffe/bad-bundle (refusal (fn [] (spiffe/parse-bundle %))))
        b #(.getBytes ^String (json/generate-string %) "UTF-8")
        rsa (oidc/key-pair :rsa "rsa")
        okp (oidc/key-pair :ed25519 "okp")]
    (is (refused? (b {"spiffe_sequence" 1})) "no keys")
    (is (refused? (bundle-bytes [k256] nil)) "no spiffe_sequence")
    (is (refused? (bundle-bytes [k256] -1)) "a negative sequence")
    (is (refused? (bundle-bytes [k256] 1.5)) "a sequence that is no integer")
    (is (refused? (bundle-bytes [] 1 [{"use" "x509-svid" "kty" "EC"}])) "no jwt-svid key")
    (is (refused? (bundle-bytes [] 1 [(dissoc (svid-jwk k256) "kid")])) "a key without kid")
    (is (refused? (bundle-bytes [k256 (assoc-in k384 [:jwk "kid"] "k256")] 1)) "a duplicate kid")
    (is (refused? (bundle-bytes [rsa] 1)) "an RSA key")
    (is (refused? (bundle-bytes [okp] 1)) "an OKP key")
    (is (refused? (bundle-bytes [] 1 [(assoc (svid-jwk k256) "alg" "ES384")])) "ES384 on P-256")
    (is (refused? (.getBytes "{\"keys\":[],\"keys\":[],\"spiffe_sequence\":1}" "UTF-8")) "a duplicate JSON key")
    (is (refused? (byte-array (inc spiffe/max-bundle-bytes) (byte 32))) "more than 1 MiB")))

(deftest the-bundle-source-rereads-and-refuses-what-others-can-reach
  (let [d (temp/temp-dir)
        p (private-file! (str d "/bundle.json") (bundle-bytes [k256] 1))
        src (spiffe/source p spiffe/read-bundle)]
    (is (= ["k256"] (map :kid (:keys (spiffe/current src)))))
    (Thread/sleep 10)
    (private-file! p (bundle-bytes [k384] 2))
    (is (= ["k384"] (map :kid (:keys (spiffe/current src)))) "a changed file is read again")
    (set-mode! p "rw-r--r--")
    (is (= :spiffe/insecure-file (refusal #(spiffe/current src))) "0644 is refused")
    (set-mode! p "rw-------")
    (let [link (str d "/link.json")]
      (Files/createSymbolicLink (path-of link) (path-of p) (make-array java.nio.file.attribute.FileAttribute 0))
      (is (= :spiffe/insecure-file (refusal #(spiffe/read-bundle link))) "a link is refused"))
    (let [open (str (temp/temp-dir) "/open")]
      (Files/createDirectory (path-of open) (make-array java.nio.file.attribute.FileAttribute 0))
      (private-file! (str open "/bundle.json") (bundle-bytes [k256] 1))
      (set-mode! open "rwxrwx---")
      (is (= :spiffe/insecure-file (refusal #(spiffe/read-bundle (str open "/bundle.json"))))
          "a group-writable directory is refused"))))

;; ------------------------------------------------------------ the principal map

(defn- principals-text [ps & [extra]]
  (pr-str (merge {:kajero/principals 1 :trust-domain td :principals ps} extra)))

(deftest a-principal-map-is-closed-and-names-each-id-and-actor-once
  (let [p {:spiffe-id (sid "agent/a") :actor "agent-a" :key "/keys/a" :svid-only true}
        parse #(spiffe/parse-principals "p.edn" %)
        refused? #(= :spiffe/bad-principals (refusal (fn [] (parse %))))]
    (is (= p (get-in (parse (principals-text [p])) [:by-id (sid "agent/a")])))
    (is (refused? (principals-text [(assoc p :colour "red")])) "an unknown key")
    (is (refused? (principals-text [p] {:extra 1})) "an unknown key of the map")
    (is (refused? (principals-text [(assoc p :spiffe-id "spiffe://other.example/agent/a")])) "another trust domain")
    (doseq [bad ["agent//a" "agent/./a" "agent/../a" "agent/a/" ""]]
      (is (refused? (principals-text [(assoc p :spiffe-id (sid bad))])) (str "the segment of " bad)))
    (is (refused? (principals-text [p (assoc p :actor "agent-b")])) "a duplicate SPIFFE ID")
    (is (refused? (principals-text [p (assoc p :spiffe-id (sid "agent/b"))])) "a duplicate actor")
    (is (refused? (principals-text [(assoc p :key " ")])) "a blank key")
    (is (refused? "#=(java.lang.System/exit 1)") "no reader evaluation")))

;; ------------------------------------------------------------ the SVID check

(def ^:private principals
  (spiffe/parse-principals "p.edn" (principals-text [{:spiffe-id (sid "agent/a") :actor "agent-a" :key "/keys/a"}])))

(defn- claims [& {:as over}]
  (merge {"aud" [audience] "sub" (sid "agent/a") "iat" now "exp" (+ now 300)} over))

(defn- with-header
  "`token` with its header replaced by `header`, its signature kept."
  [token header]
  (let [[_ c s] (str/split token #"\.")]
    (str (jwt/b64url-encode (.getBytes ^String (json/generate-string header) "UTF-8")) "." c "." s)))

(defn- check [token & [bundle]]
  (spiffe/check-svid token {:bundle (or bundle (spiffe/parse-bundle (bundle-bytes [k256 k384] 1)))
                            :principals principals :audience audience :now (constantly now)}))

(deftest an-svid-is-checked-cheapest-first-and-mapped-only-once-it-verifies
  (testing "accepted"
    (is (= {:spiffe-id (sid "agent/a") :iat now :exp (+ now 300)}
           (dissoc (check (oidc/sign k256 (claims))) :principal)))
    (is (= "agent-a" (:actor (:principal (check (oidc/sign k256 (claims "aud" audience)))))) "aud as a string")
    (is (:principal (check (oidc/sign k384 (claims)))) "an ES384 key")
    (is (:principal (check (oidc/sign k256 (claims "iat" (+ now 60) "exp" (+ now 300))))) "iat 60 s ahead")
    (is (:principal (check (oidc/sign k256 (claims "iat" (- now 400) "exp" (- now 59))))) "exp 59 s past"))
  (testing "refused"
    (let [hs (oidc/sign-hmac (oidc/public-bytes k256) (claims) {"kid" "k256"})
          rsa (oidc/key-pair :rsa "k256")]
      (doseq [[reason token why]
              [[:svid-malformed "a.b" "two parts"]
               [:svid-malformed (str/join (repeat 8193 "a")) "too long"]
               [:svid-malformed "e30.e30.@@" "not base64url"]
               [:svid-malformed (oidc/unsigned (claims)) "an empty signature"]
               [:svid-refused (with-header (oidc/sign k256 (claims)) {"alg" "none" "kid" "k256"}) "alg none"]
               [:svid-refused hs "HS256"]
               [:svid-refused (oidc/sign rsa (claims)) "RS256"]
               [:svid-refused (oidc/sign k256 (claims) {"crit" ["x"]}) "crit"]
               [:svid-refused (oidc/sign k256 (claims) {"typ" "at+jwt"}) "typ"]
               [:svid-unknown-key (oidc/sign k256 (claims) {"kid" nil}) "no kid"]
               [:svid-unknown-key (oidc/sign k256 (claims) {"kid" "nope"}) "an unknown kid"]
               [:svid-unknown-key (oidc/sign k256 (claims) {"kid" "k384"}) "a P-384 key named for ES256"]
               [:svid-bad-signature (oidc/sign (assoc (oidc/key-pair :ec "k256") :kid "k256") (claims)) "a bad signature"]
               [:svid-audience (oidc/sign k256 (claims "aud" [audience "https://other.example/mcp"])) "two audiences"]
               [:svid-audience (oidc/sign k256 (claims "aud" "https://other.example/mcp")) "the wrong audience"]
               [:svid-time (oidc/sign k256 (dissoc (claims) "exp")) "no exp"]
               [:svid-time (oidc/sign k256 (dissoc (claims) "iat")) "no iat"]
               [:svid-time (oidc/sign k256 (claims "iat" (+ now 61) "exp" (+ now 300))) "iat 61 s ahead"]
               [:svid-time (oidc/sign k256 (claims "iat" (- now 400) "exp" (- now 61))) "exp 61 s past"]
               [:svid-time (oidc/sign k256 (claims "iat" now "exp" (+ now 901))) "a lifetime of 901 s"]
               [:svid-time (oidc/sign k256 (claims "nbf" (+ now 120))) "nbf ahead"]
               [:svid-issuer (oidc/sign k256 (claims "iss" "spiffe://other.example")) "a foreign iss"]
               [:svid-subject (oidc/sign k256 (claims "sub" "spiffe://other.example/agent/a")) "another trust domain"]
               [:svid-subject (oidc/sign k256 (claims "sub" (sid "agent/../a"))) "a sub with .."]]]
        (is (= {:refused reason} (check token)) why))
      (is (= {:refused :svid-unmapped :spiffe-id (sid "agent/b")}
             (check (oidc/sign k256 (claims "sub" (sid "agent/b")))))
          "an unmapped sub is named, since its signature verified"))))

;; ------------------------------------------------------------ the authenticator

(defn- bearer [token] (str "Bearer " token))

(deftest the-legacy-token-is-compared-first-whatever-its-shape
  (let [legacy (str (str/join (repeat 20 "a")) "." (str/join (repeat 20 "b")) "." (str/join (repeat 20 "c")))
        calls (atom 0)
        auth (tokens/authenticator {:legacy {:token legacy :writer {:actor "claude" :key nil}}
                                    :svid (fn [_] (swap! calls inc) {:refused :svid-malformed})})]
    (is (= {:writer {:actor "claude" :key nil} :id :legacy :auth :legacy} (auth (bearer legacy))))
    (is (zero? @calls) "a legacy token of JWS shape never reaches the SVID check")
    (is (= {:refused :svid-malformed} (auth (bearer "x.y.z"))))
    (is (= {:refused :unknown} ((tokens/authenticator {}) (bearer "x.y.z"))) "without SVIDs a JWS is unknown")))

(defn- svid-setup
  "An actors file granting agent-a and agent-b their keys, a token store
   holding a token of each, a bundle and a principal map naming agent-a
   with `principal-extra`; nil without ssh-keygen."
  [& [principal-extra]]
  (when-let [ka (keys/key-file)]
    (let [kb (keys/key-file)
          d (temp/temp-dir)
          actors (keys/write-actors! (str d "/actors") [["agent-a" ka] ["agent-b" kb]])
          store (str d "/tokens.edn")
          ta (tokens/issue! store {:actor "agent-a" :key ka :actors actors})
          tb (tokens/issue! store {:actor "agent-b" :key kb :actors actors})
          bundle (private-file! (str d "/bundle.json") (bundle-bytes [k256] 1))
          pmap (private-file! (str d "/principals.edn")
                              (principals-text [(merge {:spiffe-id (sid "agent/a") :actor "agent-a" :key ka}
                                                       principal-extra)]))
          env {"KAJERO_SPIFFE_BUNDLE" bundle "KAJERO_SPIFFE_PRINCIPALS" pmap "KAJERO_SPIFFE_AUDIENCE" audience}
          cfg (spiffe/settings env nil)
          verifier (verify/verifier actors)]
      {:ka ka :kb kb :actors actors :store store :ta ta :tb tb :bundle bundle :principals pmap :env env
       :verifier verifier :cfg cfg
       :auth (fn [& [legacy]]
               (tokens/authenticator (merge {:store (tokens/source store) :legacy legacy :verifier verifier}
                                            (spiffe/authenticator-options cfg verifier {:now (constantly now)}))))})))

(deftest an-svid-authenticates-as-its-principal-beside-tokens
  (when-let [{:keys [auth ta tb store bundle ka] :as s} (svid-setup)]
    (let [a (auth)
          svid (oidc/sign k256 (claims))]
      (is (= {:writer {:actor "agent-a" :key ka} :id :svid :auth :svid
              :svid {:spiffe-id (sid "agent/a") :iat now :exp (+ now 300)}}
             (a (bearer svid))))
      (is (= :token (:auth (a (bearer (:token ta))))))
      (testing "a store that cannot be read does not lock SVIDs out"
        (set-mode! store "rw-rw-rw-")
        (is (= :store-unreadable (:refused (a (bearer (:token ta))))))
        (is (= :svid (:auth (a (bearer svid)))))
        (set-mode! store "rw-------"))
      (testing "a bundle that cannot be read does not lock tokens out"
        (set-mode! bundle "rw-rw-rw-")
        (is (= :bundle-unreadable (:refused (a (bearer svid)))))
        (is (= "agent-b" (get-in (a (bearer (:token tb))) [:writer :actor])))
        (set-mode! bundle "rw-------"))
      (testing "a principal whose key the actors file does not grant"
        (Thread/sleep 10)
        (keys/write-actors! (:actors s) [["agent-b" (:kb s)]])
        (is (= {:refused :key-not-granted :actor "agent-a" :spiffe-id (sid "agent/a")} (a (bearer svid))))))))

(deftest svid-only-refuses-the-tokens-of-its-actor
  (when-let [{:keys [auth ta tb]} (svid-setup {:svid-only true})]
    (let [legacy (str/join (repeat 40 "q"))
          a (auth {:token legacy :writer {:actor "agent-a" :key nil}})]
      (is (= {:refused :svid-only :id (:id ta) :actor "agent-a"} (a (bearer (:token ta)))))
      (is (= {:refused :svid-only :id :legacy :actor "agent-a"} (a (bearer legacy))) "the legacy token too")
      (is (= :token (:auth (a (bearer (:token tb))))) "another actor's token keeps working")
      (is (= :svid (:auth (a (bearer (oidc/sign k256 (claims))))))))))

;; ------------------------------------------------------------ over /mcp

(defn- post [handler token body & [headers]]
  (handler {:method "POST"
            :headers (merge (when token {"authorization" (bearer token)}) headers)
            :body (json/generate-string body)}))

(defn- session! [handler token]
  (get-in (post handler token {:jsonrpc "2.0" :id 0 :method "initialize" :params {:protocolVersion "2025-11-25"}})
          [:headers "Mcp-Session-Id"]))

(defn- write-call [title]
  {:jsonrpc "2.0" :id 1 :method "tools/call"
   :params {:name "kajero_write" :arguments {:title title :labels {"kind" "fact"}}}})

(deftest an-svid-writes-signed-as-its-principal-over-mcp
  (when-let [{:keys [actors ta auth bundle]} (svid-setup)]
    (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :actors actors :signing :required})
          reg (metrics/registry)
          logged (atom [])
          handler (mcp/http-endpoint nb {:authenticate (auth) :port 7270 :metrics reg :log #(swap! logged conj %)})
          first-svid (oidc/sign k256 (claims))
          second-svid (oidc/sign k256 (claims "iat" (- now 10)))
          sid1 (session! handler first-svid)]
      (is (= 200 (:status (post handler second-svid (write-call "by svid") {"mcp-session-id" sid1})))
          "two SVIDs of one principal share one server and its sessions")
      (let [[e] (map #(k/entry nb (:entry %)) (k/search nb "label:kind=fact"))]
        (is (= ["agent-a" :verified] [(:actor e) (:signature e)])))
      (post handler (:token ta) {:jsonrpc "2.0" :id 2 :method "ping"})
      (let [answers [(post handler (oidc/sign k256 (claims "sub" (sid "agent/b"))) (write-call "u"))
                     (post handler (oidc/sign (assoc (oidc/key-pair :ec "k256") :kid "k256") (claims)) (write-call "b"))
                     (post handler "kajero_000000000000_nope" (write-call "t"))]]
        (is (= [401 401 401] (map :status answers)))
        (is (apply = (map :body answers)) "every refusal answers the same body"))
      (is (= [["svid-unmapped" (sid "agent/b")] ["svid-bad-signature" nil] ["unknown" nil]]
             (map (juxt :reason :spiffe-id) @logged))
          "only a verified SVID is named in the log")
      (let [text (metrics/text reg)]
        (is (str/includes? text "kajero_mcp_requests_total{actor=\"agent-a\",auth=\"svid\"} 2"))
        (is (str/includes? text "kajero_mcp_requests_total{actor=\"agent-a\",auth=\"token\"} 1"))
        (is (str/includes? text "kajero_auth_refusals_total{reason=\"svid-unmapped\"} 1"))
        (is (str/includes? text "kajero_auth_refusals_total{reason=\"svid-bad-signature\"} 1")))
      (testing "a key dropped from the bundle is refused on the next request"
        (Thread/sleep 10)
        (private-file! bundle (bundle-bytes [k384] 2))
        (is (= 401 (:status (post handler first-svid {:jsonrpc "2.0" :id 3 :method "ping"}))))))))

;; ------------------------------------------------------------ configuration

(deftest the-three-settings-come-together-and-the-audience-is-canonical
  (when-let [{:keys [env]} (svid-setup)]
    (let [refused #(refusal (fn [] (spiffe/settings %1 %2)))]
      (is (nil? (spiffe/settings {} nil)))
      (doseq [v (keys env)]
        (is (= :spiffe/incomplete (refused (dissoc env v) nil)) (str "without " v)))
      (doseq [a ["https://Kajero.example/mcp" "https://kajero.example:443/mcp" "https://kajero.example/mcp/"
                 "http://kajero.example/mcp" "https://u@kajero.example/mcp" "https://kajero.example/mcp?x=1"
                 "https://kajero.example/other"]]
        (is (= :spiffe/bad-audience (refused (assoc env "KAJERO_SPIFFE_AUDIENCE" a) nil)) a))
      (is (= "http://127.0.0.1:7270/mcp" (:audience (spiffe/settings (assoc env "KAJERO_SPIFFE_AUDIENCE" "http://127.0.0.1:7270/mcp") nil))))
      (is (= :spiffe/bad-audience (refused (assoc env "KAJERO_SPIFFE_AUDIENCE" "https://h.example/n/beta/mcp") "alpha")))
      (is (= "https://h.example/kajero/n/alpha/mcp"
             (:audience (spiffe/settings (assoc env "KAJERO_SPIFFE_AUDIENCE" "https://h.example/kajero/n/alpha/mcp") "alpha")))
          "a prefix of a reverse proxy is allowed"))))

(deftest a-notebook-with-only-a-bundle-serves-mcp
  (when-let [{:keys [env actors]} (svid-setup)]
    (let [nb (k/notebook {:path (str (temp/temp-dir) "/notes.db") :actors actors})
          cfg (web/mcp-config nb (assoc env "KAJERO_SPIFFE_AUDIENCE" "https://h.example/n/alpha/mcp") "alpha")]
      (is (:svid? cfg))
      (is (= ["skills" "spiffe"] (map first (:checks cfg))))
      (is (true? ((second (second (:checks cfg)))))))
    (is (= #{"http" "mcp"} (web/surfaces nil true)))
    (is (re-find #"KAJERO_SPIFFE_BUNDLE" (try (web/surfaces "mcp" false) "" (catch Exception e (ex-message e)))))))

(deftest notebooks-may-share-a-bundle-but-not-a-principal-map
  (let [spec {:name "alpha" :db "/x/a.db" :actors "/x/actors" :spiffe-bundle "/x/bundle.json"
              :spiffe-principals "/x/p.edn" :spiffe-audience "https://h.example/n/alpha/mcp"}
        env (notebooks/env-of spec {})]
    (is (= "/x/bundle.json" (env "KAJERO_SPIFFE_BUNDLE")))
    (is (= "https://h.example/n/alpha/mcp" (env "KAJERO_SPIFFE_AUDIENCE")))
    (is (= [["store" "/x/a.db"] ["actors file" "/x/actors"] ["principal map" "/x/p.edn"]]
           (notebooks/owned-paths spec env)))
    (is (thrown? clojure.lang.ExceptionInfo (notebooks/check-process! {"KAJERO_SPIFFE_BUNDLE" "/x"})))
    (is (nil? (notebooks/check-apart! [{:name "alpha" :paths [["store" "/x/a.db"]]}
                                       {:name "beta" :paths [["store" "/x/b.db"]]}]))
        "a bundle is not among the paths kept apart")))

;; ------------------------------------------------------------ kajero spiffe pin

(defn- pin [path args & [stdin]]
  (with-in-str (or stdin "")
    (cli/spiffe-command {"KAJERO_SPIFFE_BUNDLE" path} (cons "pin" args))))

(defn- input! [bs] (private-file! (str (temp/temp-dir) "/in.json") bs))

(deftest pinning-follows-the-sequence
  (let [d (temp/temp-dir)
        p (str d "/bundle.json")
        mode #(PosixFilePermissions/toString (Files/getPosixFilePermissions (path-of p) (make-array LinkOption 0)))
        b1 (bundle-bytes [k256] 5)]
    (is (= {:bundle p :outcome :pinned :sequence 5 :kids ["k256"] :digest (:digest (spiffe/parse-bundle b1))}
           (pin p [(input! b1)])) "a first pin")
    (is (= "rw-------" (mode)))
    (is (= (seq b1) (seq (Files/readAllBytes (path-of p)))) "the input's bytes, unchanged")
    (let [before (Files/getLastModifiedTime (path-of p) (make-array LinkOption 0))]
      (Thread/sleep 10)
      (is (= :unchanged (:outcome (pin p [(input! (bundle-bytes [k256] 5))]))))
      (is (= before (Files/getLastModifiedTime (path-of p) (make-array LinkOption 0))) "nothing is written"))
    (is (= :spiffe/sequence-conflict (refusal #(pin p [(input! (bundle-bytes [k384] 5))]))))
    (is (= {:outcome :pinned :previous 5 :sequence 6}
           (select-keys (pin p ["-"] (String. (bundle-bytes [k384] 6) "UTF-8")) [:outcome :previous :sequence]))
        "a higher sequence, from stdin")
    (is (= :spiffe/rollback (refusal #(pin p [(input! (bundle-bytes [k256] 4))]))))
    (is (= 6 (:sequence (spiffe/read-bundle p))) "a refused rollback writes nothing")
    (is (= {:outcome :rolled-back :previous 6 :sequence 4}
           (select-keys (pin p ["--rollback" (input! (bundle-bytes [k256] 4))]) [:outcome :previous :sequence])))
    (is (= :spiffe/bad-bundle (refusal #(pin p [(input! (bundle-bytes [k256] nil))]))) "no spiffe_sequence")
    (private-file! p "not json")
    (is (= :spiffe/broken-current (refusal #(pin p [(input! (bundle-bytes [k256] 9))]))))
    (is (= "not json" (slurp p)) "a broken trust root is never overwritten")))

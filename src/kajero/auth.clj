;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.auth
  "People logging in to the pages with OIDC: the routes under /auth/, the
   session cookie, and what a request without a session gets.

   - GET /auth/login starts a login (kajero.oidc) and sends the browser
     to the provider; its `next` parameter, a path of this server, is
     where the browser returns afterwards.
   - GET /auth/callback takes the provider's answer: the state must be a
     login this browser started (kajero.sessions), the code is exchanged
     for an ID token, the token is validated, and its subject must be in
     the users file (kajero.users). Only then is a new session created,
     with a new id whatever cookie the browser brought, so a session id
     planted before the login is worth nothing after it.
   - POST /auth/logout ends the session, and at the provider too when it
     offers RP-initiated logout; GET /auth/logged-out says so.

   The session cookie is `__Host-kajero-session`: HttpOnly, Secure,
   Path=/, no Domain, so no script reads it, it never travels in plain
   text, and no other host can set or overwrite it. SameSite=Lax, because
   the provider's redirect back to the callback is a cross-site
   navigation that must carry the login cookie, and a link to an entry
   pasted into a chat must open logged in; forms are protected by the
   session's CSRF token and the Origin check instead. Strict would send
   the browser back to a logged-out page after every login. The login
   cookie `__Host-kajero-login` has the same attributes and lives for the
   10 minutes a login may take."
  (:require [clojure.string :as str]
            [kajero.jwt :as jwt]
            [kajero.log :as log]
            [kajero.metrics :as metrics]
            [kajero.network :as network]
            [kajero.oidc :as oidc]
            [kajero.sessions :as sessions]
            [kajero.users :as users])
  (:import (java.net URLDecoder URLEncoder)
           (java.nio.charset StandardCharsets)))

(set! *warn-on-reflection* true)

(def session-cookie "__Host-kajero-session")
(def login-cookie "__Host-kajero-login")

(def ^:private cookie-attributes "Path=/; Secure; HttpOnly; SameSite=Lax")

(defn set-cookie
  "The Set-Cookie value of cookie `n` holding `v`; with `max-age-s` it
   expires after that many seconds, 0 deleting it."
  [n v & [max-age-s]]
  (str n "=" v "; " cookie-attributes (when max-age-s (str "; Max-Age=" max-age-s))))

(defn cookie
  "The value of cookie `n` in the Cookie header value `header`, or nil
   when it is absent, when the header was sent more than once, or when
   the cookie is named more than once, since then nobody can tell which
   value the browser meant."
  [header n]
  (when (string? header)
    (let [vs (keep (fn [part]
                     (let [[k v] (str/split (str/trim part) #"=" 2)]
                       (when (= n k) (or v ""))))
                   (str/split header #";"))]
      (when (= 1 (count vs)) (first vs)))))

(def ^:private units {"s" 1000 "m" 60000 "h" 3600000})

(defn parse-duration
  "The milliseconds of `<count><s|m|h>` text `s` of `variable`, such as 30m."
  [variable s]
  (if-let [[_ n unit] (re-matches #"([1-9][0-9]{0,6})([smh])" (str/trim (str s)))]
    (* (parse-long n) (long (units unit)))
    (throw (ex-info (str variable " is <count><s|m|h>, such as 30m, not " (pr-str s))
                    {:reason :kajero.oidc/bad-config}))))

(defn config
  "What the pages need to require logins, from the environment `env`, or
   nil when KAJERO_OIDC_ISSUER is not set. `opts`: :http and :clock for
   kajero.oidc/provider, :clock and the bounds of kajero.sessions/store."
  [env & [opts]]
  (when-let [s (oidc/settings env)]
    {:settings s
     :provider (oidc/provider s (select-keys opts [:http :clock]))
     :sessions (sessions/store (merge (select-keys opts (conj (keys sessions/defaults) :clock))
                                      (when-let [v (env "KAJERO_SESSION_IDLE")] {:idle-ms (parse-duration "KAJERO_SESSION_IDLE" v)})
                                      (when-let [v (env "KAJERO_SESSION_MAX")] {:max-ms (parse-duration "KAJERO_SESSION_MAX" v)})))
     :users (users/source (:users s))}))

(defn guard-config
  "The Host and Origin guard of the pages behind `auth`: its public URL."
  [auth max-bytes]
  (network/public-guard (get-in auth [:settings :public-url]) max-bytes))

;; --------------------------------------------------------------- requests

(defn- enc [s] (URLEncoder/encode (str s) StandardCharsets/UTF_8))

(defn- query-param
  "The value of `n` in the raw query `q`, or nil when absent, malformed or
   given more than once."
  [q n]
  (when (string? q)
    (let [vs (keep (fn [part]
                     (let [[k v] (str/split part #"=" 2)]
                       (when (= n k)
                         (try (URLDecoder/decode (str v) StandardCharsets/UTF_8)
                              (catch IllegalArgumentException _ ::bad)))))
                   (str/split q #"&"))]
      (when (and (= 1 (count vs)) (string? (first vs))) (first vs)))))

(defn safe-next
  "`s` when it is a path of this server to return to after a login: it
   starts with one slash, carries no backslash, control character or
   scheme of its own, and is at most 2048 characters; else /."
  [s]
  (if (and (string? s) (<= 1 (count s) 2048)
           (str/starts-with? s "/") (not (str/starts-with? s "//"))
           (not (re-find #"[\\\x00-\x1f\x7f]" s)))
    s
    "/"))

(defn- session-id [request]
  (cookie (get-in request [:headers "cookie"]) session-cookie))

(defn session
  "The session of `request` under `auth`: {:id :sub :actor :csrf
   :id-token}, or nil. The subject is mapped through the users file again,
   so a subject taken out of it has no session from its next request on,
   and an actor renamed there applies at once."
  [{:keys [sessions] :as auth} request]
  (when-let [id (session-id request)]
    (when-let [s (sessions/lookup sessions id)]
      (if-let [actor (users/actor-of (:users auth) (:sub s))]
        (assoc s :id id :actor actor)
        (do (sessions/end! sessions id) nil)))))

(defn csrf-ok?
  "Whether the form of `request` carries the CSRF token of `session`."
  [session form]
  (jwt/same-text? (:csrf session) (get form "token")))

(defn- page
  "A response the pages render as a notice page."
  [status title message & [headers]]
  {:status status :headers (merge {"Cache-Control" "no-store"} headers) :kajero/page {:title title :message message}})

(defn- redirect [to & [headers]]
  {:status 303 :headers (merge {"Location" to "Cache-Control" "no-store"} headers)})

(defn unauthenticated
  "The answer to a request of the pages without a session: a page is
   sent to the login and returns afterwards, EDN reads get 401, and a
   form post is refused, since its body cannot survive the detour."
  [{:keys [method path query]}]
  (cond
    (str/ends-with? (str path) ".edn")
    {:status 401 :headers {"Content-Type" "application/edn; charset=utf-8" "Cache-Control" "no-store"}
     :body "{:refused \"unauthenticated\" :message \"log in to the pages first\"}"}
    (= "POST" method) (page 401 "Logged out" "Your session has ended; log in again and repeat the change.")
    :else (redirect (str "/auth/login?next=" (enc (safe-next (str path (when query (str "?" query)))))))))

;; ------------------------------------------------------------------ routes

(defn- count-login! [reg outcome]
  (metrics/inc! reg "kajero_logins_total" {:outcome outcome}))

(defn- login-start
  [{:keys [provider sessions]} reg {:keys [query]}]
  (try
    (let [{:keys [url] :as req} (oidc/authorization-request provider)
          binding (sessions/begin-login! sessions (assoc req :next (safe-next (query-param query "next"))))]
      (redirect url {"Set-Cookie" (set-cookie login-cookie binding 600)}))
    (catch clojure.lang.ExceptionInfo e
      (let [reason (or (:reason (ex-data e)) :kajero.oidc/failed)]
        (count-login! reg (name reason))
        (log/emit! {:event "login-refused" :level "warn" :msg (str "login refused: " (name reason) ": " (ex-message e))
                    :reason (name reason)})
        (page 502 "Login unavailable" (str "The identity provider cannot be used: " (ex-message e) "."))))))

(defn- refused-login
  "The page and log line of a login refused for `reason`."
  [reg status reason message & [fields]]
  (count-login! reg (name reason))
  (log/emit! (merge {:event "login-refused" :level "warn" :msg (str "login refused: " (name reason)) :reason (name reason)}
                    fields))
  (page status "Login failed" message {"Set-Cookie" (set-cookie login-cookie "" 0)}))

(defn- callback
  [{:keys [provider sessions] :as auth} reg {:keys [query headers]}]
  (let [state (query-param query "state")
        code (query-param query "code")
        error (query-param query "error")
        binding (cookie (get headers "cookie") login-cookie)
        pending (when state (sessions/take-login! sessions state binding))]
    (cond
      (some? error)
      (refused-login reg 400 :provider-error
                     (str "The identity provider refused the login"
                          (when (re-matches #"[A-Za-z0-9_.-]{1,64}" error) (str ": " error)) "."))

      (not (and state code pending))
      (refused-login reg 400 :unknown-state
                     "This login is unknown, has expired or was already used. Start the login again.")

      :else
      (try
        (let [id-token (oidc/exchange! provider code (:verifier pending))
              claims (oidc/validate provider id-token (:nonce pending))
              sub (get claims "sub")]
          (if-let [actor (users/actor-of (:users auth) sub)]
            (do (some->> (session-id {:headers headers}) (sessions/end! sessions))
                (let [{:keys [id]} (sessions/create! sessions {:sub sub :actor actor :id-token id-token})]
                  (count-login! reg "ok")
                  (log/emit! {:event "login" :level "info" :msg (str "login actor=" actor) :actor actor})
                  {:status 303
                   :headers {"Location" (safe-next (:next pending))
                             "Cache-Control" "no-store"
                             "Set-Cookie" [(set-cookie session-cookie id) (set-cookie login-cookie "" 0)]}}))
            (refused-login reg 403 :unknown-subject
                           (str "Your account is not allowed to use this notebook. Ask the operator to add the subject "
                                sub " to the users file (KAJERO_OIDC_USERS).")
                           {:subject sub})))
        (catch clojure.lang.ExceptionInfo e
          (let [reason (or (:reason (ex-data e)) :kajero.oidc/failed)]
            (refused-login reg (if (#{:kajero.oidc/metadata-unavailable :kajero.oidc/jwks-unavailable} reason) 502 400)
                           (keyword (name reason))
                           (str "The login could not be completed: " (ex-message e) ". Start the login again."))))))))

(defn- logout
  [{:keys [provider sessions] :as auth} {:keys [form] :as request}]
  (let [s (session auth request)]
    (if-not (and s (csrf-ok? s form))
      (page 403 "Refused" "The form is not from this session; reload the page.")
      (do (sessions/end! sessions (:id s))
          (log/emit! {:event "logout" :level "info" :msg (str "logout actor=" (:actor s)) :actor (:actor s)})
          (redirect (or (oidc/end-session-url provider (:id-token s)) "/auth/logged-out")
                    {"Set-Cookie" (set-cookie session-cookie "" 0)})))))

(defn handle
  "The response to a request under /auth/, or nil for any other path.
   Logins are counted in the metrics registry `reg`."
  [auth reg {:keys [method path] :as request}]
  (case path
    "/auth/login" (if (= "GET" method) (login-start auth reg request) (page 405 "Refused" "Use GET."))
    "/auth/callback" (if (= "GET" method) (callback auth reg request) (page 405 "Refused" "Use GET."))
    "/auth/logout" (if (= "POST" method) (logout auth request) (page 405 "Refused" "Use the logout button."))
    "/auth/logged-out" (assoc (page 200 "Logged out" "You are logged out.") :kajero/login-link true)
    nil))

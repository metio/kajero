;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.test-mcp
  "kajero's /mcp as the tests reach it: an endpoint with a test token,
   and a client of the handshake era that opens its session first and
   names it on every request after, as a client of 2025-11-25 does."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [kajero.mcp :as mcp]))

(def token
  "The bearer token of a test endpoint, built at run time so the source
   holds no credential-shaped literal."
  (str/replace (str (random-uuid) (random-uuid)) "-" ""))

(defn endpoint
  "The /mcp handler of `nb` writing as `writer` on port 7270, with
   `overrides` over kajero.mcp/options."
  ([nb writer] (endpoint nb writer nil))
  ([nb writer overrides]
   (mcp/http-endpoint nb {:token token :writer writer :port 7270} overrides)))

(defn post
  "The response of `handler` to a POST of `body` with the bearer token
   and `headers`."
  ([handler body] (post handler body nil))
  ([handler body headers]
   (handler {:method "POST"
             :headers (merge {"authorization" (str "Bearer " token)} headers)
             :body body})))

(defn initialize!
  "The session id `handler` mints for a handshake of revision 2025-11-25."
  [handler]
  (get-in (post handler (json/generate-string {:jsonrpc "2.0" :id 0 :method "initialize"
                                               :params {:protocolVersion "2025-11-25"}}))
          [:headers "Mcp-Session-Id"]))

(defn client
  "A function from a request `body` and `headers` to the response of
   `handler`, naming the session it opened first on every request; a
   modern request ignores it."
  [handler]
  (let [sid (initialize! handler)]
    (fn
      ([body] (post handler body {"mcp-session-id" sid}))
      ([body headers] (post handler body (merge {"mcp-session-id" sid} headers))))))

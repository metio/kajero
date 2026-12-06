;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.sessions
  "The sessions of people logged in to the pages, and the logins under
   way, held in the server's memory only.

   A session id is 32 random bytes; the browser holds it in a cookie and
   the server keeps only its SHA-256, so neither a heap dump nor a log
   line hands out a live session. Each session carries its own CSRF token
   for the forms. A session ends `idle-ms` after its last request and
   `max-ms` after the login, whichever comes first, and on logout. A
   restart ends every session, which costs a login and keeps no session
   state on disk.

   A login under way is kept under the SHA-256 of its state for
   `pending-ms`, together with the SHA-256 of a second random value the
   browser holds in a login cookie, so the callback must come back to the
   browser that started the login (no login CSRF). It is taken at the
   first callback that names its state, whatever the outcome, so a state
   or a code is never used twice.

   Both maps are bounded: past `max-sessions` the session idle longest is
   dropped, past `max-pending` the oldest login under way. Times are read
   from a briko.clock's monotonic counter, so a step of the wall clock
   neither ends nor extends a session."
  (:require [briko.clock :as clock]
            [briko.digest :as digest]
            [kajero.oidc :as oidc]))

(set! *warn-on-reflection* true)

(def defaults
  "The bounds of a session store unless configured: sessions end after 30
   minutes without a request and 12 hours after the login; a login must
   come back within 10 minutes."
  {:idle-ms (* 30 60 1000)
   :max-ms (* 12 60 60 1000)
   :pending-ms (* 10 60 1000)
   :max-sessions 10000
   :max-pending 1000})

(defn store
  "An empty session store with the bounds of `defaults`, each replaced by
   `opts`, and :clock, the briko.clock it ages on."
  [& [opts]]
  (let [o (merge defaults opts)]
    (assoc (select-keys o (keys defaults))
           :clock (clock/of (:clock o))
           :sessions (atom {})
           :pending (atom {}))))

(defn- now-ms [st] (quot (clock/mono-ns (:clock st)) 1000000))

(defn- key-of [s] (digest/sha256-hex ^String s))

(defn- bounded
  "`m` with its entries dropped by ascending `field` until at most `n`
   remain."
  [m n field]
  (if (<= (count m) (long n))
    m
    (into {} (take n (sort-by (comp - field val) m)))))

(defn begin-login!
  "Keeps the login of `request` ({:state :nonce :verifier :next}) and
   returns the value of the login cookie the browser must bring back."
  [st {:keys [state] :as request}]
  (let [binding (oidc/random-text)
        t (now-ms st)]
    (swap! (:pending st)
           (fn [m]
             (-> (into {} (remove #(< (long (:pending-ms st)) (- t (long (:at (val %)))))) m)
                 (assoc (key-of state) (assoc (select-keys request [:nonce :verifier :next])
                                              :binding (key-of binding) :at t))
                 (bounded (:max-pending st) :at))))
    binding))

(defn take-login!
  "The login kept under `state` once the login cookie value `binding`
   matches it and it has not expired, else nil. The login is removed
   either way, so a state is used at most once."
  [st state binding]
  (when (and (string? state) (string? binding))
    (let [k (key-of state)
          [old _] (swap-vals! (:pending st) dissoc k)
          found (get old k)]
      (when (and found
                 (= (:binding found) (key-of binding))
                 (<= (- (now-ms st) (long (:at found))) (long (:pending-ms st))))
        (dissoc found :binding :at)))))

(defn create!
  "A new session of `who` ({:sub :actor :id-token}): {:id :csrf}, the id
   for the cookie and the CSRF token the forms carry. Expired sessions
   are dropped on the way."
  [st who]
  (let [id (oidc/random-text)
        csrf (oidc/random-text)
        t (now-ms st)
        live? (fn [{:keys [created seen]}]
                (and (<= (- t (long seen)) (long (:idle-ms st)))
                     (<= (- t (long created)) (long (:max-ms st)))))]
    (swap! (:sessions st)
           (fn [m]
             (-> (into {} (filter (comp live? val)) m)
                 (assoc (key-of id) (assoc (select-keys who [:sub :actor :id-token]) :csrf csrf :created t :seen t))
                 (bounded (:max-sessions st) :seen))))
    {:id id :csrf csrf}))

(defn lookup
  "The session of cookie value `id` ({:sub :actor :csrf :id-token}), its
   last request moved to now, or nil when there is none or it has
   expired; an expired session is removed."
  [st id]
  (when (string? id)
    (let [k (key-of id)
          t (now-ms st)
          [_ new] (swap-vals! (:sessions st)
                              (fn [m]
                                (if-let [{:keys [created seen] :as s} (get m k)]
                                  (if (and (<= (- t (long seen)) (long (:idle-ms st)))
                                           (<= (- t (long created)) (long (:max-ms st))))
                                    (assoc m k (assoc s :seen t))
                                    (dissoc m k))
                                  m)))]
      (some-> (get new k) (select-keys [:sub :actor :csrf :id-token])))))

(defn end!
  "Ends the session of cookie value `id`; returns it as `lookup` would
   have, or nil."
  [st id]
  (when (string? id)
    (let [k (key-of id)
          [old _] (swap-vals! (:sessions st) dissoc k)]
      (some-> (get old k) (select-keys [:sub :actor :csrf :id-token])))))

(defn active
  "How many sessions the store holds, expired ones not yet dropped
   included."
  [st]
  (count @(:sessions st)))

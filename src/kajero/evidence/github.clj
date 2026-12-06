;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence.github
  "GitHub pull requests and issues as a kind of evidence (see
   kajero.evidence). An item that is exactly

     https://github.com/<owner>/<repository>/pull/<number>
     https://github.com/<owner>/<repository>/issues/<number>

   with at most a trailing slash, cites that pull request or issue. Nothing
   else is read: a query, a fragment such as #issuecomment-1, a sub-page
   such as /files, another host, or the URL inside a sentence stays opaque
   text, because the check can only vouch for the pull request or issue
   itself, never for a comment, a review or a file it holds.

   The check asks the GitHub REST API at api.github.com and nowhere else,
   with the read-only token in the file the operator names. The token is
   read from that file for every request, so it can be rotated without a
   restart, and goes into the Authorization header only: never into a
   result, a reason, a refusal, a log line or a URL. Every request goes
   through briko.http with :public-only?, so api.github.com must resolve to
   public addresses and the connection is pinned to the checked one;
   redirects (a renamed repository, a transferred issue) are followed only
   to https://api.github.com, at most twice, within a byte limit and a
   deadline.

   - :verified: GitHub answers the pull request or issue. A pull request
     carries :state (\"open\" or \"closed\"), :merged and, once merged,
     :merge-commit, plus :head, the commit its branch points at; an issue
     carries :state and :state-reason. A pull request closed without
     merging is verified too: the item claims the pull request exists, not
     that it was merged, and the result says which it was.
   - :failed: GitHub answers 404 or 410. GitHub answers 404 also when the
     token cannot see a private repository, and the reason says so.
   - :unverifiable: anything else - a rate limit, a refused token, a server
     error, a body over the limit, a deadline, an owner outside the
     allowed owners - with the reason.

   GitHub's limits are kept, never tested. Requests run one at a time, at
   least :min-interval-ms apart. When an answer leaves at most :reserve
   requests of the hour, when GitHub answers a rate limit (429, or 403 with
   Retry-After or no requests left), and after a failure, no request goes
   out until the wait GitHub named (Retry-After, X-RateLimit-Reset; at
   least a minute after a rate limit) or a doubling back-off (30 s up to
   15 min) has passed; meanwhile checks answer :unverifiable with
   :retry-at, and those results are reused only until then."
  (:require [briko.clock :as clock]
            [briko.http :as http]
            [briko.http.json :as hjson]
            [briko.json :as json]
            [briko.loopback :as loopback]
            [clojure.string :as str]
            [kajero.evidence :as ev])
  (:import (java.net URI)
           (java.time Instant)))

(def api-host
  "The only host the resolver sends a request to."
  "api.github.com")

(def ^:private item-pattern
  #"^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})/(pull|issues)/([1-9][0-9]{0,8})/?$")

(def owner-pattern
  "A GitHub owner name, as the allowed owners of the configuration name
   them."
  #"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")

(defn cites
  "The reference {:evidence :url :owner :repo :type :number} the evidence
   string `item` cites, or nil. :type is :pull or :issue; :url is the item
   without a trailing slash."
  [item]
  (when-let [[_ owner repo kind-of number] (re-matches item-pattern item)]
    (when-not (#{"." ".."} repo)
      {:evidence item
       :url (str "https://github.com/" owner "/" repo "/" kind-of "/" number)
       :owner owner
       :repo repo
       :type (if (= "pull" kind-of) :pull :issue)
       :number (parse-long number)})))

(defn- key-of
  "What a reference's result is remembered under: GitHub's names are not
   case sensitive."
  [{:keys [owner repo type number]}]
  [(str/lower-case owner) (str/lower-case repo) type number])

(def defaults
  "The limits where the configuration names none: 1 MiB of body, 10 s for
   the whole request, 5 s to connect, results reused for 10 minutes, one
   request a second at most, and 100 requests of the hour left for other
   users of the token."
  {:max-bytes 1048576
   :timeout-ms 10000
   :connect-timeout-ms 5000
   :ttl-ms 600000
   :min-interval-ms 1000
   :reserve 100})

(def merged-ttl-ms
  "How long the result of a merged pull request is reused: a day, since a
   merge cannot be undone."
  86400000)

(def ^:private rate-limit-min-ms 60000)
(def ^:private max-block-ms 3600000)
(def ^:private backoff-base-ms 30000)
(def ^:private backoff-max-ms 900000)
(def ^:private max-redirects 2)

(defn- api-url
  [{:keys [owner repo type number]}]
  (str "https://" api-host "/repos/" owner "/" repo (if (= :pull type) "/pulls/" "/issues/") number))

(defn- api-url?
  "Whether a redirect goes to https://api.github.com on the default port."
  [s]
  (try
    (let [u (URI. s)]
      (and (= "https" (.getScheme u))
           (= api-host (some-> (.getHost u) str/lower-case))
           (#{-1 443} (.getPort u))
           (nil? (.getRawUserInfo u))))
    (catch Exception _ false)))

(def ^:private reasons
  {::http/address-refused "api.github.com resolves to an address that is not on the public internet"
   ::http/too-large "GitHub's answer exceeds the size limit"
   ::http/timeout "GitHub did not answer in time"
   ::http/idle-timeout "GitHub did not answer in time"
   ::http/connect-timeout "GitHub did not answer in time"
   ::http/connect-failed "GitHub could not be reached"
   ::http/tls-failed "the TLS handshake with GitHub failed"
   ::http/too-many-redirects "GitHub redirected too often"
   ::http/redirect-refused "GitHub redirected away from api.github.com"
   ::http/bad-encoding "GitHub's answer could not be decoded"})

(defn- iso
  [ms]
  (str (Instant/ofEpochMilli ms)))

(defn- header
  [headers n]
  (some-> (first (get headers n)) str/trim))

(defn- rate-limited?
  [status headers]
  (or (= 429 status)
      (and (= 403 status)
           (boolean (or (header headers "retry-after")
                        (= "0" (header headers "x-ratelimit-remaining")))))))

(defn- block!
  "Holds every request back until `until-ms`, never past an hour from
   `now`, and never shortening a hold already in place."
  [state now until-ms]
  (swap! state update :blocked-until (fnil max 0) (min (long until-ms) (+ (long now) (long max-block-ms)))))

(defn- fail!
  "Counts one more failure in a row and holds requests back for the
   doubling back-off it earns."
  [state now]
  (let [n (:failures (swap! state update :failures (fnil inc 0)))
        wait (min (long backoff-max-ms) (* (long backoff-base-ms) (bit-shift-left 1 (min 20 (dec (long n))))))]
    (block! state now (+ (long now) wait))))

(defn- note-limits!
  "Reads GitHub's rate-limit headers from an answer at `now`: a quota at or
   below `reserve` holds requests back until it resets."
  [state now headers reserve]
  (let [remaining (some-> (header headers "x-ratelimit-remaining") (#(when (re-matches #"[0-9]{1,9}" %) (parse-long %))))
        reset (some-> (header headers "x-ratelimit-reset") (#(when (re-matches #"[0-9]{1,12}" %) (parse-long %))))]
    (when (and remaining reset (<= (long remaining) (long reserve)))
      (block! state now (* 1000 (long reset))))))

(def ^:private sha-pattern #"[0-9a-f]{40}|[0-9a-f]{64}")

(defn- sha [x]
  (when (and (string? x) (re-matches sha-pattern x)) x))

(def ^:private state-reasons #{"completed" "not_planned" "reopened" "duplicate"})

(defn- read-pull
  [base {:keys [state merged merged_at merge_commit_sha head]}]
  (let [merged? (or (true? merged) (string? merged_at))
        commit (when merged? (sha merge_commit_sha))
        head-sha (sha (:sha head))]
    (cond-> (assoc base :verification :verified :state state :merged merged?
                   :reason (cond
                             commit (str "the pull request was merged as " (subs commit 0 12))
                             merged? "the pull request was merged"
                             (= "open" state) "the pull request exists and is open"
                             :else "the pull request exists and was closed without merging"))
      commit (assoc :merge-commit commit)
      head-sha (assoc :head head-sha))))

(defn- read-issue
  [base {:keys [state state_reason pull_request]}]
  (let [pr? (map? pull_request)
        what (if pr? "the issue is a pull request" "the issue exists")]
    (cond-> (assoc base :verification :verified :state state
                   :reason (str what (if (= "open" state) " and is open" " and is closed")))
      (state-reasons state_reason) (assoc :state-reason state_reason)
      pr? (assoc :pull-request true))))

(defn- answered
  "The result of GitHub's 200 answer `body` to the reference `ref`."
  [base ref body max-bytes]
  (let [doc (try (json/parse-bytes body {:keys :keyword :max-bytes max-bytes})
                 (catch Exception _ ::unreadable))]
    (cond
      (or (= ::unreadable doc) (not (map? doc)))
      (assoc base :verification :unverifiable :reason "GitHub answered no JSON that can be read")

      (not (#{"open" "closed"} (:state doc)))
      (assoc base :verification :unverifiable :reason "GitHub answered without a state that can be read")

      (= :pull (:type ref)) (read-pull base doc)
      :else (read-issue base doc))))

(defn- held-back
  [base until]
  (assoc base :verification :unverifiable
         :reason (str "GitHub is not asked again before " (iso until) " (rate limit or failures)")
         :retry-at (iso until)))

(defn check
  "Asks GitHub about the reference `ref` (see `cites`). `cfg` holds the
   limits of `defaults`, :token-file (the absolute path of the file whose
   first line is the token), :owners (a set of lower-cased owner names, or
   nil for any) and :http, options merged into briko.http's last, for tests
   (a :transport, a :resolver). `state` is the atom of
   {:blocked-until :failures :last-request} the resolver's checks share;
   `c` the briko.clock Clock they wait on."
  [{:keys [owners token-file max-bytes timeout-ms connect-timeout-ms min-interval-ms reserve] http-opts :http}
   state c ref]
  (let [noun (if (= :pull (:type ref)) "pull request" "issue")
        base {:url (:url ref) :repository (str (:owner ref) "/" (:repo ref)) :number (:number ref)
              :type (if (= :pull (:type ref)) "pull-request" "issue")}
        now (clock/wall-ms c)
        blocked (long (or (:blocked-until @state) 0))]
    (cond
      (and owners (not (contains? owners (str/lower-case (:owner ref)))))
      (assoc base :verification :unverifiable :reason "the owner is not in the allowed owners")

      (< now blocked)
      (held-back base blocked)

      :else
      (let [wait (- (+ (long (or (:last-request @state) 0)) (long min-interval-ms)) now)
            _ (when (pos? wait) (clock/sleep! c wait))
            token (try (loopback/read-token-file token-file) (catch Exception _ nil))]
        (if-not token
          (assoc base :verification :unverifiable :reason "the GitHub token file cannot be read")
          (let [sent (clock/wall-ms c)
                _ (swap! state assoc :last-request sent)
                answer (try
                         (http/request :get (api-url ref)
                                       (merge {:public-only? true
                                               :headers {"Authorization" (str "Bearer " token)
                                                         "Accept" "application/vnd.github+json"
                                                         "X-GitHub-Api-Version" "2022-11-28"
                                                         "User-Agent" "kajero"}
                                               :max-bytes max-bytes
                                               :timeout-ms timeout-ms
                                               :connect-timeout-ms connect-timeout-ms
                                               :max-redirects max-redirects
                                               :allow-redirect? api-url?
                                               :decompress? true
                                               :as :bytes}
                                              http-opts))
                         (catch clojure.lang.ExceptionInfo e
                           {::refused (get reasons (:type (ex-data e)) "GitHub could not be asked")}))
                at (clock/wall-ms c)]
            (if-let [why (::refused answer)]
              (do (fail! state at)
                  (assoc base :verification :unverifiable :reason why))
              (let [{:keys [status headers body]} answer]
                (note-limits! state at headers reserve)
                (cond
                  (= 200 status)
                  (let [r (answered base ref body max-bytes)]
                    (if (= :verified (:verification r))
                      (swap! state assoc :failures 0)
                      (fail! state at))
                    r)

                  (#{404 410} status)
                  (do (swap! state assoc :failures 0)
                      (assoc base :verification :failed :status status
                             :reason (str "GitHub knows no such " noun ", or the token cannot read the repository")))

                  (rate-limited? status headers)
                  (let [until (+ at (max (long rate-limit-min-ms) (long (hjson/rate-wait-ms headers at))))]
                    (block! state at until)
                    (held-back (assoc base :status status) (:blocked-until @state)))

                  (#{401 403} status)
                  (do (fail! state at)
                      (assoc base :verification :unverifiable :status status
                             :reason (str "GitHub refused the token (" status ")")))

                  :else
                  (do (fail! state at)
                      (assoc base :verification :unverifiable :status status
                             :reason (str "GitHub answered " status))))))))))))

(defn ttl-of
  "How long the result `r` is reused under `cfg` with `state` and clock
   `c`: a day for a merged pull request, until requests resume (at least
   30 s, at most the configured time) for a result that could not be
   checked, and the configured time otherwise."
  [{:keys [ttl-ms]} state c r]
  (cond
    (and (= :verified (:verification r)) (:merged r)) (max (long ttl-ms) (long merged-ttl-ms))
    (= :unverifiable (:verification r))
    (let [left (- (long (or (:blocked-until @state) 0)) (clock/wall-ms c))]
      (min (long ttl-ms) (max 30000 left)))
    :else ttl-ms))

(defn resolver
  "The resolver of GitHub pull requests and issues under `cfg` (see
   `check`; missing limits from `defaults`). Refuses a token file that
   briko.loopback/read-token-file refuses (missing, empty, readable by
   others, not a token), so a broken configuration fails the start; the
   token read here is dropped. Options of kajero.evidence/checked
   (:verify, :clock, :bound)."
  [cfg & [opts]]
  (loopback/read-token-file (:token-file cfg))
  (let [cfg (cond-> (merge defaults cfg)
              (:owners cfg) (update :owners #(into #{} (map str/lower-case) %)))
        state (atom {:blocked-until 0 :failures 0 :last-request 0})
        c (clock/of (:clock opts))]
    (ev/checked (merge (select-keys opts [:verify :clock :bound])
                       {:kind "github"
                        :cites cites
                        :check #(check cfg state c %)
                        :key key-of
                        :ttl-ms (:ttl-ms cfg)
                        :ttl-of #(ttl-of cfg state c %)}))))

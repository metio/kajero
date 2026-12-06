;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.limits
  "Rate limits: one token bucket per budget and principal, so a runaway
   agent spends its own budget and nobody else's.

   A budget is a rate and a burst: a bucket holds at most `burst` tokens,
   gains `per-second` tokens every second, and every admitted request
   takes one. A request finding less than one token is refused with the
   time until one is there, which the server answers as Retry-After.
   Buckets refill on the monotonic reading of a briko.clock, so a step of
   the wall clock neither empties nor fills them, and a test drives them
   with briko.clock.fake.

   The server keeps these budgets (see `defaults`):
     - :mcp-requests, every authenticated request on /mcp, per actor;
     - :mcp-writes, every call of a tool that writes, per actor, on top of
       its request;
     - :pages, every request of the pages: without an OIDC login one
       bucket for all of them, since the pages know no principal; with
       one, a bucket per logged-in actor, and one per client address for
       requests without a session.
   A principal is the actor a bearer token or a session maps to, or the
   address a connection comes from (as a trusted proxy reports it),
   never anything the client names itself. A bucket that has refilled to its burst is the same as no bucket,
   so `take!` drops such buckets once more than `max-buckets` are held."
  (:require [briko.clock :as clock]
            [clojure.math :as math]
            [clojure.string :as str]))

(set! *warn-on-reflection* true)

(def defaults
  "The budget of each limit unless configured: 10 requests a second per
   actor on /mcp with bursts of 120, one write a second per actor with
   bursts of 30, and 10 page requests a second with bursts of 120 per
   bucket of the pages."
  {:mcp-requests {:per-second 10.0 :burst 120}
   :mcp-writes {:per-second 1.0 :burst 30}
   :pages {:per-second 10.0 :burst 120}})

(def env-names
  "The variable that configures each budget."
  {:mcp-requests "KAJERO_RATE_MCP_REQUESTS"
   :mcp-writes "KAJERO_RATE_MCP_WRITES"
   :pages "KAJERO_RATE_PAGES"})

(def max-buckets
  "How many buckets a limiter holds before it drops the full ones."
  10000)

(def ^:private units {"s" 1.0 "m" 60.0 "h" 3600.0})

(defn- refuse!
  [message]
  (throw (ex-info message {:reason :kajero/bad-rate-limit})))

(defn parse-budget
  "The budget the text `s` names: `off` for none (nil), or
   `<count>/<unit>` with unit s, m or h, optionally followed by
   `,burst=<n>`; the burst is the count unless given. `600/m,burst=120`
   is 10 a second with bursts of 120. Anything else is refused, naming
   `variable`, so a misspelt limit fails the start instead of leaving
   the service unlimited."
  [variable s]
  (let [t (str/trim (str s))]
    (when-not (= "off" t)
      (if-let [[_ n unit burst] (re-matches #"([1-9][0-9]{0,8})/([smh])(?:,burst=([1-9][0-9]{0,8}))?" t)]
        {:per-second (/ (Double/parseDouble n) (double (units unit)))
         :burst (Long/parseLong (or burst n))}
        (refuse! (str variable " is off or <count>/<s|m|h>[,burst=<n>], such as 600/m,burst=120, not " (pr-str s)))))))

(defn budgets
  "The budget of every limit from the environment `env`, a function of a
   variable's name: `defaults`, each replaced by its variable when set."
  [env]
  (into {} (for [[k dflt] defaults]
             [k (if-let [v (env (env-names k))] (parse-budget (env-names k) v) dflt)])))

(defn describe
  "A budget as the start line names it."
  [{:keys [per-second burst]}]
  (if per-second
    (str per-second "/s,burst=" burst)
    "off"))

(defn limiter
  "A limiter of `budgets` (limit -> budget or nil, as `budgets` returns
   them) on the clock `:clock` (briko.clock/system unless given)."
  ([budgets] (limiter budgets nil))
  ([budgets {:keys [clock]}]
   {:budgets budgets
    :clock (clock/of clock)
    :buckets (atom {})}))

(defn- refilled
  "The tokens of `bucket` at `now`, at most the burst."
  ^double [{:keys [per-second burst]} {:keys [tokens at]} now]
  (min (double burst)
       (+ (double tokens) (/ (* (double (unchecked-subtract (long now) (long at))) (double per-second)) 1e9))))

(defn- prune
  "`buckets` without the ones that have refilled to their burst, which
   say nothing a missing bucket would not."
  [buckets budgets now]
  (into {} (remove (fn [[[limit] b]]
                     (let [budget (get budgets limit)]
                       (or (nil? budget) (<= (double (:burst budget)) (refilled budget b now))))))
        buckets))

(defn- wait-ms
  "The whole milliseconds until a bucket holding `tokens` at `per-second`
   holds one, rounded up; a nanosecond of floating-point error does not
   add a millisecond."
  ^long [tokens per-second]
  (long (math/ceil (- (/ (* (- 1.0 (double tokens)) 1000.0) (double per-second)) 1e-6))))

(defn take!
  "Takes a token of the limit `limit` for `principal` from `lim`: nil when
   the request is admitted, or {:retry-after-ms n} with the milliseconds
   until a token is there, when it is not. A limit without a budget (off)
   admits everything. A nil `lim` admits everything too, for servers and
   tests without limits."
  [lim limit principal]
  (when lim
    (when-let [{:keys [per-second burst] :as budget} (get (:budgets lim) limit)]
      (let [now (clock/mono-ns (:clock lim))
            k [limit principal]
            verdict (volatile! nil)]
        (swap! (:buckets lim)
               (fn [buckets]
                 (let [buckets (if (and (not (contains? buckets k)) (<= (long max-buckets) (count buckets)))
                                 (prune buckets (:budgets lim) now)
                                 buckets)
                       tokens (if-let [b (get buckets k)] (refilled budget b now) (double burst))]
                   (if (<= 1.0 tokens)
                     (do (vreset! verdict nil)
                         (assoc buckets k {:tokens (dec tokens) :at now}))
                     (do (vreset! verdict {:retry-after-ms (wait-ms tokens per-second)})
                         (assoc buckets k {:tokens tokens :at now}))))))
        @verdict))))

(defn retry-after-seconds
  "The whole seconds a refusal asks the client to wait, at least 1: what
   the Retry-After header carries (RFC 9110 delay-seconds)."
  [{:keys [retry-after-ms]}]
  (max 1 (long (math/ceil (/ (double retry-after-ms) 1000.0)))))

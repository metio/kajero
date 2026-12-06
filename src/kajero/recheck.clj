;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.recheck
  "Re-checks: an entry names a check the operator allow-listed, and a
   scheduler runs it and records whether the entry held or failed.

   An entry names its check in its labels: `recheck=<check id>`, and one
   label `recheck.<parameter>=<value>` per parameter. The check is part of
   the revision that names it, signed by whoever wrote that revision, and
   an observation records the revision it ran against, so a revision that
   changes the check starts with no result.

   Nothing an entry holds is ever run. The operator's configuration (see
   kajero.recheck.config) defines every check: the program as an argv
   whose first element is an absolute path, the parameters it takes and
   the rule each value must pass, its environment, working directory,
   deadline and how its result is judged. An entry chooses a check by its
   id and supplies parameter values; a value that breaks its rule leaves
   the check unrun. A value is always one whole argv element, never
   parsed by a shell, never a part of another element except behind a
   fixed prefix the operator wrote, and never starting with `-` unless
   the parameter allows it, so a value cannot become an option.

   This namespace is pure: the configuration's schema, reading the labels,
   validating parameters, building the argv, choosing what is due,
   judging a result and turning a judgement into an observation. The
   scheduler (kajero.recheck.scheduler) runs programs and writes."
  (:require [briko.digest :as digest]
            [briko.json :as bj]
            [clojure.string :as str]
            [kajero.print :as kp]
            [malli.core :as m]
            [malli.error :as me])
  (:import (java.time Duration Instant)
           (java.util.regex Pattern PatternSyntaxException)))

(set! *warn-on-reflection* true)

(def check-label
  "The label whose value names an entry's check."
  "recheck")

(def param-prefix
  "The prefix of the labels that hold an entry's parameter values."
  "recheck.")

(def ^:private check-id-pattern #"^[a-z0-9][a-z0-9._-]{0,63}$")
(def ^:private param-name-pattern #"^[a-z][a-z0-9_-]{0,31}$")
(def ^:private env-name-pattern #"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

(defn- absolute-path?
  [s]
  (and (string? s) (str/starts-with? s "/") (not (str/includes? s "\u0000"))))

(def ^:private absolute-path
  [:and [:string {:min 2 :max 4096}] [:fn {:error/message "must be an absolute path"} absolute-path?]])

(def ^:private exit-code
  ;; 124 is a deadline, 126 a program that cannot run, 127 one that is
  ;; missing, and from 128 on a signal ended it: none of them says
  ;; anything about the entry
  [:and [:int {:min 0 :max 125}]
   [:fn {:error/message "124 means a timeout and says nothing about the entry"} #(not= 124 %)]])

(def param-schema
  "A parameter's rule: exactly one of :re (the whole value must match) or
   :enum (the value must be one of them)."
  [:map {:closed true}
   [:re {:optional true} [:string {:min 1 :max 1024}]]
   [:enum {:optional true} [:set {:min 1 :max 256} [:string {:min 1 :max 256}]]]
   [:max-length {:optional true} [:int {:min 1 :max 4096}]]
   [:optional? {:optional true} :boolean]
   [:allow-dash? {:optional true} :boolean]
   [:description {:optional true} [:string {:max 500}]]])

(def ^:private argv-element
  [:or
   [:string {:max 4096}]
   [:map {:closed true}
    [:param [:re param-name-pattern]]
    [:prefix {:optional true} [:string {:min 1 :max 256}]]]])

(def check-schema
  "One check of the configuration."
  [:map {:closed true}
   [:description {:optional true} [:string {:max 1000}]]
   [:argv [:vector {:min 1 :max 64} argv-element]]
   [:params {:optional true} [:map-of {:max 32} [:re param-name-pattern] param-schema]]
   [:judge {:optional true} [:enum :exit :gumshoe]]
   [:held-exit {:optional true} [:set {:min 1 :max 16} exit-code]]
   [:failed-exit {:optional true} [:set {:max 16} exit-code]]
   [:fail-on {:optional true} [:enum :info :warning :critical]]
   [:env {:optional true} [:map-of {:max 64} [:re env-name-pattern] [:string {:max 4096}]]]
   [:dir {:optional true} absolute-path]
   [:timeout-ms {:optional true} [:int {:min 100 :max 600000}]]
   [:interval-ms {:optional true} [:int {:min 60000 :max 31622400000}]]
   [:retry-ms {:optional true} [:int {:min 60000 :max 31622400000}]]
   [:max-output-bytes {:optional true} [:int {:min 1024 :max 4194304}]]])

(def config-schema
  "The operator's configuration of re-checks."
  [:map {:closed true}
   [:kajero/rechecks [:= 1]]
   [:actor [:re #"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$"]]
   [:key absolute-path]
   [:tick-ms {:optional true} [:int {:min 1000 :max 86400000}]]
   [:max-per-tick {:optional true} [:int {:min 1 :max 1000}]]
   [:require-signed? {:optional true} :boolean]
   [:outputs {:optional true} absolute-path]
   [:checks [:map-of {:min 1 :max 1000} [:re check-id-pattern] check-schema]]])

(def check-defaults
  "What a check uses where the configuration says nothing."
  {:judge :exit
   :held-exit #{0}
   :failed-exit #{1}
   :fail-on :warning
   :env {}
   :timeout-ms 60000
   :interval-ms 86400000
   :retry-ms 3600000
   :max-output-bytes 65536})

(def config-defaults
  "What the configuration uses where it says nothing."
  {:tick-ms 60000
   :max-per-tick 10
   :require-signed? true})

(def default-max-length
  "The longest parameter value a rule without :max-length admits."
  256)

(defn- placeholders
  [argv]
  (keep #(when (map? %) (:param %)) argv))

(defn- check-problems
  "What is wrong with check `c` beyond its schema, as strings."
  [id c]
  (let [{:keys [argv params held-exit failed-exit]} c
        declared (set (keys params))
        used (set (placeholders argv))]
    (concat
     (when-not (and (string? (first argv)) (absolute-path? (first argv)))
       [(str "check " id ": the first argv element must be a fixed absolute path")])
     (for [p (sort (remove declared used))]
       (str "check " id ": the argv names parameter " p ", which :params does not declare"))
     (for [p (sort (remove used declared))]
       (str "check " id ": parameter " p " is declared but the argv never uses it"))
     (for [[p rule] (sort-by key params)
           :let [n (count (filter some? [(:re rule) (:enum rule)]))]
           :when (not= 1 n)]
       (str "check " id ": parameter " p " needs exactly one of :re or :enum"))
     (for [[p {:keys [re]}] (sort-by key params)
           :when re
           :let [problem (try (Pattern/compile re) nil
                              (catch PatternSyntaxException e (.getDescription e)))]
           :when problem]
       (str "check " id ": parameter " p " has an invalid :re: " problem))
     (when-let [both (seq (filter (set held-exit) failed-exit))]
       [(str "check " id ": exit " (str/join ", " (sort both)) " cannot both hold and fail")]))))

(defn problems
  "What is wrong with the configuration `c`, as strings, empty when
   nothing is: its schema first, then the rules a schema cannot state."
  [c]
  (if-let [errors (some-> (m/explain config-schema c) me/humanize)]
    [(str "the re-check configuration does not fit its schema: " (pr-str errors))]
    (vec (mapcat (fn [[id check]] (check-problems id check)) (sort-by key (:checks c))))))

(defn definition-digest
  "The digest of check `c` as the operator wrote it, which every
   observation names, so a reader can tell which definition ran."
  [c]
  (str "sha256:" (digest/sha256-hex (kp/edn-str c))))

(defn prepare
  "The configuration `c`, which must have no `problems`, ready to run:
   defaults filled in, every check carrying its :id, the :digest of its
   definition and each :re compiled as :pattern."
  [c]
  (-> (merge config-defaults c)
      (update :checks
              (fn [checks]
                (into (sorted-map)
                      (for [[id check] checks]
                        [id (-> (merge check-defaults check)
                                (assoc :id id :digest (definition-digest check))
                                (update :params
                                        (fn [ps]
                                          (into (sorted-map)
                                                (for [[p rule] ps]
                                                  [p (cond-> rule
                                                       (:re rule) (assoc :pattern (Pattern/compile (:re rule))))])))))]))))))

;; ----------------------------------------------------------- labels

(defn named
  "What the labels of a revision ask for: {:check id :params {name value}},
   :check nil when only parameter labels are there, or nil when the
   labels name no re-check at all."
  [labels]
  (let [check (get labels check-label)
        params (into (sorted-map)
                     (keep (fn [[k v]]
                             (when (and (string? k) (str/starts-with? k param-prefix))
                               [(subs k (count param-prefix)) v])))
                     labels)]
    (when (or check (seq params))
      {:check check :params params})))

(defn- control-character?
  [^String s]
  (boolean (some #(Character/isISOControl (char %)) s)))

(defn- value-problem
  "Why `v` breaks the rule of parameter `p`, or nil."
  [p {:keys [pattern enum max-length allow-dash?]} v]
  (let [limit (or max-length default-max-length)]
    (cond
      (not (string? v)) (str "parameter " p " is not text")
      (= "" v) (str "parameter " p " is empty")
      (< (long limit) (count v)) (str "parameter " p " is longer than " limit " characters")
      (control-character? v) (str "parameter " p " holds a control character")
      (and (str/starts-with? v "-") (not allow-dash?)) (str "parameter " p " starts with -, which could be read as an option")
      (and enum (not (contains? enum v))) (str "parameter " p " is not one of " (str/join ", " (sort enum)))
      (and pattern (not (.matches (.matcher ^Pattern pattern ^String v)))) (str "parameter " p " does not match " (.pattern ^Pattern pattern))
      :else nil)))

(defn validate-params
  "The problems of `params` (name to value) under the rules of `check`,
   as strings, empty when they pass: an undeclared parameter, a missing
   one that is not optional, and every value that breaks its rule."
  [check params]
  (let [rules (:params check)]
    (vec (concat
          (for [p (sort (keys params))
                :when (not (contains? rules p))]
            (str "check " (:id check) " takes no parameter " p))
          (for [[p rule] rules
                :when (and (not (contains? params p)) (not (:optional? rule)))]
            (str "check " (:id check) " needs parameter " p))
          (for [[p v] (sort-by key params)
                :let [rule (get rules p)]
                :when rule
                :let [problem (value-problem p rule v)]
                :when problem]
            problem)))))

(defn argv
  "The argv of `check` for `params`, which must pass validate-params: the
   operator's elements as written, each placeholder replaced by its value
   behind its prefix, and left out when an optional parameter is absent."
  [check params]
  (into []
        (keep (fn [el]
                (if (map? el)
                  (when-let [v (get params (:param el))]
                    (str (:prefix el) v))
                  el)))
        (:argv check)))

(defn request
  "What running the re-check the labels name means under the prepared
   configuration `cfg`: {:check check :params params :argv argv}, or
   {:problem reason :message text} with reason :no-check (parameters
   without a check), :not-configured (re-checks are off), :unknown-check
   or :bad-params. nil when the labels name no re-check."
  [cfg labels]
  (when-let [{check-id :check params :params} (named labels)]
    (let [check (get-in cfg [:checks check-id])]
      (cond
        (str/blank? check-id) {:problem :no-check
                               :message (str "parameter labels " param-prefix "* need a " check-label " label naming the check")}
        (nil? cfg) {:problem :not-configured
                    :message "no re-checks are configured on this server, so nothing runs this check here"}
        (nil? check) {:problem :unknown-check
                      :message (str "no check " check-id " is configured; configured: "
                                    (str/join ", " (keys (:checks cfg))))}
        :else (let [ps (validate-params check params)]
                (if (seq ps)
                  {:problem :bad-params :message (str/join "; " ps)}
                  {:check check :params params :argv (argv check params)}))))))

(defn advice
  "Warnings for a write whose labels are `labels`: why the re-check they
   name would not run under `cfg`, nil when it would or when they name
   none."
  [cfg labels]
  (when-let [{:keys [message]} (request cfg labels)]
    (when message [(str "recheck: " message)])))

(defn param-label?
  "Whether label key `k` holds a re-check parameter."
  [k]
  (and (string? k) (str/starts-with? k param-prefix)))

(defn listing
  "The checks of `cfg` as agents may see them: id, description, the
   parameters with their rules, judge, interval, and whether this process
   runs them on a schedule (`scheduled?`). The argv, environment and
   working directory stay with the operator."
  [cfg scheduled?]
  {:enabled (some? cfg)
   :scheduled (boolean (and cfg scheduled?))
   :actor (:actor cfg)
   :checks (vec (for [[id {:keys [description params judge interval-ms]}] (:checks cfg)]
                  (cond-> {:id id
                           :judge judge
                           :interval-ms interval-ms
                           :params (into (sorted-map)
                                         (for [[p rule] params]
                                           [p (-> rule
                                                  (dissoc :pattern)
                                                  (update :max-length #(or % default-max-length))
                                                  (update :enum #(some-> % sort vec))
                                                  (->> (into {} (remove (comp nil? val)))))]))}
                    description (assoc :description description))))})

;; -------------------------------------------------------------- due

(defn- later
  ^Instant [^Instant a ^Instant b]
  (cond (nil? a) b (or (nil? b) (.isAfter a b)) a :else b))

(defn- plus-ms ^Instant [^Instant t ms] (.plusMillis t (long ms)))

(defn next-run
  "When the re-check of a candidate is next due: nil when it never ran
   on this revision (due now). `observed` is the latest observation the
   scheduler recorded on the revision, `attempt` its latest run there,
   {:at :inconclusive?}; an inconclusive run is retried after :retry-ms,
   anything else after :interval-ms."
  ^Instant [check ^Instant observed attempt]
  (let [attempt-at ^Instant (:at attempt)
        last-run (later observed attempt-at)]
    (when last-run
      (if (and attempt-at (= last-run attempt-at) (:inconclusive? attempt)
               (or (nil? observed) (not (.isAfter observed attempt-at))))
        (plus-ms attempt-at (min (long (:retry-ms check)) (long (:interval-ms check))))
        (plus-ms last-run (:interval-ms check))))))

(defn due
  "The re-checks among `candidates` that are due at `now`, most overdue
   first and then by entry id, and the candidates that name a re-check
   that cannot run, with why: {:due [...] :skipped [...]}.

   A candidate is {:entry :revision :labels :signature :observed}, its
   current revision's id, labels and signature verdict, and :observed the
   instant of the latest observation the scheduler's actor recorded on
   that revision, nil for none. `attempts` maps [entry revision] to the
   scheduler's latest run of it, {:at :inconclusive?}. With
   :require-signed? only a revision whose signature verifies may name a
   check that runs, so a record nobody vouches for cannot start one.

   A due item is the candidate with :check, :params, :argv and
   :overdue-ms (Long/MAX_VALUE when it never ran on that revision)."
  [{:keys [cfg ^Instant now attempts]} candidates]
  (let [require-signed? (:require-signed? cfg true)
        judged (for [{:keys [entry revision labels signature observed] :as c} candidates
                     :let [req (request cfg labels)]
                     :when req]
                 (cond
                   (and require-signed? (not= :verified signature))
                   {:skip (assoc (select-keys c [:entry :revision]) :reason :unsigned
                                 :message "the revision naming the check carries no verified signature")}

                   (:problem req)
                   {:skip (assoc (select-keys c [:entry :revision]) :reason (:problem req) :message (:message req))}

                   :else
                   (let [^Instant nxt (next-run (:check req) observed (get attempts [entry revision]))]
                     (when (or (nil? nxt) (not (.isAfter nxt now)))
                       {:due (merge (select-keys c [:entry :revision :labels :signature :observed])
                                    req
                                    {:overdue-ms (if nxt (.toMillis (Duration/between nxt now)) Long/MAX_VALUE)})}))))]
    {:due (vec (sort-by (juxt (comp - :overdue-ms) :entry) (keep :due judged)))
     :skipped (vec (sort-by :entry (keep :skip judged)))}))

;; ------------------------------------------------------------ judge

(def ^:private severity-rank {"info" 0 "warning" 1 "critical" 2})

(defn- judge-gumshoe
  "A gumshoe report as a judgement: failed when it holds a finding at
   :fail-on or worse, held when it holds none and every detective read
   what it needed, inconclusive otherwise. An empty result from a
   detective that read nothing proves nothing (ADR 0001 point 3)."
  [{:keys [fail-on]} {:keys [out out-truncated?]}]
  (let [report (when-not out-truncated?
                 (try (bj/parse-string (or out "")) (catch Exception _ nil)))
        findings (get report "findings")
        checked (get report "checked")]
    (cond
      out-truncated? {:outcome :inconclusive :reason :truncated}
      (not (and (map? report) (sequential? findings) (sequential? checked)))
      {:outcome :inconclusive :reason :unparseable}

      :else
      (let [floor (long (severity-rank (name fail-on)))
            failing (filter #(<= floor (long (get severity-rank (get % "severity") 2))) findings)]
        (cond
          (seq failing) {:outcome :failed :findings (count failing)}
          (or (empty? checked) (some #(true? (get % "unread")) checked)) {:outcome :inconclusive :reason :unread}
          :else {:outcome :held :findings 0})))))

(defn judge
  "What the result of running `check` says about the entry: {:outcome
   :held}, {:outcome :failed} or {:outcome :inconclusive :reason r}. A run
   that was stopped, overran its deadline or could not be launched (a
   missing tool) is inconclusive and never held; so is an exit the check
   names neither as holding nor as failing, which is how a crash ends."
  [check {:keys [exit timed-out? launched? stopped?] :as result}]
  (cond
    stopped? {:outcome :inconclusive :reason :stopped}
    timed-out? {:outcome :inconclusive :reason :timed-out}
    (false? launched?) {:outcome :inconclusive :reason :not-launched}
    (not (int? exit)) {:outcome :inconclusive :reason :no-exit}
    (= :gumshoe (:judge check)) (judge-gumshoe check result)
    (contains? (:held-exit check) exit) {:outcome :held}
    (contains? (:failed-exit check) exit) {:outcome :failed}
    :else {:outcome :inconclusive :reason :unexpected-exit}))

;; ------------------------------------------------------ observation

(defn output-record
  "The run as the text its output digest is taken over: the argv, the
   exit and both streams as captured, as canonical EDN. Written to the
   outputs directory under its digest, it is the file `sha256sum`
   reproduces the digest from."
  [argv {:keys [exit out err out-truncated? err-truncated?]}]
  (kp/edn-str {:argv argv :exit exit :out (or out "") :err (or err "")
               :out-truncated? (boolean out-truncated?) :err-truncated? (boolean err-truncated?)}))

(defn output-digest
  "The digest of an output record."
  [record]
  (str "sha256:" (digest/sha256-hex record)))

(defn evidence
  "The evidence of an observation of a run: the check and the digest of
   its definition, the digest of its output record, and one line of what
   happened."
  [check {:keys [exit out err out-truncated?]} judgement record-digest ms]
  [(str "recheck:" (:id check) "@" (:digest check))
   (str "output:" record-digest)
   (str "exit " exit " after " ms " ms; stdout " (count (or out "")) " characters"
        (when out-truncated? " (truncated)") ", stderr " (count (or err "")) " characters"
        (when-let [n (:findings judgement)] (str "; " n " finding" (when (not= 1 n) "s") " at " (name (:fail-on check)) " or worse")))])

(defn observation
  "The observation a judgement asks for, as kajero.core/observe! takes
   it, or nil for an inconclusive one, which records nothing."
  [{:keys [revision check]} result judgement record-digest ms]
  (when (#{:held :failed} (:outcome judgement))
    {:outcome (name (:outcome judgement))
     :revision revision
     :evidence (evidence check result judgement record-digest ms)}))

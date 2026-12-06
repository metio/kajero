;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.evidence.git
  "Git commits as a kind of evidence (see kajero.evidence). An item

     git:<repository>@<commit>

   cites a commit by its full object id (40 hex digits, or 64 in a SHA-256
   repository) in a repository the operator named in the configuration,
   such as git:metio/kajero@6b5fe5ebe842ae3c0ae209e8ca2725132b1ac406. The
   same without the prefix, <owner>/<repository>@<commit> as the whole
   item, is read too when that repository is configured, because writers
   already cite commits that way. An abbreviated id is not read: it names
   one commit today and may name several tomorrow.

   The repository is a name, never a path: the configuration maps each
   name to a local clone, so evidence cannot make the server read a
   directory the operator did not name. A name that is not configured
   gives :unverifiable.

   The check runs git on the clone without the network, through
   briko.git's queries: no lazy fetch of a partial clone's missing objects,
   no optional locks, no prompt, a deadline per call, and the environment
   variables that would point git at another repository removed. On top,
   replace refs are ignored (GIT_NO_REPLACE_OBJECTS), so a replace ref
   cannot make one commit stand for another, every transport protocol is
   refused, and the filesystem monitor is off.

   - :verified: the clone holds the commit and it is reachable from the
     repository's branch (the configured :branch, else origin/HEAD, else
     HEAD).
   - :failed: the clone holds no such commit, the id names another kind
     of object, the commit is not reachable from the branch, or git
     reports its signature bad.
   - :unverifiable: the name is not configured, or git could not read the
     clone (not a repository, dubious ownership, a deadline).

   Every result carries :repository and :commit, and once the commit was
   found :branch, :reachable and :signature: git's %G? verdict as a word
   (good, bad, unknown-validity, expired-signature, expired-key,
   revoked-key, cannot-check, none). Only a bad signature fails the check;
   whether a commit must be signed is the reader's judgement."
  (:require [briko.git :as git]
            [clojure.string :as str]
            [kajero.evidence :as ev]))

(def ^:private name-pattern
  "A repository name: path-like segments of letters, digits, `.`, `_` and
   `-`, which neither start with a `.` nor are empty."
  #"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}){0,3}")

(def ^:private id-pattern #"[0-9a-f]{40}|[0-9a-f]{64}")

(def ^:private prefixed
  (re-pattern (str "^git:(" name-pattern ")@(" id-pattern ")$")))

(def ^:private bare
  (re-pattern (str "^([A-Za-z0-9_][A-Za-z0-9._-]{0,99}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99})@(" id-pattern ")$")))

(defn valid-name?
  "Whether `s` may name a repository in the configuration."
  [s]
  (boolean (and (string? s) (re-matches name-pattern s))))

(defn reader
  "The `cites` function over the configured repository names `names`: an
   evidence string to {:evidence :repository :commit}, or nil."
  [names]
  (let [names (set names)]
    (fn [item]
      (if-let [[_ repo id] (re-matches prefixed item)]
        {:evidence item :repository repo :commit id}
        (when-let [[_ repo id] (re-matches bare item)]
          (when (contains? names repo)
            {:evidence item :repository repo :commit id}))))))

(def ^:private signature-words
  {"G" "good" "B" "bad" "U" "unknown-validity" "X" "expired-signature" "Y" "expired-key"
   "R" "revoked-key" "E" "cannot-check" "N" "none"})

(def call-timeout-ms
  "The deadline of one git call."
  10000)

(def ^:private extra-env
  {"GIT_NO_REPLACE_OBJECTS" "1"
   "GIT_CONFIG_COUNT" "2"
   "GIT_CONFIG_KEY_0" "protocol.allow"
   "GIT_CONFIG_VALUE_0" "never"
   "GIT_CONFIG_KEY_1" "core.fsmonitor"
   "GIT_CONFIG_VALUE_1" "false"})

(defn- query-opts
  [opts]
  (merge {:timeout-ms call-timeout-ms} opts {:extra-env (merge extra-env (:extra-env opts))}))

(defn- signature
  "git's verdict on the signature of commit `id` in the clone at `dir`."
  [dir id opts]
  (let [{:keys [exit out timed-out?]}
        (git/git ["-C" dir "log" "-1" "--no-walk" "--format=%G?" "--end-of-options" id]
                 (-> (query-opts opts)
                     (update :extra-env #(merge git/query-environment %))
                     (assoc :unset-env git/repository-variables :max-out-bytes 64)))]
    (if (and (zero? (long exit)) (not timed-out?))
      (get signature-words (str/trim (str out)) "cannot-check")
      "cannot-check")))

(defn- branch-of
  "The revision commits must be reachable from, and its name, or nil."
  [dir branch opts]
  (some (fn [b] (when (git/rev dir (str b "^{commit}") opts) b))
        (if branch [branch] ["refs/remotes/origin/HEAD" "HEAD"])))

(defn check
  "Checks the reference {:repository :commit} against `repositories`, a
   map of name to {:path :branch}. `opts` are passed to briko.git, such as
   :runner for tests."
  [repositories {:keys [repository commit]} & [opts]]
  (let [base {:repository repository :commit commit}
        {:keys [path branch]} (get repositories repository)
        opts (query-opts opts)]
    (if-not path
      (assoc base :verification :unverifiable :reason "no clone of this repository is configured")
      (try
        (let [found (git/rev path (str commit "^{commit}") opts)]
          (cond
            (nil? found)
            (assoc base :verification :failed :reason "the clone holds no such commit")

            (not= found commit)
            (assoc base :verification :failed :reason "the id names an object that is not a commit")

            :else
            (let [b (branch-of path branch opts)
                  reachable (boolean (and b (git/ancestor? path commit b opts)))
                  sig (signature path commit opts)]
              (merge base
                     {:branch (or b branch) :reachable reachable :signature sig}
                     (cond
                       (nil? b) {:verification :unverifiable :reason "the clone has no branch to check reachability from"}
                       (= "bad" sig) {:verification :failed :reason "git reports the commit's signature bad"}
                       (not reachable) {:verification :failed :reason (str "the commit is not reachable from " b)}
                       :else {:verification :verified :reason (str "the commit is reachable from " b)})))))
        (catch clojure.lang.ExceptionInfo e
          (let [t (:type (ex-data e))]
            (assoc base :verification :unverifiable
                   :reason (case t
                             ::git/not-a-repository "the configured clone is not a git repository"
                             ::git/failed (if (:timed-out? (ex-data e))
                                            "git did not answer in time"
                                            "git could not read the clone")
                             "git could not read the clone"))))))))

(def default-ttl-ms
  "How long a result is reused. A push can make a commit reachable, and a
   force-push unreachable; either shows at the latest after this long."
  600000)

(defn resolver
  "The resolver of Git commits over `repositories`, a map of name to
   {:path :branch}. Options of kajero.evidence/checked (:verify, :clock,
   :bound, :ttl-ms) and :git, the options passed to briko.git, for tests."
  [repositories & [{:keys [ttl-ms] git-opts :git :as opts}]]
  (ev/checked (merge (select-keys opts [:verify :clock :bound])
                     {:kind "git"
                      :cites (reader (keys repositories))
                      :check #(check repositories % git-opts)
                      :key (juxt :repository :commit)
                      :ttl-ms (or ttl-ms default-ttl-ms)})))

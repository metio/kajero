;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.usage
  "How often searches return an entry and how often it is opened, counted
   per entry and UTC day beside the notebook and never in it.

   The counts are a measurement of one server: unsigned, never part of the
   record set, and safe to delete. Per entry and day there are three:

     :returned             search results that included the entry
     :opened               reads of the entry
     :opened-after-return  reads that followed a search returning it in the
                           same MCP session

   No selector, query text, result position or actor is kept. A session is
   an id this server minted, held in memory for `session-ttl` after its last
   search, with at most `max-sessions` sessions and `max-returned` entries
   each, so a client can not grow the server's memory by searching or by
   naming sessions. Daily rows older than `retention-days` fold into one
   total per entry, so the counts stay bounded by the number of entries.

   A count is added in memory, on the thread of the search or read, and
   written by `flush!`: every `flush-interval-ms` once `start-flushing!`
   runs, and when the recorder is closed. Writing the counts replaces the
   whole usage file of a flat-file notebook, which grows with the entries
   and the retained days, so it stays off the request path.

   Recording never fails a read. A flush that can not be written is logged
   on stderr and keeps its counts for the next flush, up to `max-pending`
   counts held in memory; a count beyond that is logged and dropped.
   Reading the counts for a report does fail, so a report never mistakes an
   unreadable usage file for one in which nothing was returned."
  (:require [briko.edn :as bedn]
            [briko.fs :as bfs]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.log :as log])
  (:import (java.io File)
           (java.nio.channels FileChannel FileLock)
           (java.nio.file OpenOption StandardOpenOption)
           (java.security SecureRandom)
           (java.sql Connection PreparedStatement ResultSet)
           (java.time Duration Instant LocalDate ZoneOffset)
           (java.util HexFormat)
           (java.util.concurrent ConcurrentHashMap Executors ScheduledExecutorService ScheduledFuture ThreadFactory TimeUnit)))

(def retention-days
  "Daily rows older than this many days fold into one total per entry."
  180)

(def ^Duration session-ttl
  "How long a session is remembered after its last search."
  (Duration/ofMinutes 30))

(def max-sessions
  "The most sessions held at once; the least recently searching one makes
   room for a new one."
  1024)

(def max-returned
  "The most entries one session remembers as returned."
  10000)

(def flush-interval-ms
  "How often a flushing recorder writes the counts it holds."
  30000)

(def max-pending
  "The most counts, one per entry and day, held in memory between flushes."
  100000)

(def ^:private counters [:returned :opened :opened-after-return])

(defn day
  "The UTC day of an instant, as YYYY-MM-DD."
  [^Instant at]
  (str (LocalDate/ofInstant at ZoneOffset/UTC)))

(defn- days-before
  "The day `n` days before the day `d`, both as YYYY-MM-DD."
  [d n]
  (str (.minusDays (LocalDate/parse d) (long n))))

(defn log!
  "A line of the server's log - see kajero.log."
  [& parts]
  (log/emit! {:event "message" :level "warning" :msg (str/join " " parts)}))

(defprotocol Log
  (add! [log day counts]
    "Adds `counts`, {entry {:returned n :opened n :opened-after-return n}},
     to the rows of `day`, and records `day` as the start of counting when
     nothing was counted before.")
  (fold! [log before]
    "Folds the daily rows of days before `before` into the per-entry
     totals, and records `before` as the day the totals reach up to.")
  (snapshot [log]
    "Every count: {:since day :folded-through day
                   :days {entry {day counts}} :folded {entry counts}}."))

(defn- plus
  "The counters of `a` and `b` added, each counter present, 0 when
   neither has it."
  [a b]
  (merge-with + (zipmap counters (repeat 0)) (select-keys a counters) (select-keys b counters)))

;; ------------------------------------------------------------------ SQLite

(def ^:private ddl
  ["CREATE TABLE IF NOT EXISTS usage (
      entry TEXT NOT NULL, day TEXT NOT NULL,
      returned INTEGER NOT NULL DEFAULT 0, opened INTEGER NOT NULL DEFAULT 0,
      opened_after_return INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (entry, day))"
   "CREATE TABLE IF NOT EXISTS usage_folded (
      entry TEXT PRIMARY KEY,
      returned INTEGER NOT NULL DEFAULT 0, opened INTEGER NOT NULL DEFAULT 0,
      opened_after_return INTEGER NOT NULL DEFAULT 0)"
   "CREATE TABLE IF NOT EXISTS usage_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"])

(defn- statement
  "A prepared statement of `sql` on `conn` with `params` bound in order."
  ^PreparedStatement [^Connection conn sql params]
  (let [ps (.prepareStatement conn sql)]
    (doseq [[i p] (map-indexed vector params)]
      (.setObject ps (int (inc i)) p))
    ps))

(defn- execute!
  "Runs the update `sql` with `params` on `conn`; returns the number of
   rows changed."
  [^Connection conn sql & params]
  (with-open [ps (statement conn sql params)]
    (.executeUpdate ps)))

(defn- rows
  "Every row `sql` selects on `conn`, each as a vector of its columns."
  [^Connection conn sql]
  (with-open [ps (statement conn sql [])
              ^ResultSet rs (.executeQuery ps)]
    (let [n (.getColumnCount (.getMetaData rs))]
      (loop [acc []]
        (if (.next rs)
          (recur (conj acc (mapv #(.getObject rs (int (inc %))) (range n))))
          acc)))))

(defn- transact!
  "Runs `f` in one transaction on `conn`, rolled back when it throws."
  [^Connection conn f]
  (locking conn
    (.setAutoCommit conn false)
    (try
      (let [result (f)]
        (.commit conn)
        result)
      (catch Exception e
        (.rollback conn)
        (throw e))
      (finally (.setAutoCommit conn true)))))

(defn- ensure-tables!
  "Creates the usage tables on `conn` the first time it is asked, as
   the atom `created` records."
  [^Connection conn created]
  (when-not @created
    (locking conn (doseq [s ddl] (execute! conn s)))
    (reset! created true)))

(defrecord SqliteLog [^Connection conn created]
  Log
  (add! [_ d counts]
    (ensure-tables! conn created)
    (transact! conn
               (fn []
                 (execute! conn "INSERT OR IGNORE INTO usage_meta (key, value) VALUES ('since', ?)" d)
                 (doseq [[entry {:keys [returned opened opened-after-return]}] counts]
                   (execute! conn "INSERT INTO usage (entry, day, returned, opened, opened_after_return)
                                   VALUES (?, ?, ?, ?, ?)
                                   ON CONFLICT (entry, day) DO UPDATE SET
                                     returned = returned + excluded.returned,
                                     opened = opened + excluded.opened,
                                     opened_after_return = opened_after_return + excluded.opened_after_return"
                             entry d (long (or returned 0)) (long (or opened 0)) (long (or opened-after-return 0)))))))
  (fold! [_ before]
    (ensure-tables! conn created)
    (transact! conn
               (fn []
                 (execute! conn "INSERT INTO usage_folded (entry, returned, opened, opened_after_return)
                                   SELECT entry, SUM(returned), SUM(opened), SUM(opened_after_return)
                                   FROM usage WHERE day < ? GROUP BY entry
                                   ON CONFLICT (entry) DO UPDATE SET
                                     returned = returned + excluded.returned,
                                     opened = opened + excluded.opened,
                                     opened_after_return = opened_after_return + excluded.opened_after_return"
                           before)
                 (execute! conn "DELETE FROM usage WHERE day < ?" before)
                 (execute! conn "INSERT INTO usage_meta (key, value) VALUES ('folded-through', ?)
                                   ON CONFLICT (key) DO UPDATE SET value = MAX(value, excluded.value)"
                           before))))
  (snapshot [_]
    (ensure-tables! conn created)
    (locking conn
      (let [meta (into {} (rows conn "SELECT key, value FROM usage_meta"))
            counts (fn [[r o a]] {:returned r :opened o :opened-after-return a})]
        {:since (get meta "since")
         :folded-through (get meta "folded-through")
         :days (reduce (fn [acc [entry d & cs]] (assoc-in acc [entry d] (counts cs)))
                       {}
                       (rows conn "SELECT entry, day, returned, opened, opened_after_return FROM usage"))
         :folded (into {} (map (fn [[entry & cs]] [entry (counts cs)]))
                       (rows conn "SELECT entry, returned, opened, opened_after_return FROM usage_folded"))}))))

(defn sqlite-log
  "The counts in the `usage` tables of the notebook database behind `conn`,
   outside the record tables. The tables are made by the first count."
  [conn]
  (->SqliteLog conn (atom false)))

;; -------------------------------------------------------------- flat files

(def ^:private empty-counts {:since nil :folded-through nil :days {} :folded {}})

(defn- read-counts
  "The counts in `f`, or none when it does not exist. A file that does not
   read as counts throws, so it is never overwritten by an empty start."
  [^File f]
  (if-not (.exists f)
    empty-counts
    (let [c (edn/read-string (slurp f))]
      (when-not (and (map? c) (map? (:days c)) (map? (:folded c)))
        (throw (ex-info (str "the usage file " f " does not hold usage counts") {:reason :kajero/usage-unreadable})))
      (merge empty-counts c))))

(defn- write-counts!
  "Replaces `f` with `counts`, written by briko.edn/write-string, in one
   rename through the FileOps `ops`, rw-------, so a reader sees the old
   file or the new one and never a part of it."
  [ops ^File f counts]
  (bfs/atomic-write! (.getAbsoluteFile f) (bedn/write-string counts) {:private? true :ops ops}))

(defn- add-counts
  "The counts `c` with `counts` added to the rows of day `d`, and `d`
   as the start of counting when nothing was counted before."
  [c d counts]
  (reduce-kv (fn [acc entry cs] (update-in acc [:days entry d] plus cs))
             (update c :since #(or % d))
             counts))

(defn- fold-counts
  "The counts `c` with every daily row before the day `before` folded
   into the per-entry totals; `c` itself when there is none."
  [c before]
  (let [old (for [[entry ds] (:days c) [d cs] ds :when (neg? (compare d before))] [entry d cs])]
    (if (empty? old)
      c
      (-> (reduce (fn [acc [entry d cs]]
                    (-> acc
                        (update-in [:folded entry] plus cs)
                        (update-in [:days entry] dissoc d)))
                  c old)
          (update :days #(into {} (remove (comp empty? val)) %))
          (update :folded-through #(if (and % (pos? (compare % before))) % before))))))

(def ^:private file-monitors (ConcurrentHashMap.))

(defn- with-file-lock
  "Calls `f` holding the lock of the usage file `file`: a monitor per file
   in this process, and an exclusive OS lock on `<file>.lock` between
   processes. Every `kajero mcp`, `kajero serve` and CLI command on a
   flat-file notebook writes the same usage file, and each write reads the
   whole file and replaces it, so without the lock two of them lose each
   other's counts. The JVM refuses a second OS lock on one file from the
   same process, hence the monitor around it."
  [^File file f]
  (let [monitor (.computeIfAbsent ^ConcurrentHashMap file-monitors (.getCanonicalPath file)
                                  (reify java.util.function.Function (apply [_ _] (Object.))))]
    (locking monitor
      (.mkdirs (.getParentFile (.getAbsoluteFile file)))
      (with-open [ch (FileChannel/open (.toPath (io/file (str (.getAbsolutePath file) ".lock")))
                                       ^"[Ljava.nio.file.OpenOption;"
                                       (into-array OpenOption [StandardOpenOption/CREATE StandardOpenOption/WRITE]))
                  ^FileLock _ (.lock ch)]
        (f)))))

(defrecord FileLog [^File file ops]
  Log
  (add! [_ d counts]
    (with-file-lock file
      #(write-counts! ops file (add-counts (read-counts file) d counts))))
  (fold! [_ before]
    (with-file-lock file
      #(when (.exists file)
         (let [c (read-counts file)
               folded (fold-counts c before)]
           (when-not (identical? c folded)
             (write-counts! ops file folded))))))
  ;; a write replaces the file in one rename, so a read needs no lock
  (snapshot [_] (read-counts file)))

(defn file-log
  "The counts in the EDN file `path`, made by the first count. Option
   :ops, the briko.fs/FileOps that write the file: briko.fs/real-ops; a
   test passes a briko.fs.fake to make a step fail."
  ([path] (file-log path nil))
  ([path {:keys [ops]}]
   (->FileLog (io/file path) (or ops bfs/real-ops))))

(defn beside
  "The usage file of the flat-file notebook in `dir`: `<dir>.usage.edn`
   next to the directory, so nothing that copies the records copies it."
  ^File [dir]
  (let [d (.getAbsoluteFile (io/file dir))]
    (io/file (.getParentFile d) (str (.getName d) ".usage.edn"))))

;; ---------------------------------------------------------------- recorder

(defn recorder
  "Counts into `log`, with the sessions of this server and the counts not
   yet flushed in memory."
  [log]
  {:log log :sessions (atom {}) :folded-day (atom nil) :pending (atom {}) :flusher (atom nil)})

(defn- expired?
  "Whether the session last touched at :touched has expired at `at`."
  [{:keys [touched]} ^Instant at]
  (.isBefore ^Instant (.plus ^Instant touched session-ttl) at))

(defn- make-room
  "The sessions without expired ones, and without the least recently
   searching ones beyond what leaves room for one more."
  [sessions at]
  (let [live (into {} (remove (fn [[_ s]] (expired? s at))) sessions)]
    (if (< (count live) max-sessions)
      live
      (into {} (take (dec max-sessions)) (sort-by (comp :touched val) #(compare %2 %1) live)))))

(defn new-session-id
  "A session id nobody can guess."
  []
  (.formatHex (HexFormat/of) (let [b (byte-array 16)] (.nextBytes (SecureRandom.) b) b)))

(defn start-session!
  "Remembers a new session and returns its id."
  [{:keys [sessions]} at]
  (let [id (new-session-id)]
    (swap! sessions #(assoc (make-room % at) id {:touched at :returned #{}}))
    id))

(defn live-session
  "`id` when it names a session this server remembers, else nil, so a
   client can not bring a session id of its own."
  [{:keys [sessions]} id at]
  (when-let [s (and id sessions (get @sessions id))]
    (when-not (expired? s at) id)))

(defn- track!
  "Records that `session` was returned `entries` at `at`, starting it
   afresh when it is new or expired, making room among the sessions for a
   new one and keeping at most max-returned entries per session."
  [{:keys [sessions]} session entries at]
  (when session
    (swap! sessions
           (fn [ss]
             (let [s (get ss session)
                   s (if (or (nil? s) (expired? s at)) {:returned #{}} s)
                   ss (if (contains? ss session) ss (make-room ss at))]
               (assoc ss session
                      (-> s
                          (assoc :touched at)
                          (update :returned #(into % (take (max 0 (- max-returned (count %)))) entries)))))))))

(defn- returned-in?
  "Whether a search of the live `session` returned `entry` before `at`."
  [{:keys [sessions]} session entry at]
  (boolean (when-let [s (and session (get @sessions session))]
             (and (not (expired? s at)) (contains? (:returned s) entry)))))

(defn- held-counts
  "How many counts, one per entry and day, `pending` holds."
  [pending]
  (reduce + 0 (map count (vals pending))))

(defn- merge-pending
  "`pending`, {day {entry counts}}, with `counts` of day `d` added."
  [pending d counts]
  (update pending d #(merge-with plus % counts)))

(defn- count!
  "Adds `counts` to the counts of `at`'s day held in memory, or logs and
   drops them when that would hold more than max-pending."
  [{:keys [pending]} what at counts]
  (let [d (day at)
        [before after] (swap-vals! pending
                                   (fn [p]
                                     (let [merged (merge-pending p d counts)]
                                       (if (< (long max-pending) (long (held-counts merged))) p merged))))]
    (when (identical? before after)
      (log! "kajero: usage not recorded for" what "- the counts not yet flushed are at their bound"))))

(defn flush!
  "Writes the counts held in memory to the log, day by day. A day that can
   not be written is logged and kept for the next flush. nil."
  [{:keys [log folded-day pending]}]
  (when pending
    (locking pending
      (let [[taken] (swap-vals! pending (constantly {}))]
        (doseq [[d counts] (sort-by key taken)]
          (try
            (when-not (= d @folded-day)
              (fold! log (days-before d retention-days))
              (reset! folded-day d))
            (add! log d counts)
            (catch Exception e
              (swap! pending merge-pending d counts)
              (log! "kajero: usage not recorded for" (count counts) (if (= 1 (count counts)) "entry" "entries")
                    "of" d "- kept for the next flush -"
                    (or (ex-message e) (.getName (class e)))))))))
    nil))

(defonce ^:private scheduler
  (delay (Executors/newSingleThreadScheduledExecutor
          (reify ThreadFactory
            (newThread [_ r] (doto (Thread. ^Runnable r "kajero-usage-flush") (.setDaemon true)))))))

(defn start-flushing!
  "Flushes the recorder every `interval-ms` (flush-interval-ms by default)
   on a daemon thread, until close!. Returns the recorder."
  [rec & [interval-ms]]
  (let [ms (long (or interval-ms flush-interval-ms))
        task (fn []
               ;; any Throwable would end the schedule, and flush! logs its own failures
               (try (flush! rec)
                    #_{:splint/disable [lint/catch-throwable]}
                    (catch Throwable e (log! "kajero: usage flush failed -" (or (ex-message e) (.getName (class e)))))))]
    (some-> ^ScheduledFuture (deref (:flusher rec)) (.cancel false))
    (reset! (:flusher rec)
            (.scheduleWithFixedDelay ^ScheduledExecutorService @scheduler ^Runnable task ms ms TimeUnit/MILLISECONDS))
    rec))

(defn close!
  "Stops the periodic flush and writes what is still held. nil."
  [rec]
  (when rec
    (some-> ^ScheduledFuture (deref (:flusher rec)) (.cancel false))
    (flush! rec)))

(defn searched!
  "Counts that a search returned `entries`, and remembers them for
   `session` when there is one. nil."
  [rec session entries at]
  (when (and rec (seq entries))
    (track! rec session entries at)
    (count! rec "a search" at (zipmap entries (repeat {:returned 1})))
    nil))

(defn opened!
  "Counts that `entry` was read, and that the read followed a search of
   the same session that returned it. nil."
  [rec session entry at]
  (when (and rec entry)
    (let [after? (returned-in? rec session entry at)]
      (count! rec "a read" at {entry (cond-> {:opened 1} after? (assoc :opened-after-return 1))})
      nil)))

(defn- with-pending
  "The counts `c` with the counts held in memory, `pending`, added."
  [c pending]
  (reduce-kv (fn [acc d counts]
               (reduce-kv (fn [acc entry cs] (update-in acc [:days entry d] plus cs))
                          (update acc :since #(if (or (nil? %) (neg? (compare d %))) d %))
                          counts))
             c
             pending))

(defn counts
  "Every count of the recorder - see `snapshot` - including those not yet
   flushed, or the empty counts when there is no recorder. Throws ex-info
   {:reason :kajero/usage-unreadable} when the counts can not be read."
  [rec]
  (if-not rec
    empty-counts
    ;; a flush holds this lock while it moves counts from memory to the
    ;; log, so no count is read from both or from neither
    (let [{:keys [pending log]} rec]
      (locking pending
        (try (with-pending (snapshot log) @pending)
             (catch Exception e
               (throw (ex-info (str "the usage counts can not be read: " (ex-message e))
                               {:reason :kajero/usage-unreadable} e))))))))

(defn of-entry
  "The counts of one entry, for a selector: {:since :folded-through :days
   {day counts} :folded counts}."
  [all entry]
  {:since (:since all)
   :folded-through (:folded-through all)
   :days (get-in all [:days entry] {})
   :folded (get-in all [:folded entry])})

(defn returned-since
  "How many times searches returned the entry on day `since` or later. The
   folded totals count when `since` precedes the day they reach up to,
   because they may hold days after it."
  [{:keys [days folded folded-through]} since]
  (+ (reduce + 0 (for [[d cs] days :when (or (nil? since) (not (neg? (compare d since))))] (:returned cs 0)))
     (if (and folded (or (nil? since) (and folded-through (neg? (compare since folded-through)))))
       (:returned folded 0)
       0)))

(defn total
  "The sum of counter `k` over every day and the folded total."
  [{:keys [days folded]} k]
  (+ (reduce + 0 (map #(get % k 0) (vals days))) (get folded k 0)))

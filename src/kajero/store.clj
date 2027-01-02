;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.store
  "Where a notebook keeps its records. Every store is append-only: a revision,
   an observation, a link and a page version are written once and never
   changed, so the history of an entry is its records in order.

   Two stores implement the same protocol: one SQLite database, and a
   directory of EDN files that can be read, diffed and grepped without
   kajero. A record is a map; its signature, when it has one, travels beside
   it as :sig.

   Every record is named by its content hash (ADR 0002), revisions too in
   a notebook of layout 2. A notebook of layout 1 - written before
   revisions were content-addressed - is read the same way and keeps
   writing its revisions by :seq until `kajero store migrate` moves it to
   layout 2 (see kajero.layout); nothing changes the layout on its own."
  (:require [briko.fs :as bfs]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.log :as log]
            [kajero.print :as kp]
            [kajero.record :as record]
            [kajero.revisions :as revs])
  (:import (java.io File)
           (java.nio.channels FileChannel FileLock)
           (java.nio.file Files OpenOption StandardOpenOption)
           (java.sql Connection DriverManager PreparedStatement ResultSet)
           (java.util.concurrent ConcurrentHashMap)
           (java.util.function Function)))

(defprotocol Store
  (revisions [store entry] "The entry's revisions, oldest first.")
  (observations [store entry] "The observations of the entry's revisions.")
  (links [store entry] "The links whose source or target is the entry.")
  (entries [store] "The id of every entry.")
  (page-versions [store] "Every version of every page.")
  (append! [store kind rec sig]
    "Appends a record of kind :revision, :observation, :link or :page. A
     revision must build on exactly the entry's heads as the store holds
     them when it lands - its :base, or its :bases when it joins a fork,
     and none for a new entry - or it is refused with ex-info {:reason
     :kajero/stale-base}, so two writers building on the same revision of
     one store can not both land. In a notebook of layout 1 a revision whose
     :seq is taken is refused the same way."))

(defprotocol Replica
  (layout [store]
    "1 when the store names revisions by :seq, 2 when it names them by
     their content hash.")
  (listing [store]
    "Every record the store holds, as {:kind :record :key}: the record
     with its signature as :sig, and :key the name the store keeps it
     under - its path below a flat-file notebook, the hash column of a
     SQLite row - so a reader can check that the name fits the content. A
     record that can not be read is {:kind :key :error message}. A store
     that writes a record before its signature marks a record it read
     without one :sig-pending? while its writer may still be about to
     write the signature.")
  (put! [store kind rec sig]
    "Adds a record exactly as it is, whatever the entry's heads, unless
     the store holds its hash already, and adds the signature `sig` to a
     record held without one. Never replaces a record or a signature.
     A store that keeps a record and its signature apart writes the
     signature first, so a put cut off halfway leaves a signature beside
     no record - which no listing reads and the next put replaces -
     rather than a record that reads as unsigned. Returns :added, :signed
     or :present. For kajero sync and the migration; every write of a
     writer goes through append!."))

(defprotocol Inventory
  (inventory [store]
    "{hash signed?} of every readable record the store holds: what a sync
     into it needs to know to copy only what is missing."))

(defprotocol Feed
  (changes [store cursor]
    "The records appended since `cursor`, by this process or any other, as
     {:cursor c :records [[kind record] ...]}. A nil cursor asks for every
     record; pass the returned :cursor to the next call. Records come in
     the order they were appended where the store knows it, and a record
     may be reported again, so a reader keeps each one once by its hash."))

(defprotocol Summary
  (head [store entry]
    "The entry's current revision, or nil: its one head, or of the heads
     of a forked entry the one kajero.revisions/current shows first.")
  (heads [store entry]
    "{hash revision} of the entry's heads - see kajero.revisions/heads.")
  (authorship [store entry]
    "{:actors #{...} :evidence [...]}: the actors of every revision of the
     entry, and the evidence items of every revision, each once, in the
     order the revisions and their evidence name them."))

(defn ordered-evidence
  "The items of `evidence-lists`, given oldest revision first, each once
   in the order they first appear."
  [evidence-lists]
  (into [] (comp cat (distinct)) evidence-lists))

(defn summarize
  "The authorship of `revisions`, oldest first, as Summary/authorship
   answers it."
  [revisions]
  {:actors (into #{} (map :actor) revisions)
   :evidence (ordered-evidence (map :evidence revisions))})

(extend-protocol Summary
  Object
  (head [store entry] (revs/current (heads store entry)))
  (heads [store entry] (revs/heads record/hash-of (revisions store entry)))
  (authorship [store entry] (summarize (revisions store entry))))

(defprotocol Derived
  (head-values [store entry rev]
    "The values derived from `rev` - see kajero.derived/values - that the
     store keeps while `rev` is a head of the entry, or nil when it keeps
     none. Only the very record the store answers as a head has them: an
     equal one, or one superseded since it was read, gets nil and never
     the values of another record.")
  (hashed-observations [store entry]
    "[[hash observation] ...] of the entry's observations, in the order
     `observations` gives them."))

(extend-protocol Derived
  Object
  (head-values [_ _ _] nil)
  (hashed-observations [store entry]
    (mapv (juxt record/hash-of identity) (observations store entry))))

(extend-protocol Inventory
  Object
  (inventory [store]
    (into {} (keep (fn [{:keys [record]}]
                     (when record [(record/hash-of record) (some? (:sig record))])))
          (listing store))))

(defprotocol Generation
  (generation [store]
    "A number that grows whenever the records the store answers with
     change, so a value derived from all of them can be kept until it
     does; nil for a store that does not count its changes."))

(extend-protocol Generation
  Object
  (generation [_] nil))

(defn- seq-taken!
  "Refuses the revision `rec` as built on a base that is no longer current:
   its :seq is taken, or its bases are not the entry's heads."
  [rec]
  (throw (ex-info "the base is not the current revision"
                  {:reason :kajero/stale-base :entry (:entry rec)})))

(defn- check-heads!
  "Refuses the revision `rec` unless it builds on exactly the heads of
   `held`, the entry's revisions as the store holds them now."
  [rec held]
  (when-not (= (set (revs/bases-of rec)) (set (keys (revs/heads record/hash-of held))))
    (seq-taken! rec)))

(defn layout-refused!
  "Refuses to put a revision into a store of layout 1, which names
   revisions by :seq and so can not hold two revisions of one depth."
  []
  (throw (ex-info "the notebook names revisions by :seq; run kajero store migrate before syncing into it"
                  {:reason :kajero/layout-1})))

(def current-layout
  "The layout a new notebook is created in: revisions named by their
   content hash."
  2)

;; ------------------------------------------------------------------ SQLite

(def revisions-v1-ddl
  "The revisions table of a SQLite notebook of layout 1, whose unique key
   refuses a second revision of one depth."
  "CREATE TABLE IF NOT EXISTS revisions (
      hash TEXT PRIMARY KEY, entry TEXT NOT NULL, seq INTEGER NOT NULL,
      record TEXT NOT NULL, sig BLOB, UNIQUE (entry, seq))")

(def revisions-v2-ddl
  "The revisions table of layout 2: keyed by hash alone, so two revisions
   of one depth - a fork - can both be held."
  ["CREATE TABLE IF NOT EXISTS revisions (
      hash TEXT PRIMARY KEY, entry TEXT NOT NULL, seq INTEGER NOT NULL,
      record TEXT NOT NULL, sig BLOB)"
   "CREATE INDEX IF NOT EXISTS revisions_by_entry ON revisions (entry, seq)"])

(def ^:private schema
  ["CREATE TABLE IF NOT EXISTS observations (
      hash TEXT PRIMARY KEY, entry TEXT NOT NULL, revision TEXT NOT NULL,
      record TEXT NOT NULL, sig BLOB)"
   "CREATE TABLE IF NOT EXISTS links (
      hash TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
      record TEXT NOT NULL, sig BLOB)"
   "CREATE TABLE IF NOT EXISTS pages (
      hash TEXT PRIMARY KEY, name TEXT NOT NULL, record TEXT NOT NULL, sig BLOB)"
   "CREATE INDEX IF NOT EXISTS observations_by_entry ON observations (entry)"
   "CREATE INDEX IF NOT EXISTS links_by_source ON links (source)"
   "CREATE INDEX IF NOT EXISTS links_by_target ON links (target)"])

(defn- bind!
  "`ps` with each of `params` bound to its parameter, in order."
  ^PreparedStatement [^PreparedStatement ps params]
  (doseq [[i p] (map-indexed vector params)]
    (.setObject ps (int (inc i)) p))
  ps)

;; One connection serves every thread of the process. Each statement holds
;; the connection's monitor while it runs, the same monitor kajero.usage
;; holds for a transaction, so a record is never written inside somebody
;; else's transaction and no two statements interleave on the connection.

(defn- execute!
  "Runs the update `sql` with `params` on `conn`, holding its lock; returns
   the number of rows changed."
  [^Connection conn sql & params]
  (locking conn
    (with-open [ps (bind! (.prepareStatement conn sql) params)]
      (.executeUpdate ps))))

(defn- query
  "The rows `sql` with `params` selects on `conn`, holding its lock: the
   first column as :record and, when there is a second, its bytes as :sig."
  [^Connection conn sql & params]
  (locking conn
    (with-open [ps (bind! (.prepareStatement conn sql) params)
                ^ResultSet rs (.executeQuery ps)]
      (loop [rows []]
        (if (.next rs)
          (recur (conj rows {:record (.getString rs 1) :sig (when (> (.getColumnCount (.getMetaData rs)) 1) (.getBytes rs 2))}))
          rows)))))

(defn- query-since
  "Rows of `table` whose rowid is above `after`, as [rowid record sig]. A
   row takes a rowid above every other of its table when it is inserted
   and again when put! adds its signature, so a row changed since `after`
   is among them."
  [^Connection conn table after]
  (locking conn
    (with-open [ps (bind! (.prepareStatement conn (str "SELECT rowid, record, sig FROM " table
                                                       " WHERE rowid > ? ORDER BY rowid"))
                          [after])
                ^ResultSet rs (.executeQuery ps)]
      (loop [rows []]
        (if (.next rs)
          (recur (conj rows [(.getLong rs 1) (.getString rs 2) (.getBytes rs 3)]))
          rows)))))

(def ^:private tables
  {:revision "revisions" :observation "observations" :link "links" :page "pages"})

(defn- readable
  "What (parse) returns, or nil with a warning naming the record of `kind`
   at `where` when it throws. A Feed leaves out a record it can not read,
   as a listing reports it apart, so one broken record never stops a
   reader from taking in all the others."
  [kind where parse]
  (try (parse)
       (catch Exception e
         (log/message! "warning" "the" (name kind) "record at" where "can not be read and is left out -"
                       (or (ex-message e) (.getName (class e))))
         nil)))

(defn- read-rows
  "The records of `rows` from `query`, each read from its EDN text with
   its signature as :sig."
  [rows]
  (mapv (fn [{:keys [record sig]}] (assoc (edn/read-string record) :sig sig)) rows))

(defn sqlite-layout
  "The layout of the SQLite notebook on `conn`: 2 once its user_version
   says so, else 1."
  [^Connection conn]
  (locking conn
    (with-open [st (.createStatement conn)
                ^ResultSet rs (.executeQuery st "PRAGMA user_version")]
      (if (and (.next rs) (<= 2 (.getLong rs 1))) 2 1))))

(def ^:private busy-timeout-ms
  "How long a connection waits for another connection's write lock."
  10000)

(defn transact!
  "Runs `f` in one write transaction on `conn`, holding its lock, rolled
   back when it throws. The transaction takes SQLite's write lock when it
   begins (BEGIN IMMEDIATE): a deferred one that reads first and writes
   later fails with SQLITE_BUSY, without waiting, when another connection
   wrote in between, while an immediate one waits out the busy timeout
   for its turn and then reads what that writer left."
  [^Connection conn f]
  (locking conn
    (with-open [st (.createStatement conn)]
      (.execute st "BEGIN IMMEDIATE")
      (try
        (let [result (f)]
          (.execute st "COMMIT")
          result)
        (catch Exception e
          (.execute st "ROLLBACK")
          (throw e))))))

(defn- sqlite-revisions
  [conn entry]
  (revs/ordered record/hash-of
                (read-rows (query conn "SELECT record, sig FROM revisions WHERE entry = ? ORDER BY seq" entry))))

(defn- unique-violation?
  [e]
  (and (instance? java.sql.SQLException e) (re-find #"UNIQUE" (str (ex-message e)))))

(defrecord SqliteStore [^Connection conn read-only?]
  Store
  (revisions [_ entry] (sqlite-revisions conn entry))
  (observations [_ entry]
    (read-rows (query conn "SELECT record, sig FROM observations WHERE entry = ?" entry)))
  (links [_ entry]
    (read-rows (query conn "SELECT record, sig FROM links WHERE source = ? OR target = ?" entry entry)))
  (entries [_]
    (map :record (query conn "SELECT DISTINCT entry FROM revisions")))
  (page-versions [_]
    (read-rows (query conn "SELECT record, sig FROM pages")))
  (append! [_ kind rec sig]
    (when read-only? (throw (ex-info "the notebook is open read-only" {:reason :kajero/read-only})))
    (let [hash (record/hash-of rec)
          text (kp/edn-str rec)]
      (try
        (case kind
          :revision (transact! conn
                               (fn []
                                 (check-heads! rec (sqlite-revisions conn (:entry rec)))
                                 (execute! conn "INSERT INTO revisions (hash, entry, seq, record, sig) VALUES (?, ?, ?, ?, ?)"
                                           hash (:entry rec) (:seq rec) text sig)))
          :observation (execute! conn "INSERT INTO observations (hash, entry, revision, record, sig) VALUES (?, ?, ?, ?, ?)"
                                 hash (:entry rec) (:revision rec) text sig)
          :link (execute! conn "INSERT INTO links (hash, source, target, record, sig) VALUES (?, ?, ?, ?, ?)"
                          hash (:source rec) (:target rec) text sig)
          :page (execute! conn "INSERT INTO pages (hash, name, record, sig) VALUES (?, ?, ?, ?)"
                          hash (:name rec) text sig))
        (catch java.sql.SQLException e
          (if (and (= :revision kind) (unique-violation? e))
            (seq-taken! rec)
            (throw e))))
      hash))
  Replica
  (layout [_] (sqlite-layout conn))
  (listing [_]
    (for [[kind table] tables
          {:keys [hash record sig]} (locking conn
                                      (with-open [ps (.prepareStatement conn (str "SELECT hash, record, sig FROM " table " ORDER BY rowid"))
                                                  ^ResultSet rs (.executeQuery ps)]
                                        (loop [rows []]
                                          (if (.next rs)
                                            (recur (conj rows {:hash (.getString rs 1) :record (.getString rs 2) :sig (.getBytes rs 3)}))
                                            rows))))]
      (try {:kind kind :key hash :record (assoc (edn/read-string record) :sig sig)}
           (catch Exception e {:kind kind :key hash :error (or (ex-message e) (.getName (class e)))}))))
  (put! [_ kind rec sig]
    (when read-only? (throw (ex-info "the notebook is open read-only" {:reason :kajero/read-only})))
    (when (and (= :revision kind) (= 1 (sqlite-layout conn))) (layout-refused!))
    (let [rec (dissoc rec :sig)
          hash (record/hash-of rec)
          text (kp/edn-str rec)
          table (tables kind)
          added (case kind
                  :revision (execute! conn "INSERT OR IGNORE INTO revisions (hash, entry, seq, record, sig) VALUES (?, ?, ?, ?, ?)"
                                      hash (:entry rec) (:seq rec) text sig)
                  :observation (execute! conn "INSERT OR IGNORE INTO observations (hash, entry, revision, record, sig) VALUES (?, ?, ?, ?, ?)"
                                         hash (:entry rec) (:revision rec) text sig)
                  :link (execute! conn "INSERT OR IGNORE INTO links (hash, source, target, record, sig) VALUES (?, ?, ?, ?, ?)"
                                  hash (:source rec) (:target rec) text sig)
                  :page (execute! conn "INSERT OR IGNORE INTO pages (hash, name, record, sig) VALUES (?, ?, ?, ?)"
                                  hash (:name rec) text sig))]
      (cond
        (pos? (long added)) :added
        ;; the row moves above every other, so the Feed of a process that
        ;; read it unsigned reads it again with its signature
        (and sig (pos? (long (execute! conn (str "UPDATE " table " SET sig = ?, rowid = (SELECT max(rowid) + 1 FROM " table ")"
                                                 " WHERE hash = ? AND sig IS NULL")
                                       sig hash))))
        :signed
        :else :present)))
  Feed
  (changes [_ cursor]
    (reduce (fn [acc [kind table]]
              (let [rows (query-since conn table (get cursor kind 0))]
                (-> acc
                    (update :records into
                            (keep (fn [[rowid record sig]]
                                    (when-let [rec (readable kind (str table " row " rowid) #(edn/read-string record))]
                                      [kind (assoc rec :sig sig)])))
                            rows)
                    (assoc-in [:cursor kind] (if (seq rows) (first (peek rows)) (get cursor kind 0))))))
            {:cursor {} :records []}
            tables)))

(defn- table-exists?
  [^Connection conn table]
  (with-open [ps (bind! (.prepareStatement conn "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?") [table])
              ^ResultSet rs (.executeQuery ps)]
    (.next rs)))

(defn sqlite
  "The SQLite store at `path`, created when missing. A new database is
   created in layout 2 unless :layout says 1 (for tests of the old
   layout); an existing one keeps its layout. With :read-only? the file
   must exist, and nothing is created or written."
  ([path] (sqlite path nil))
  ([path {:keys [layout read-only?]}]
   (when (and read-only? (not (.isFile (io/file path))))
     (throw (ex-info (str "no notebook at " path) {:reason :kajero/no-notebook :path (str path)})))
   (let [conn (DriverManager/getConnection (str "jdbc:sqlite:" path))]
     (with-open [st (.createStatement conn)]
       (.execute st (str "PRAGMA busy_timeout = " busy-timeout-ms)))
     (when-not read-only?
       (let [fresh? (not (table-exists? conn "revisions"))]
         (with-open [st (.createStatement conn)]
           (if (and fresh? (not= 1 layout))
             (do (doseq [ddl revisions-v2-ddl] (.execute st ddl))
                 (.execute st (str "PRAGMA user_version = " current-layout)))
             (.execute st revisions-v1-ddl))
           (doseq [ddl schema] (.execute st ddl)))))
     (->SqliteStore conn (boolean read-only?)))))

;; -------------------------------------------------------------- flat files
;;
;;   <dir>/layout.edn                                   {:layout 2}
;;   <dir>/entries/<entry>/revisions/<hash>.edn         layout 2
;;   <dir>/entries/<entry>/revisions/<seq>.edn          layout 1, :seq zero-padded
;;   <dir>/entries/<entry>/observations/<hash>.edn
;;   <dir>/links/<hash>.edn
;;   <dir>/pages/<hash>.edn
;;
;; A signature is the file beside its record with .sig appended. A
;; notebook without layout.edn that already holds entries is of layout 1;
;; a new one is created in layout 2. Both names of a revision are read in
;; either layout, so a notebook part-way through `kajero store migrate`,
;; or one an older kajero wrote a revision into after the migration,
;; reads whole.
;;
;; A revision lands only while holding the notebook's write lock - a
;; monitor per directory within the process, and an OS lock on
;; <dir>/.kajero.lock between processes - and only if it builds on the
;; entry's heads as the files show them under that lock. In layout 1 the
;; record file is also created only if no file of its :seq exists, which
;; keeps a writer that predates the lock from landing a second revision of
;; one depth.
;;
;; Both files appear whole and owner-only: briko.fs stages each in a hidden
;; temporary file in the same directory, whose name no reader lists, forces
;; it to disk and then links (a record, briko.fs/atomic-create!) or renames
;; (a signature, briko.fs/atomic-write!) it into place, forcing the
;; directory after. A reader that lists the directory while a write runs
;; would otherwise read an empty or partial file, and an empty signature
;; reads as a signature that does not verify rather than as one still to
;; come, so the record would never be read again. A file system without
;; hard links or atomic renames is refused rather than written in place.

(def layout-file
  "The file naming a flat-file notebook's layout, beside entries/."
  "layout.edn")

(def lock-file
  "The file a flat-file notebook's writers lock between processes. It
   holds nothing and is no record."
  ".kajero.lock")

(def ^:private hash-name #"sha256-[0-9a-f]{64}\.edn")

(def ^:private seq-name #"[0-9]{8}\.edn")

(defn content-addressed-name?
  "Whether `file-name` is a record file named by a content hash."
  [file-name]
  (boolean (re-matches hash-name file-name)))

(defn seq-name?
  "Whether `file-name` is a revision file of layout 1, named by its :seq."
  [file-name]
  (boolean (re-matches seq-name file-name)))

(defn seq-file-name
  "The layout-1 file name of the revision `rec`."
  [rec]
  (format "%08d.edn" (:seq rec)))

(defn dir-layout
  "The layout of the flat-file notebook in `dir`: what layout.edn names,
   else 1."
  [^File dir]
  (let [f (io/file dir layout-file)]
    (if (.isFile f)
      (let [{:keys [layout]} (edn/read-string (slurp f))]
        (if (int? layout)
          layout
          (throw (ex-info (str f " names no layout") {:reason :kajero/bad-layout :file (str f)}))))
      1)))

(defn write-layout!
  "Marks the flat-file notebook in `dir` as of `layout`, replacing the
   file in one rename."
  [ops ^File dir layout]
  (bfs/atomic-write! (io/file dir layout-file) (.getBytes (str (kp/edn-str {:layout layout}) "\n") "UTF-8")
                     {:private? true :ops ops}))

(def ^:private dir-monitors (ConcurrentHashMap.))

(defn with-write-lock
  "Calls `f` holding the write lock of the flat-file notebook in `dir`:
   its monitor in this process, and an exclusive OS lock on its lock file,
   which the OS releases when the process ends however it ends."
  [^File dir f]
  (let [monitor (.computeIfAbsent ^ConcurrentHashMap dir-monitors (.getCanonicalPath dir)
                                  (reify Function (apply [_ _] (Object.))))]
    (locking monitor
      (with-open [ch (FileChannel/open (.toPath (io/file dir lock-file))
                                       ^"[Ljava.nio.file.OpenOption;"
                                       (into-array OpenOption [StandardOpenOption/CREATE StandardOpenOption/WRITE]))
                  ^FileLock _ (.lock ch)]
        (f)))))

(defn- create-new!
  "Creates `f` holding `bytes`, whole and rw-------, through the FileOps
   `ops`, creating its directory first. Anything already at `f` is refused
   with ex-info {:type :briko.fs/exists}."
  [ops ^File f ^bytes bytes]
  (io/make-parents f)
  (bfs/atomic-create! f bytes {:ops ops}))

(defn- created?
  "Creates `f` like create-new!, answering false when it exists already."
  [ops ^File f ^bytes bytes]
  (try (create-new! ops f bytes) true
       (catch clojure.lang.ExceptionInfo e
         (if (= ::bfs/exists (:type (ex-data e))) false (throw e)))))

(defn- put-whole!
  "Replaces `f` with `bytes` in one rename, rw-------, through the FileOps
   `ops`."
  [ops ^File f ^bytes bytes]
  (bfs/atomic-write! f bytes {:private? true :ops ops}))

(defn read-file
  "The record in the EDN file `f`, with the bytes of the .sig file beside
   it as :sig, nil when there is none yet."
  [^File f]
  (let [sig (io/file (str f ".sig"))]
    (assoc (edn/read-string (slurp f))
           :sig (when (.isFile sig) (Files/readAllBytes (.toPath sig))))))

(defn parse-record
  "The record in the UTF-8 EDN bytes `bs`, with `sig` (bytes or nil) as
   :sig, as read-file reads a file."
  [^bytes bs sig]
  (assoc (edn/read-string (String. bs java.nio.charset.StandardCharsets/UTF_8)) :sig sig))

(def ^:private entry-name #"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")

(defn plain-entry?
  "Whether `s` may name an entry's directory: letters, digits, `.`, `_`
   and `-`, starting with a letter or digit, so it never climbs out of
   entries/ nor names a hidden file."
  [s]
  (boolean (and (string? s) (re-matches entry-name s))))

(defn record-key
  "The path below a flat-file notebook of layout 2 - and the object key
   below a bucket's prefix - of the record `rec` of `kind` whose hash is
   `hash`."
  [kind rec hash]
  (case kind
    :revision (str "entries/" (:entry rec) "/revisions/" hash ".edn")
    :observation (str "entries/" (:entry rec) "/observations/" hash ".edn")
    :link (str "links/" hash ".edn")
    :page (str "pages/" hash ".edn")))

(defn- edn-files
  "The .edn files in `dir`, sorted by name; staged and signature files
   are left out."
  [^File dir]
  (->> (.listFiles dir)
       (filter #(and (.isFile ^File %) (str/ends-with? (.getName ^File %) ".edn")))
       (sort-by #(.getName ^File %))))

(def ^:private sig-grace-ms
  "How long a record file read without a signature beside it is watched
   for one. A writer creates the record and then its .sig, and a checkout
   may write them in either order, so a reader can find the record first."
  60000)

(defn- sig-pending?
  "Whether the record file `f`, read without a signature, is young enough
   at `now-ms` that its writer may still be about to write the .sig."
  [^File f now-ms]
  (< (- (long now-ms) (.lastModified f)) (long sig-grace-ms)))

(defn- names
  "The names of the .edn files in `dir`, sorted."
  [^File dir]
  (sort (filter #(str/ends-with? % ".edn") (.list dir))))

(defn record-files
  "[kind path] of every record file below `dir`, the path relative to it."
  [^File dir]
  (concat (for [e (sort (or (.list (io/file dir "entries")) (make-array String 0)))
                [kind sub] [[:revision "revisions"] [:observation "observations"]]
                :let [d (io/file dir "entries" e sub)]
                :when (.isDirectory d)
                n (names d)]
            [kind (str "entries/" e "/" sub "/" n)])
          (for [[kind sub] [[:link "links"] [:page "pages"]]
                :let [d (io/file dir sub)]
                :when (.isDirectory d)
                n (names d)]
            [kind (str sub "/" n)])))

(defn- file-changes
  "The records below `dir` that `cursor` does not hold yet, and the cursor
   holding them. The cursor is {:known #{path} :unsigned {path [kind
   first-seen-ms]} :unreadable #{path}}. A record read without its
   signature is read again once the signature appears, for sig-grace-ms
   after it was first seen; a reader keeps the copy with the signature. A
   record file that can not be read is left out with one warning and
   tried again at every call, so a file a checkout wrote in place is read
   once it is whole."
  [^File dir cursor now-ms]
  (let [{:keys [known unsigned unreadable] :or {known #{} unsigned {} unreadable #{}}} cursor
        read-new (fn [acc [kind rel]]
                   (let [f (io/file dir rel)]
                     (if (or (contains? known rel) (not (.isFile f)))
                       acc
                       (if-let [rec (if (contains? unreadable rel)
                                      (try (read-file f) (catch Exception _ nil))
                                      (readable kind rel #(read-file f)))]
                         (cond-> (-> acc
                                     (update :records conj [kind rec])
                                     (update-in [:cursor :known] conj rel)
                                     (update-in [:cursor :unreadable] disj rel))
                           (nil? (:sig rec)) (assoc-in [:cursor :unsigned rel] [kind now-ms]))
                         (update-in acc [:cursor :unreadable] conj rel)))))
        recheck (fn [acc [rel [kind seen]]]
                  (let [f (io/file dir rel)]
                    (cond
                      (.isFile (io/file (str f ".sig")))
                      (let [rec (when (.isFile f) (readable kind rel #(read-file f)))]
                        (cond-> (update-in acc [:cursor :unsigned] dissoc rel)
                          rec (update :records conj [kind rec])))

                      (< (long sig-grace-ms) (- (long now-ms) (long seen)))
                      (update-in acc [:cursor :unsigned] dissoc rel)

                      :else acc)))
        start {:records [] :cursor {:known known :unsigned unsigned :unreadable unreadable}}]
    (reduce read-new (reduce recheck start unsigned) (record-files dir))))

(defn- entry-dir
  "The directory `sub` of the entry `entry` below `dir`. The entry id
   comes from callers, so one that is not a plain name is refused before
   it can climb out of entries/ into another directory."
  ^File [^File dir entry sub]
  (when-not (plain-entry? entry)
    (throw (ex-info "an entry id that is not a plain name" {:reason :kajero/bad-entry})))
  (io/file dir "entries" entry sub))

(defn- home
  "The directory below `dir` that holds records of `kind` like `rec`."
  ^File [^File dir kind rec]
  (case kind
    :revision (entry-dir dir (:entry rec) "revisions")
    :observation (entry-dir dir (:entry rec) "observations")
    :link (io/file dir "links")
    :page (io/file dir "pages")))

(defn- read-files
  "The records of kind `kind` in the files `fs`, each read with its
   signature; a file that can not be read is left out with a warning, as
   the Feed leaves it out."
  [kind fs]
  (into [] (keep (fn [^File f] (readable kind (str f) #(read-file f)))) fs))

(defn- file-revisions
  [^File dir entry]
  (revs/ordered record/hash-of (read-files :revision (edn-files (entry-dir dir entry "revisions")))))

(defn- refuse-read-only!
  [read-only?]
  (when read-only? (throw (ex-info "the notebook is open read-only" {:reason :kajero/read-only}))))

(defn- append-revision!
  "Writes the revision `rec` under the notebook's write lock, once it
   builds on the heads the files show: by its hash in layout 2, by its :seq
   in layout 1."
  [^File dir ops rec ^bytes bytes sig hash]
  (with-write-lock dir
    (fn []
      (check-heads! rec (file-revisions dir (:entry rec)))
      (let [f (io/file (home dir :revision rec)
                       (if (= 1 (dir-layout dir)) (seq-file-name rec) (str hash ".edn")))]
        (try
          (create-new! ops f bytes)
          (catch clojure.lang.ExceptionInfo e
            (if (= ::bfs/exists (:type (ex-data e)))
              (seq-taken! rec)
              (throw e))))
        ;; the record file is ours alone, so nobody else writes its signature
        (when sig (put-whole! ops (io/file (str f ".sig")) sig))))))

(defrecord FileStore [^File dir ops read-only?]
  Store
  (revisions [_ entry] (file-revisions dir entry))
  (observations [_ entry]
    (read-files :observation (edn-files (entry-dir dir entry "observations"))))
  (links [_ entry]
    (->> (read-files :link (edn-files (io/file dir "links")))
         (filterv #(or (= entry (:source %)) (= entry (:target %))))))
  (entries [_]
    (->> (.listFiles (io/file dir "entries"))
         (filter #(.isDirectory ^File %))
         (map #(.getName ^File %))))
  (page-versions [_]
    (read-files :page (edn-files (io/file dir "pages"))))
  (append! [_ kind rec sig]
    (refuse-read-only! read-only?)
    (let [hash (record/hash-of rec)
          bytes (.getBytes ^String (kp/edn-str rec) "UTF-8")]
      (if (= :revision kind)
        (append-revision! dir ops rec bytes sig hash)
        (let [f (io/file (home dir kind rec) (str hash ".edn"))]
          (create-new! ops f bytes)
          ;; the record file is ours alone, so nobody else writes its signature
          (when sig (put-whole! ops (io/file (str f ".sig")) sig))))
      hash))
  Replica
  (layout [_] (dir-layout dir))
  (listing [_]
    (for [[kind rel] (record-files dir)
          :let [f (io/file dir rel)]
          :when (.isFile f)]
      (try (let [rec (read-file f)]
             (cond-> {:kind kind :key rel :record rec}
               (and (nil? (:sig rec)) (sig-pending? f (System/currentTimeMillis))) (assoc :sig-pending? true)))
           (catch Exception e {:kind kind :key rel :error (or (ex-message e) (.getName (class e)))}))))
  (put! [_ kind rec sig]
    (refuse-read-only! read-only?)
    (when (and (= :revision kind) (= 1 (dir-layout dir))) (layout-refused!))
    (let [rec (dissoc rec :sig)
          f (io/file (home dir kind rec) (str (record/hash-of rec) ".edn"))
          sig-file (io/file (str f ".sig"))]
      ;; the signature lands before its record, so a sync cut off between
      ;; the two leaves a signature nobody lists rather than a record that
      ;; reads as unsigned
      (cond
        (.isFile f)
        (if (and sig (not (.isFile sig-file)) (created? ops sig-file sig)) :signed :present)

        :else
        (do (when sig (io/make-parents sig-file) (put-whole! ops sig-file sig))
            (if (created? ops f (.getBytes ^String (kp/edn-str rec) "UTF-8")) :added :present)))))
  Feed
  (changes [_ cursor]
    (file-changes dir cursor (System/currentTimeMillis))))

(defn files
  "The flat-file store in directory `dir`, created when missing. A new
   notebook - no layout.edn and no entries/ yet - is created in layout 2
   unless :layout says 1 (for tests of the old layout); an existing one
   keeps its layout. Option :ops, the briko.fs/FileOps that write its
   files: briko.fs/real-ops; a test passes a briko.fs.fake to make a step
   fail. With :read-only? the directory must exist, and nothing is created
   or written."
  ([dir] (files dir nil))
  ([dir {:keys [ops layout read-only?]}]
   (let [d (io/file dir)
         ops (or ops bfs/real-ops)]
     (if read-only?
       (when-not (.isDirectory d)
         (throw (ex-info (str "no notebook at " dir) {:reason :kajero/no-notebook :path (str dir)})))
       (let [fresh? (and (not (.exists (io/file d layout-file))) (not (.exists (io/file d "entries"))))]
         (.mkdirs d)
         (when fresh?
           (if (= 1 layout)
             ;; entries/ alone marks a notebook of layout 1
             (.mkdirs (io/file d "entries"))
             (write-layout! ops d current-layout)))))
     (->FileStore d ops (boolean read-only?)))))

(defn open
  "{:path \"notes.db\"} opens SQLite, {:dir \"notes/\"} a flat-file store;
   :layout and :read-only? as `files` and `sqlite` take them."
  [{:keys [path dir] :as opts}]
  (let [o (select-keys opts [:layout :read-only?])]
    (if dir (files dir o) (sqlite path o))))

(defrecord Snapshot [revisions-by observations-by links-by pages]
  Store
  (revisions [_ entry] (get revisions-by entry []))
  (observations [_ entry] (get observations-by entry []))
  (links [_ entry] (get links-by entry []))
  (entries [_] (keys revisions-by))
  (page-versions [_] pages)
  (append! [_ _ _ _]
    (throw (ex-info "a snapshot is read-only" {:reason :kajero/read-only}))))

(defn snapshot
  "A read-only store answering from the items of a `listing` alone, each
   record with its signature as :sig: the readable records of one
   listing, read the way a notebook reads its store, without asking the
   store again. Revisions are ordered as every store orders them."
  [items]
  (let [by-kind (group-by :kind (filter :record items))
        recs (fn [kind] (map :record (by-kind kind)))]
    (->Snapshot (update-vals (group-by :entry (recs :revision)) #(revs/ordered record/hash-of %))
                (group-by :entry (recs :observation))
                (reduce (fn [m {:keys [source target] :as l}]
                          (cond-> (update m source (fnil conj []) l)
                            (not= source target) (update target (fnil conj []) l)))
                        {}
                        (recs :link))
                (vec (recs :page)))))

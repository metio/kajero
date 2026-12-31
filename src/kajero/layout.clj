;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.layout
  "Moving a notebook from layout 1, which names revisions by :seq, to
   layout 2, which names them by their content hash (ADR 0002), and
   checking a notebook in either layout.

   The migration changes names only. A record's hash and signature cover
   its canonical bytes and never the name it is kept under, so every
   signature verifies as before, and every checkpoint leaf - record hash,
   signature digest, verdict, kind and entries - stays the same. The
   latest checkpoint therefore covers every record of the migrated
   notebook unchanged, and the next checkpoint over the same records has
   the same Merkle root: re-anchoring a checkpoint after the migration is
   the identity, and `kajero store verify` shows it.

   - A flat-file notebook gets every entries/<entry>/revisions/<seq>.edn
     and its .sig hard-linked to <hash>.edn and <hash>.edn.sig, the old
     names removed after, then layout.edn written last. The bytes of every
     file stay as they were. Interrupted anywhere, the notebook reads
     whole - both names of a revision read as one record - and running
     the migration again finishes it.
   - A SQLite notebook gets its revisions table rebuilt without the unique
     key on (entry, seq), every row with its rowid, so change-feed
     cursors stay valid, and user_version 2, in one transaction.

   Both compare the set of [kind hash signature-digest] of every record
   before and after and refuse - rolling back where they can - when it
   changed. A dry run, the default of the command line, writes nothing."
  (:require [clojure.java.io :as io]
            [kajero.record :as record]
            [kajero.replica :as replica]
            [kajero.revisions :as revs]
            [kajero.store :as store])
  (:import (java.io File)
           (java.nio.channels FileChannel)
           (java.nio.file Files LinkOption NoSuchFileException OpenOption StandardOpenOption)
           (java.sql Connection)
           (java.util Arrays)))

(defn- force-dir!
  "Forces the directory `d`'s entries to disk where the platform lets a
   directory be opened for that; elsewhere the rename is left to the file
   system's own ordering, and a rerun of the migration finishes it."
  [^File d]
  (try
    (with-open [ch (FileChannel/open (.toPath d) ^"[Ljava.nio.file.OpenOption;" (into-array OpenOption [StandardOpenOption/READ]))]
      (.force ch true))
    (catch java.io.IOException _ nil)))

(defn- step
  "What the migration does with the layout-1 revision file `rel` of the
   notebook in `dir`: {:from :to :hash :action} with :action :rename (no
   file of its hash yet), :drop (the file of its hash holds the same record
   already, from an interrupted run) or :conflict, with :problem."
  [^File dir rel]
  (let [f (io/file dir rel)
        rec (store/read-file f)
        h (record/hash-of rec)
        target (io/file (.getParentFile f) (str h ".edn"))
        to-rel (str (subs rel 0 (inc (.lastIndexOf ^String rel "/"))) h ".edn")
        base {:from rel :to to-rel :hash h :entry (:entry rec)}]
    (if-not (.isFile target)
      (assoc base :action :rename)
      (let [held (store/read-file target)
            ^bytes s1 (:sig rec)
            ^bytes s2 (:sig held)]
        (cond
          (not= h (record/hash-of held))
          (assoc base :action :conflict :problem "the file named by the revision's hash holds another record")

          (and s1 s2 (not (Arrays/equals s1 s2)))
          (assoc base :action :conflict :problem "both names of the revision carry different signatures")

          :else (assoc base :action :drop))))))

(defn- seq-files
  [^File dir]
  (for [[kind rel] (store/record-files dir)
        :when (and (= :revision kind) (store/seq-name? (.getName (io/file rel))))]
    rel))

(defn- link!
  [^File target ^File source]
  (Files/createLink (.toPath target) (.toPath source)))

(defn- delete!
  [^File f]
  (try (Files/deleteIfExists (.toPath f))
       (catch NoSuchFileException _ false)))

(defn- carry-out!
  "Performs the step `s` - see step - in the notebook in `dir`: links the
   record and its signature to their new names, forces the directory, and
   only then removes the old names, signature first, so no moment exists
   at which the record is held under neither name."
  [^File dir {:keys [from to action]}]
  (let [f (io/file dir from)
        sig (io/file (str f ".sig"))
        target (io/file dir to)
        target-sig (io/file (str target ".sig"))]
    (when (= :rename action) (link! target f))
    (when (and (.isFile sig) (not (Files/exists (.toPath target-sig) (make-array LinkOption 0))))
      (link! target-sig sig))
    (force-dir! (.getParentFile target))
    (delete! sig)
    (delete! f)
    (force-dir! (.getParentFile target))))

(defn- refuse!
  [message data]
  (throw (ex-info message (assoc data :reason :kajero/migration-refused))))

(defn- name-problems
  "The records of `s` whose name does not fit them, or that can not be
   read: a notebook in that state is not migrated."
  [s]
  (vec (for [{:keys [error record] :as item} (store/listing s)
             :let [p (if error
                       (str "the record can not be read: " error)
                       (replica/name-problem item (record/hash-of record)))]
             :when p]
         (assoc (select-keys item [:kind :key]) :problem p))))

(defn- migrate-files!
  [{:keys [dir ops] :as s} dry-run?]
  ;; a dry run takes no lock, which would create the lock file
  ((if dry-run? (fn [_ f] (f)) store/with-write-lock)
   dir
   (fn []
     (let [before-layout (store/dir-layout dir)
           problems (name-problems s)
           _ (when (seq problems)
               (refuse! "records whose name does not fit them; nothing was migrated"
                        {:problems (vec (take replica/problems-shown problems))}))
           steps (mapv #(step dir %) (seq-files dir))
           conflicts (filterv #(= :conflict (:action %)) steps)
           _ (when (seq conflicts)
               (refuse! "revisions whose two names disagree; nothing was migrated"
                        {:problems (vec (take replica/problems-shown conflicts))}))
           before (replica/fingerprint s)
           report {:backend :files
                   :layout-before before-layout
                   :records (count before)
                   :revisions (count (filter #(= :revision (first %)) before))
                   :rename (count (filter #(= :rename (:action %)) steps))
                   :drop (count (filter #(= :drop (:action %)) steps))
                   :dry-run? dry-run?}]
       (if dry-run?
         (assoc report :layout-after before-layout :would-write-layout (not= store/current-layout before-layout))
         (do (run! #(carry-out! dir %) steps)
             (when (not= store/current-layout before-layout)
               (store/write-layout! ops dir store/current-layout))
             (let [after (replica/fingerprint s)]
               (when (not= before after)
                 (refuse! "the records changed while migrating; compare the notebook with its backup"
                          {:lost (vec (take replica/problems-shown (remove after before)))
                           :gained (vec (take replica/problems-shown (remove before after)))}))
               (assoc report :layout-after (store/dir-layout dir) :fingerprint-unchanged? true))))))))

(defn- migrate-sqlite!
  [{:keys [^Connection conn] :as s} dry-run?]
  (let [before-layout (store/sqlite-layout conn)
        problems (name-problems s)
        _ (when (seq problems)
            (refuse! "records whose stored hash does not fit them; nothing was migrated"
                     {:problems (vec (take replica/problems-shown problems))}))
        before (replica/fingerprint s)
        report {:backend :sqlite
                :layout-before before-layout
                :records (count before)
                :revisions (count (filter #(= :revision (first %)) before))
                :dry-run? dry-run?}]
    (cond
      dry-run? (assoc report :layout-after before-layout :would-rebuild (= 1 before-layout))
      (= store/current-layout before-layout) (assoc report :layout-after before-layout :fingerprint-unchanged? true)
      :else
      (do (store/transact! conn
                           (fn []
                             (with-open [st (.createStatement conn)]
                               (.execute st "CREATE TABLE revisions_v2 (
                                               hash TEXT PRIMARY KEY, entry TEXT NOT NULL, seq INTEGER NOT NULL,
                                               record TEXT NOT NULL, sig BLOB)")
                               (.execute st "INSERT INTO revisions_v2 (rowid, hash, entry, seq, record, sig)
                                             SELECT rowid, hash, entry, seq, record, sig FROM revisions")
                               (.execute st "DROP TABLE revisions")
                               (.execute st "ALTER TABLE revisions_v2 RENAME TO revisions")
                               (.execute st "CREATE INDEX revisions_by_entry ON revisions (entry, seq)")
                               (.execute st (str "PRAGMA user_version = " store/current-layout)))
                             (let [after (replica/fingerprint s)]
                               (when (not= before after)
                                 (refuse! "the records changed while migrating; the transaction was rolled back" {})))))
          (assoc report :layout-after (store/sqlite-layout conn) :fingerprint-unchanged? true)))))

(defn migrate!
  "Moves the store `s` - a kajero.store FileStore or SqliteStore, never an
   index in front of one - to layout 2, or with :dry-run? reports what it
   would do. Running it on a notebook of layout 2 changes nothing, except
   that layout-1 revision files an older kajero wrote since are renamed
   too. Refused with :kajero/migration-refused, before anything is
   written, for a record whose name does not fit it."
  [s {:keys [dry-run?]}]
  (if (instance? kajero.store.FileStore s)
    (migrate-files! s (boolean dry-run?))
    (migrate-sqlite! s (boolean dry-run?))))

(defn check
  "What a notebook's records say about themselves, judged against the
   actors file of `verifier`: its layout, the records of each kind, how
   many carry a verified, a bad or no signature, how many verified under
   each scheme (:sshsig or a composite's type), the records whose name
   does not fit them or whose signature does not verify (as
   kajero.replica/examine finds them, unsigned allowed), and the entries
   that are forked."
  [s verifier]
  (let [examined (replica/examine s verifier {:allow-unsigned? true})
        entries (into (sorted-set) (keep #(when (= :revision (:kind %)) (:entry (:record %)))) examined)]
    (merge {:layout (store/layout s)
            :records (into (sorted-map) (frequencies (map :kind examined)))
            :signatures (into (sorted-map) (frequencies (keep :verdict examined)))
            :schemes (into (sorted-map) (frequencies (keep :scheme examined)))
            :entries (count entries)
            :forked (filterv #(revs/forked? (store/heads s %)) entries)}
           (replica/problem-report examined))))

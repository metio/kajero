;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.layout-test
  "Revisions are stored under their content hash in a new notebook, a
   notebook of layout 1 keeps reading and writing as it did, and the
   migration between the two renames files only: every signature and
   every checkpoint verifies afterwards, the Merkle root stays the same,
   and running it again changes nothing."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.checkpoint :as checkpoint]
            [kajero.core :as k]
            [kajero.layout :as layout]
            [kajero.record :as record]
            [kajero.replica :as replica]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.verify :as verify])
  (:import (java.io File)
           (java.nio.file Files)))

(use-fixtures :each temp/each)

(defn- tree
  "Every file below `dir` with its bytes as a string, so two snapshots
   compare by content."
  [dir]
  (into (sorted-map)
        (for [^File f (file-seq (io/file dir))
              :when (.isFile f)]
          [(str (.relativize (.toPath (io/file dir)) (.toPath f))) (String. (Files/readAllBytes (.toPath f)) "ISO-8859-1")])))

(defn- revision-names
  [dir]
  (sort (for [[p _] (tree dir) :when (and (str/includes? p "/revisions/") (str/ends-with? p ".edn"))]
          (.getName (io/file p)))))

(deftest a-pinned-record-hashes-to-the-same-value
  ;; the hash names the record in every copy and every citation, so it may
  ;; never change with the layout, the store or the printer
  (is (= "sha256-368523afccbbeeed212776a0d543070aee92437f14b37ce7cc895c9673fe082d"
         (record/hash-of {:entry "e" :seq 1 :base nil :title "t" :body "" :labels {"kind" "fact"}
                          :evidence [] :actor "claude" :at "2026-12-06T00:00:00Z"}))))

(deftest the-golden-revisions-hash-to-what-their-observations-name
  (let [s (store/files "test/golden/tik-sign-8447157/notes" {:read-only? true})
        revisions (into #{} (comp (filter #(= :revision (:kind %))) (map #(record/hash-of (:record %)))) (store/listing s))
        named (into #{} (comp (filter #(= :observation (:kind %))) (map #(:revision (:record %)))) (store/listing s))]
    (is (seq named))
    (is (every? revisions named))))

(deftest a-new-notebook-names-revisions-by-hash
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [p (str (temp/temp-dir) (if (= :files backend) "/notes" "/notes.db"))
            nb (k/notebook (if (= :files backend) {:dir p} {:path p}))
            {:keys [entry revision]} (k/write! nb {:title "a" :labels {"kind" "fact"} :actor "claude"})
            r2 (:revision (k/revise! nb entry {:base revision :body "b" :actor "claude"}))]
        (is (= 2 (store/layout (store/open (if (= :files backend) {:dir p} {:path p})))))
        (is (= r2 (record/hash-of (k/current nb entry))))
        (when (= :files backend)
          (is (= (sort [(str revision ".edn") (str r2 ".edn")]) (revision-names p)))
          (is (= "{:layout 2}\n" (slurp (io/file p "layout.edn")))))
        (k/close! nb)))))

(deftest a-layout-1-notebook-keeps-its-names-and-its-unique-depth
  (doseq [backend [:files :sqlite]]
    (testing (name backend)
      (let [p (str (temp/temp-dir) (if (= :files backend) "/notes" "/notes.db"))
            opts (if (= :files backend) {:dir p :layout 1} {:path p :layout 1})
            nb (k/notebook opts)
            {:keys [entry revision]} (k/write! nb {:title "a" :labels {"kind" "fact"} :actor "claude"})
            r2 (:revision (k/revise! nb entry {:base revision :body "b" :actor "claude"}))
            s (store/open (dissoc opts :layout))]
        (is (= 1 (store/layout s)))
        (when (= :files backend)
          (is (= ["00000001.edn" "00000002.edn"] (revision-names p))))
        (testing "a second revision of one depth is refused by the store itself"
          (let [twin {:entry entry :seq 2 :base revision :title "twin" :body "" :labels {"kind" "fact"}
                      :evidence [] :actor "claude" :at "2026-12-06T00:00:00Z"}]
            (is (= :kajero/stale-base (:reason (ex-data (try (store/append! s :revision twin nil) nil
                                                             (catch clojure.lang.ExceptionInfo e e))))))))
        (testing "sync can not put a fork into it"
          (is (= :kajero/layout-1
                 (:reason (ex-data (try (store/put! s :revision {:entry entry :seq 2 :base revision :title "x"} nil) nil
                                        (catch clojure.lang.ExceptionInfo e e)))))))
        (is (= r2 (record/hash-of (k/current nb entry))))
        (k/close! nb)))))

(deftest both-names-of-a-revision-read-as-one-record
  (let [p (str (temp/temp-dir) "/notes")
        nb (k/notebook {:dir p :layout 1})
        {:keys [entry revision]} (k/write! nb {:title "a" :labels {"kind" "fact"} :actor "claude"})
        _ (k/close! nb)
        d (io/file p "entries" entry "revisions")]
    ;; an interrupted migration leaves the hash name beside the seq name
    (Files/createLink (.toPath (io/file d (str revision ".edn"))) (.toPath (io/file d "00000001.edn")))
    (let [s (store/files p)]
      (is (= 1 (count (store/revisions s entry))))
      (is (= revision (record/hash-of (store/head s entry))))
      (let [nb (k/notebook {:dir p})]
        (is (= 1 (count (k/search nb ""))))
        (is (nil? (:forked? (k/entry nb entry))))
        (is (= revision (:revision (k/entry nb entry))))
        (k/close! nb)))))

(defn- signed-layout-1-notebook
  "A flat-file notebook of layout 1 with signed entries, revisions,
   observations, a link and a signed checkpoint; nil without ssh-keygen."
  []
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (when-let [ck (keys/key-file)]
      (let [dir (str (temp/temp-dir) "/notes")
            cfg (merge checkpoint/defaults {:dir (str dir ".checkpoints") :key ck
                                            :pubkey (str/trim (slurp (str ck ".pub")))})
            nb (k/notebook {:dir dir :layout 1 :actors actors :signing :required :checkpoint cfg})
            w #(k/write! nb {:title % :labels {"kind" "fact"} :actor "claude" :key key})
            {a :entry ra :revision} (w "first")
            {b :entry} (w "second")
            ra2 (:revision (k/revise! nb a {:base ra :body "more" :actor "claude" :key key}))]
        (k/observe! nb a {:outcome "held" :revision ra2 :evidence ["checked"] :actor "claude" :key key})
        (k/link! nb {:source b :type "see-also" :target a :actor "claude" :key key})
        (k/retire! nb b {:base (record/hash-of (k/current nb b)) :reason "a test" :actor "claude" :key key})
        (let [signed (k/sign-checkpoint! nb)]
          (k/close! nb)
          {:dir dir :actors actors :key key :cfg cfg :checkpoint (:file signed) :entries [a b]})))))

(deftest a-dry-run-reports-and-writes-nothing
  (when-let [{:keys [dir]} (signed-layout-1-notebook)]
    (let [before (tree dir)
          report (layout/migrate! (store/files dir {:read-only? true}) {:dry-run? true})]
      (is (= {:backend :files :layout-before 1 :layout-after 1 :records 6 :revisions 4 :rename 4 :drop 0
              :dry-run? true :would-write-layout true}
             report))
      (is (= before (tree dir))))))

(deftest the-migration-keeps-every-signature-and-the-checkpoint-root
  (when-let [{:keys [dir actors cfg checkpoint entries]} (signed-layout-1-notebook)]
    (let [s (store/files dir)
          before (replica/fingerprint s)
          report (layout/migrate! s {})]
      (is (= {:backend :files :layout-before 1 :layout-after 2 :records 6 :revisions 4 :rename 4 :drop 0
              :dry-run? false :fingerprint-unchanged? true}
             report))
      (is (= before (replica/fingerprint s)))
      (is (every? store/content-addressed-name? (revision-names dir)))
      (is (= 2 (store/layout s)))
      (testing "every record verifies and its name fits it"
        (let [checked (layout/check s (verify/verifier actors))]
          (is (zero? (:problems checked)))
          (is (= {:verified 6} (:signatures checked)))
          (is (= [] (:forked checked)))))
      (testing "the latest checkpoint covers every record, and signing again keeps it: the root is the same"
        (let [nb (k/notebook {:dir dir :actors actors :checkpoint cfg})
              status (k/checkpoint-status nb)]
          (is (= 6 (:records status) (:covered status)))
          (is (zero? (:missing status)))
          (is (= checkpoint (:file (k/sign-checkpoint! nb))))
          (is (= 1 (count (k/search nb ""))))
          (is (= 1 (count (k/search nb "retired"))))
          (is (= "more" (:body (k/entry nb (first entries)))))
          (k/close! nb)))
      (testing "running it again changes nothing"
        (let [snapshot (tree dir)]
          (is (= {:backend :files :layout-before 2 :layout-after 2 :records 6 :revisions 4 :rename 0 :drop 0
                  :dry-run? false :fingerprint-unchanged? true}
                 (layout/migrate! s {})))
          (is (= snapshot (tree dir))))))))

(deftest an-interrupted-migration-finishes-on-the-next-run
  (when-let [{:keys [dir actors entries]} (signed-layout-1-notebook)]
    (let [a (first entries)
          d (io/file dir "entries" a "revisions")
          f (io/file d "00000001.edn")
          h (record/hash-of (store/read-file f))]
      ;; the run stopped after linking the first revision and its signature
      (Files/createLink (.toPath (io/file d (str h ".edn"))) (.toPath f))
      (Files/createLink (.toPath (io/file d (str h ".edn.sig"))) (.toPath (io/file d "00000001.edn.sig")))
      (let [s (store/files dir)
            report (layout/migrate! s {})]
        (is (= [3 1] [(:rename report) (:drop report)]))
        (is (every? store/content-addressed-name? (revision-names dir)))
        (is (= {:verified 6} (:signatures (layout/check s (verify/verifier actors)))))))))

(deftest a-misnamed-revision-refuses-the-migration
  (when-let [{:keys [dir entries]} (signed-layout-1-notebook)]
    (let [d (io/file dir "entries" (first entries) "revisions")]
      (.renameTo (io/file d "00000002.edn") (io/file d "00000007.edn"))
      (.renameTo (io/file d "00000002.edn.sig") (io/file d "00000007.edn.sig"))
      (let [before (tree dir)
            e (try (layout/migrate! (store/files dir) {}) nil (catch clojure.lang.ExceptionInfo e e))]
        (is (= :kajero/migration-refused (:reason (ex-data e))))
        (is (= "the file name is not the revision's :seq" (:problem (first (:problems (ex-data e))))))
        (is (= before (tree dir)))))))

(deftest a-sqlite-notebook-migrates-in-one-transaction
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [p (str (temp/temp-dir) "/notes.db")
          nb (k/notebook {:path p :layout 1 :actors actors})
          {:keys [entry revision]} (k/write! nb {:title "a" :labels {"kind" "fact"} :actor "claude" :key key})
          r2 (:revision (k/revise! nb entry {:base revision :body "b" :actor "claude" :key key}))
          s (store/sqlite p)
          cursor (:cursor (store/changes s nil))
          before (replica/fingerprint s)]
      (is (= {:backend :sqlite :layout-before 1 :layout-after 1 :records 2 :revisions 2 :dry-run? true
              :would-rebuild true}
             (layout/migrate! s {:dry-run? true})))
      (is (= 1 (store/layout s)))
      (is (= {:backend :sqlite :layout-before 1 :layout-after 2 :records 2 :revisions 2 :dry-run? false
              :fingerprint-unchanged? true}
             (layout/migrate! s {})))
      (is (= before (replica/fingerprint s)))
      (is (= 2 (store/layout s)))
      (testing "the change feed's cursor still points past every row"
        (is (empty? (:records (store/changes s cursor)))))
      (testing "a second revision of one depth can be held now"
        (is (= :added (store/put! s :revision {:entry entry :seq 2 :base revision :title "twin" :body ""
                                               :labels {"kind" "fact"} :evidence [] :actor "claude"
                                               :at "2026-12-06T00:00:00Z"} nil)))
        (is (= 2 (count (store/heads s entry)))))
      (is (= r2 (record/hash-of (get (store/heads s entry) r2))))
      (is (true? (:fingerprint-unchanged? (layout/migrate! s {}))))
      (k/close! nb))))

(deftest the-golden-notebook-migrates-and-still-verifies
  (let [golden (io/file "test/golden/tik-sign-8447157")
        dir (io/file (temp/temp-dir) "golden")]
    (doseq [^File f (file-seq golden)
            :let [target (.resolve (.toPath dir) (.relativize (.toPath golden) (.toPath f)))]]
      (if (.isDirectory f)
        (.mkdirs (.toFile target))
        (Files/copy (.toPath f) target ^"[Ljava.nio.file.CopyOption;" (make-array java.nio.file.CopyOption 0))))
    (let [notes (str dir "/notes")
          actors (str dir "/actors")
          s (store/files notes)]
      (is (= 1 (store/layout s)))
      (is (= 3 (:rename (layout/migrate! s {}))))
      (is (= {:verified 6} (:signatures (layout/check s (verify/verifier actors)))))
      (let [nb (k/notebook {:dir notes :actors actors
                            :checkpoint (merge checkpoint/defaults {:dir (str dir "/checkpoints")
                                                                    :pubkey (str/trim (slurp (io/file dir "checkpoint.pub")))})})
            status (k/checkpoint-status nb)]
        (is (= 6 (:covered status)))
        (is (zero? (:missing status)))
        (is (empty? (k/search nb "unverified")))
        (k/close! nb)))))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.replica-test
  "kajero sync takes the union of two notebooks: syncing both ways leaves
   both holding the same records, a second sync copies nothing, revisions
   written apart on one base arrive as a fork, and a record whose name,
   content or signature does not fit refuses the sync before anything is
   written. Across both backends."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.blob :as blob]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.record :as record]
            [kajero.replica :as replica]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.verify :as verify])
  (:import (java.sql DriverManager)))

(use-fixtures :each temp/each)

(defn- place
  [backend n]
  (if (= :files backend)
    {:dir (str (temp/temp-dir) "/" n)}
    {:path (str (temp/temp-dir) "/" n ".db")}))

(defn- sync!
  [from to actors & [o]]
  (replica/sync! (store/open (assoc from :read-only? true)) (store/open to) (verify/verifier actors) (or o {})))

(defn- fp [p] (replica/fingerprint (store/open p)))

(defn- diverged
  "Two copies a and b of one notebook, holding an entry each wrote a
   revision of on the same base, an entry only a holds and an observation
   only b holds; nil without ssh-keygen."
  [ba bb]
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [a (place ba "a")
          b (place bb "b")
          w {:actor "claude" :key key}
          na (k/notebook (assoc a :actors actors :signing :required))
          {:keys [entry revision]} (k/write! na (merge w {:title "shared" :labels {"kind" "fact"}}))]
      (k/close! na)
      (is (= {:revision 1} (:added (sync! a b actors))))
      (let [na (k/notebook (assoc a :actors actors :signing :required))
            nb (k/notebook (assoc b :actors actors :signing :required))
            ra (:revision (k/revise! na entry (merge w {:base revision :body "from a"})))
            rb (:revision (k/revise! nb entry (merge w {:base revision :body "from b"})))
            only-a (:entry (k/write! na (merge w {:title "only a" :labels {"kind" "fact"}})))]
        (k/observe! nb entry (merge w {:outcome "held" :revision rb :evidence ["checked"]}))
        (run! k/close! [na nb])
        {:a a :b b :key key :actors actors :entry entry :ra ra :rb rb :only-a only-a}))))

(deftest syncing-both-ways-converges-and-forks-what-was-written-apart
  (doseq [[ba bb] [[:files :files] [:files :sqlite] [:sqlite :files] [:sqlite :sqlite]]]
    (testing (str (name ba) " and " (name bb))
      (when-let [{:keys [a b actors entry ra rb key]} (diverged ba bb)]
        (let [ab (sync! a b actors)
              ba* (sync! b a actors)]
          (is (= {:revision 2} (:added ab)))
          (is (= {:observation 1 :revision 1} (:added ba*)))
          (is (= [entry] (:forked ab) (:forked ba*)))
          (is (= (fp a) (fp b)))
          (testing "a second sync either way copies nothing"
            (is (= {} (:added (sync! a b actors)) (:added (sync! b a actors))))
            (is (zero? (:signed (sync! a b actors)))))
          (testing "both copies show the same fork with the same head first"
            (let [na (k/notebook (assoc a :actors actors))
                  nb (k/notebook (assoc b :actors actors))]
              (is (= (sort [ra rb]) (:heads (k/entry na entry)) (:heads (k/entry nb entry))))
              (is (= (:revision (k/entry na entry)) (:revision (k/entry nb entry))))
              (run! k/close! [na nb])))
          (testing "joining the fork in one copy and syncing both ways joins it in both"
            (let [na (k/notebook (assoc a :actors actors :signing :required))]
              (k/revise! na entry {:base ra :bases [ra rb] :body "from both" :actor "claude" :key key})
              (k/close! na))
            (sync! a b actors)
            (sync! b a actors)
            (is (= (fp a) (fp b)))
            (let [nb (k/notebook (assoc b :actors actors))]
              (is (nil? (:forked? (k/entry nb entry))))
              (is (= "from both" (:body (k/entry nb entry))))
              (k/close! nb))))))))

(deftest a-dry-run-writes-nothing
  (when-let [{:keys [a b actors]} (diverged :files :files)]
    (let [before (fp b)
          r (sync! a b actors {:dry-run? true})]
      (is (= {:revision 2} (:added r)))
      (is (true? (:dry-run? r)))
      (is (= before (fp b))))))

(defn- refused
  [r]
  (is (true? (:refused r)))
  (is (= 1 (:kajero/exit (meta r))))
  (mapv :problem (:problem-records r)))

(deftest a-modified-record-file-is-refused-and-nothing-is-written
  (when-let [{:keys [a b actors entry ra]} (diverged :files :files)]
    (let [f (io/file (:dir a) "entries" entry "revisions" (str ra ".edn"))
          before (fp b)]
      (spit f (str/replace (slurp f) "from a" "from mallory"))
      (is (= ["the file name is not the record's hash"] (refused (sync! a b actors))))
      (is (= before (fp b))))))

(deftest a-record-renamed-to-its-new-hash-is-refused-by-its-signature
  (when-let [{:keys [a b actors entry ra]} (diverged :files :files)]
    (let [d (io/file (:dir a) "entries" entry "revisions")
          f (io/file d (str ra ".edn"))
          changed (assoc (dissoc (store/read-file f) :sig) :body "from mallory")
          h (record/hash-of changed)]
      (spit (io/file d (str h ".edn")) (pr-str changed))
      (io/copy (io/file (str f ".sig")) (io/file d (str h ".edn.sig")))
      (.delete (io/file (str f ".sig")))
      (.delete f)
      (let [before (fp b)]
        (is (= ["the signature does not verify against the actors file"] (refused (sync! a b actors))))
        (is (= before (fp b)))))))

(deftest an-unsigned-record-is-refused-unless-allowed
  (when-let [{:keys [a b actors only-a]} (diverged :files :files)]
    (let [d (io/file (:dir a) "entries" only-a "revisions")]
      (doseq [^java.io.File s (.listFiles d) :when (str/ends-with? (.getName s) ".sig")] (.delete s))
      ;; older than any writer still about to write the signature
      (doseq [^java.io.File r (.listFiles d)] (.setLastModified r (- (System/currentTimeMillis) 3600000)))
      (is (= ["the record carries no signature"] (refused (sync! a b actors))))
      (is (= {:revision 2} (:added (sync! a b actors {:allow-unsigned? true})))))))

(deftest a-modified-sqlite-row-is-refused
  (when-let [{:keys [a b actors ra]} (diverged :sqlite :files)]
    (with-open [c (DriverManager/getConnection (str "jdbc:sqlite:" (:path a)))
                ps (.prepareStatement c "UPDATE revisions SET record = replace(record, 'from a', 'from mallory') WHERE hash = ?")]
      (.setString ps 1 ra)
      (is (= 1 (.executeUpdate ps))))
    (is (= ["the stored hash is not the record's hash"] (refused (sync! a b actors))))))

(deftest a-layout-1-copy-is-refused-as-the-receiver
  (when-let [{:keys [a actors]} (diverged :files :files)]
    (let [old (str (temp/temp-dir) "/old")]
      (store/files old {:layout 1})
      (is (= :kajero/layout-1
             (:reason (ex-data (try (sync! a {:dir old} actors) nil (catch clojure.lang.ExceptionInfo e e)))))))))

(deftest a-layout-1-copy-syncs-as-the-source
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [old {:dir (str (temp/temp-dir) "/old")}
          nb (k/notebook (assoc old :layout 1 :actors actors))
          {:keys [entry revision]} (k/write! nb {:title "t" :labels {"kind" "fact"} :actor "claude" :key key})]
      (k/revise! nb entry {:base revision :body "b" :actor "claude" :key key})
      (k/close! nb)
      (let [new {:dir (str (temp/temp-dir) "/new")}]
        (is (= {:revision 2} (:added (sync! old new actors))))
        (is (= (fp old) (fp new)))
        (is (every? store/content-addressed-name?
                    (map #(.getName (io/file %)) (filter #(str/includes? % "/revisions/") (map second (store/record-files (io/file (:dir new))))))))))))

(deftest the-command-line-syncs-with-the-actors-of-the-environment
  (when-let [{:keys [a b actors]} (diverged :files :files)]
    (let [run (fn [env args] (#'cli/run-sync env (#'cli/parse (cons "sync" args))))]
      (is (= :kajero/no-actors
             (:reason (ex-data (try (run {} [(:dir a) (:dir b)]) nil (catch clojure.lang.ExceptionInfo e e))))))
      (is (= {:revision 2} (:added (run {"KAJERO_ACTORS" actors} [(:dir a) (:dir b) "--dry-run"]))))
      (is (= {:revision 2} (:added (run {"KAJERO_ACTORS" actors} [(:dir a) (:dir b)]))))
      (is (= :kajero/no-notebook
             (:reason (ex-data (try (run {"KAJERO_ACTORS" actors} [(str (:dir a) "-missing") (:dir b)]) nil
                                    (catch clojure.lang.ExceptionInfo e e)))))))))

(defn- organisations
  "A notebook at `backend` holding two entries of organisation a, linked
   to each other and observed, and one of organisation b linked from one
   of them, plus a page; nil without ssh-keygen."
  [backend]
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [from (place backend "from")
          w {:actor "claude" :key key}
          nb (k/notebook (assoc from :actors actors :signing :required))
          a1 (k/write! nb (merge w {:title "a one" :labels {"kind" "fact" "org" "a"}}))
          a2 (k/write! nb (merge w {:title "a two" :labels {"kind" "fact" "org" "a"}}))
          b1 (k/write! nb (merge w {:title "b one" :labels {"kind" "fact" "org" "b"}}))]
      (k/revise! nb (:entry a1) (merge w {:base (:revision a1) :body "revised"}))
      (k/observe! nb (:entry a2) (merge w {:outcome "held" :evidence ["checked"]}))
      (k/link! nb (merge w {:source (:entry a1) :type "see-also" :target (:entry a2)}))
      (k/link! nb (merge w {:source (:entry a1) :type "see-also" :target (:entry b1)}))
      (k/save-page! nb (merge w {:name "facts" :selector "label:kind=fact"}))
      (k/close! nb)
      {:from from :key key :actors actors :a1 (:entry a1) :a2 (:entry a2) :b1 (:entry b1)})))

(defn- select-by
  [actors selector]
  #(k/selected-entries % actors selector))

(deftest a-selector-copies-the-entries-it-picks-with-their-records-and-links
  (doseq [[bf bt] [[:files :files] [:files :sqlite] [:sqlite :files] [:sqlite :sqlite]]]
    (testing (str (name bf) " to " (name bt))
      (when-let [{:keys [from actors a1 a2 b1]} (organisations bf)]
        (let [to (place bt "to")
              r (sync! from to actors {:select (select-by actors "label:org=a")})]
          (is (= {:link 1 :observation 1 :revision 3} (:added r)))
          (is (= 2 (:selected r)))
          (is (= 5 (:examined r)))
          (let [nt (k/notebook (assoc to :actors actors))]
            (testing "the copy holds the picked entries, signed, with the link between them"
              (is (= #{a1 a2} (set (map :entry (k/search nt "")))))
              (is (= "revised" (:body (k/entry nt a1))))
              (is (true? (:signed? (k/entry nt a1))))
              (is (= 1 (get-in (k/entry nt a2) [:standing :held])))
              (is (= [{:source a1 :type "see-also" :target a2}] (:links (k/entry nt a1)))))
            (testing "nothing of the entry left out and no page travels"
              (is (nil? (k/entry nt b1)))
              (is (empty? (k/pages nt))))
            (k/close! nt))
          (testing "a second sync of the same part copies nothing"
            (is (= {} (:added (sync! from to actors {:select (select-by actors "label:org=a")})))))
          (testing "syncing the rest afterwards adds the other organisation and the link across"
            (is (= {:link 1 :revision 1} (:added (sync! from to actors {:select (select-by actors "label:org=b|label:org=a")}))))))))))

(deftest a-selector-checks-only-the-records-it-copies
  (when-let [{:keys [from actors b1]} (organisations :files)]
    (let [d (io/file (:dir from) "entries" b1 "revisions")]
      (doseq [^java.io.File s (.listFiles d) :when (str/ends-with? (.getName s) ".sig")] (.delete s))
      ;; older than any writer still about to write the signature
      (doseq [^java.io.File r (.listFiles d)] (.setLastModified r (- (System/currentTimeMillis) 3600000)))
      (is (= ["the record carries no signature"]
             (refused (sync! from (place :files "whole") actors))))
      (is (= {:link 1 :observation 1 :revision 3}
             (:added (sync! from (place :files "part") actors {:select (select-by actors "label:org=a")}))))
      (testing "a picked entry with a bad record still refuses the sync"
        (is (= ["the record carries no signature"]
               (refused (sync! from (place :files "b") actors {:select (select-by actors "label:org=b")}))))))))

(deftest a-selector-leaves-retired-entries-unless-it-names-them
  (when-let [{:keys [from key actors a2]} (organisations :files)]
    (let [nb (k/notebook (assoc from :actors actors :signing :required))]
      (k/retire! nb a2 {:base (:revision (k/entry nb a2)) :reason "a duplicate written by mistake"
                        :actor "claude" :key key})
      (k/close! nb))
    (is (= 1 (:selected (sync! from (place :files "live") actors {:select (select-by actors "label:org=a")}))))
    (is (= 1 (:selected (sync! from (place :files "retired") actors {:select (select-by actors "label:org=a retired")}))))))

(deftest the-command-line-syncs-the-part-a-selector-picks
  (when-let [{:keys [from actors a1 a2]} (organisations :files)]
    (let [run (fn [args] (#'cli/run-sync {"KAJERO_ACTORS" actors} (#'cli/parse (cons "sync" args))))
          to (place :files "to")]
      (is (= {:link 1 :observation 1 :revision 3}
             (:added (run [(:dir from) (:dir to) "--selector" "label:org=a"]))))
      (let [nt (k/notebook (assoc to :actors actors))]
        (is (= #{a1 a2} (set (map :entry (k/search nt "")))))
        (k/close! nt))
      (testing "a selector naming what a bare store does not keep is refused before TO is created"
        (doseq [[i s] (map-indexed vector ["never-returned" "not missing-records" "label:org=a|missing-records"
                                           "returned-unopened=4" "not unanchored"])]
          (let [other (place :files (str "refused-" i))]
            (is (= :kajero/bad-selector
                   (:reason (ex-data (try (run [(:dir from) (:dir other) "--selector" s]) nil
                                          (catch clojure.lang.ExceptionInfo e e))))))
            (is (not (.exists (io/file (:dir other))))))))
      (testing "a selector that does not compile is refused"
        (is (= :select/bad-term
               (:reason (ex-data (try (run [(:dir from) (:dir to) "--selector" "label:"]) nil
                                      (catch clojure.lang.ExceptionInfo e e))))))))))

(deftest a-record-caught-before-its-signature-is-left-for-the-next-sync
  (when-let [{:keys [a b actors only-a]} (diverged :files :files)]
    ;; a writer creates the record file and only then its .sig: a sync
    ;; listing the notebook in between finds the record without one
    (let [d (io/file (:dir a) "entries" only-a "revisions")
          sigs (filterv #(str/ends-with? (.getName ^java.io.File %) ".sig") (.listFiles d))
          held (mapv #(java.nio.file.Files/readAllBytes (.toPath ^java.io.File %)) sigs)]
      (run! #(.delete ^java.io.File %) sigs)
      (doseq [^java.io.File r (.listFiles d)] (.setLastModified r (System/currentTimeMillis)))
      (let [r (sync! a b actors)]
        (is (not (:refused r)) (pr-str (:problem-records r)))
        (is (= {:revision 1} (:added r)) "the shared revision lands, the one awaiting its signature does not"))
      (doseq [[^java.io.File s bs] (map vector sigs held)] (io/copy bs s))
      (let [r (sync! a b actors)]
        (is (= {:revision 1} (:added r)) "the next sync copies it with its signature")
        (is (zero? (:signed r)))))))

(deftest the-newest-checkpoint-travels-with-either-signature
  (let [from (blob/directory (str (temp/temp-dir) "/from"))
        to (blob/directory (str (temp/temp-dir) "/to"))
        a "20261201T000000000Z-0123456789abcdef.checkpoint"
        b "20261202T000000000Z-fedcba9876543210.checkpoint"
        c "20261203T000000000Z-00112233445566ff.checkpoint"]
    (blob/put-blob! from (str a ".sig") (.getBytes "ed") false)
    (blob/put-blob! from a (.getBytes "a") false)
    (blob/put-blob! from (str b ".csig") (.getBytes "pq") false)
    (blob/put-blob! from b (.getBytes "b") false)
    (blob/put-blob! from c (.getBytes "unsigned") false)
    (testing "a .csig-only checkpoint is chosen, one without a signature is not"
      (is (= b (replica/newest-checkpoint from))))
    (testing "it arrives with its .csig"
      (is (= {:checkpoint b :copied true} (replica/sync-checkpoint! from to b {})))
      (is (= "pq" (String. ^bytes (blob/fetch to (str b ".csig")))))
      (is (nil? (blob/fetch to (str b ".sig")))))
    (testing "every signature present travels"
      (blob/put-blob! from (str a ".csig") (.getBytes "pq2") false)
      (replica/sync-checkpoint! from to a {})
      (is (= "ed" (String. ^bytes (blob/fetch to (str a ".sig")))))
      (is (= "pq2" (String. ^bytes (blob/fetch to (str a ".csig"))))))))

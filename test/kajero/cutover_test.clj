;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.cutover-test
  "The records of a retired key that its cutover anchor does not hold are
   listed, and wherever the anchors can not tell, the answer is unknown
   and never none - also when a later anchor is without a problem."
  (:require [briko.composite :as composite]
            [briko.ssh-sign :as ssh-sign]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.anchor :as anchor]
            [kajero.checkpoint :as checkpoint]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.cutover :as cutover]
            [kajero.index :as index]
            [kajero.mcp :as mcp]
            [kajero.record :as record]
            [kajero.scans :as scans]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.web :as web])
  (:import (java.io File)
           (java.time Instant)
           (java.util Base64)))

(use-fixtures :each temp/each)

(defn- instant ^Instant [s] (Instant/parse s))

(defn- hour
  "The time of the hour `h` of the day every test plays on."
  [h]
  (format "2026-03-01T%02d:00:00Z" h))

;; ------------------------------------------------- the choice of an anchor

(defn- invented
  "An anchor of a checkpoint signed at the hour `h`."
  [h & problems]
  {:file (str "a" h) :time (instant (hour h)) :problems (vec problems)})

(defn- granted-until
  "Whether a key whose bound is the hour `h` is granted at an instant."
  [h]
  (fn [^Instant t] (not (.isAfter t (instant (hour h))))))

(deftest the-cutover-anchor-is-the-first-made-after-the-key-ended
  (let [of (fn [anchors] (cutover/cutover-of anchors (granted-until 12) (instant (hour 10))))
        file (comp :file :anchor of)]
    (is (= "a13" (file [(invented 9) (invented 11) (invented 13) (invented 14)])))
    (testing "an anchor of the bound's own second is made while the key is granted"
      (is (= "a13" (file [(invented 12) (invented 13)]))))
    (testing "a problem after it does not matter"
      (is (= "a13" (file [(invented 11) (invented 13) (invented 14 "broken")]))))
    (testing "a problem in it or before it does, whatever comes later"
      (doseq [anchors [[(invented 11) (invented 13 "broken") (invented 14)]
                       [(invented 11 "broken") (invented 13) (invented 14)]]]
        (is (nil? (file anchors)))
        (is (re-find #"can not be relied on: broken" (:reason (of anchors))))))
    (testing "without an anchor made after the bound"
      (doseq [anchors [[] [(invented 9) (invented 11)]]]
        (is (re-find #"no anchor was made after" (:reason (of anchors))))))))

(deftest an-anchor-made-before-the-record-does-not-count
  (is (= {:reason "no anchor was made after the key stopped being valid"}
         (cutover/cutover-of [(invented 9)] (constantly false) (instant (hour 10))))
      "a key not granted yet is no key that ended"))

;; ------------------------------------------------------------- a notebook

(defn- witness!
  [nm]
  (let [{:keys [private-key public-key]} (composite/generate-key anchor/scheme)
        f (str (temp/temp-dir) "/" nm ".pem")]
    (composite/write-private-key! anchor/scheme f private-key)
    {:key-file f
     :fingerprint (composite/fingerprint anchor/scheme public-key)
     :line (str nm " " anchor/key-type " " (.encodeToString (Base64/getEncoder) ^bytes public-key))}))

(defn- write-actors!
  "Writes the actors file of `env` from `grants`, [actor key bound], a
   bound being the text of valid-before or nil."
  [{:keys [actors]} & grants]
  (spit actors (str/join (for [[actor key bound] grants]
                           (str (cond-> (keys/actors-line actor key)
                                  bound (str/replace "namespaces=\"kajero\"" (str "namespaces=\"kajero\",valid-before=\"" bound "\"")))
                                "\n")))))

(defn- setup
  "The keys of claude and seb, both granted without an end, a checkpoint key
   and one witness; nil without ssh-keygen."
  []
  (when-let [claude (keys/key-file)]
    (let [seb (keys/key-file)
          ck (keys/key-file)
          dir (temp/temp-dir)
          notes (str dir "/notes")
          w (witness! "witness")
          env {:dir notes :actors (str dir "/actors") :claude claude :seb seb :witness w
               :cfg (merge checkpoint/defaults {:dir (str notes ".checkpoints") :key ck
                                                :pubkey (str/trim (slurp (str ck ".pub")))})
               :anchors {:dir (str notes ".anchors") :witnesses-file (str dir "/witnesses")}}]
      (spit (str dir "/witnesses") (str (:line w) "\n"))
      (write-actors! env ["claude" claude] ["seb" seb])
      env)))

(defn- open
  [{:keys [dir actors cfg anchors]} & [opts]]
  (k/notebook (merge {:dir dir :actors actors :checkpoint cfg :anchors anchors} opts)))

(defn- revision
  "A first revision of a new entry by `actor`, dated `at`."
  [actor at & [data]]
  (cond-> {:entry (str (random-uuid)) :base nil :title (str actor " at " at) :body "" :labels {"kind" "fact"}
           :evidence [] :actor actor :at at}
    data (assoc :data data)))

(defn- put!
  "Appends `rec` signed with `key` as the store takes it from any writer;
   returns its entry."
  [nb key rec]
  (store/append! (:store nb) :revision rec (record/sign key rec))
  (:entry rec))

(defn- anchor!
  "Signs a checkpoint at the time `at`, makes its anchor and signs that as
   the witness; returns the anchor's file name."
  [{:keys [anchors witness]} nb at]
  (let [c (binding [k/*now* (instant at)] (k/sign-checkpoint! nb))
        {:keys [file]} (anchor/make! (:dir anchors) c (instant at))]
    (anchor/sign! (str (:dir anchors) "/" file) (:key-file witness))
    file))

(def ^:private noon "20260301120000Z")

(defn- cut-over
  "A notebook where claude's key ended at noon and the anchors of 11:00,
   13:00 and 15:00 hold what was written before them: a record of claude
   dated 10:00, which every anchor holds, one forged after the cutover and
   held by the last anchor only, and one forged after every anchor."
  []
  (when-let [{:keys [claude seb] :as env} (setup)]
    (let [nb (open env)
          honest (put! nb claude (revision "claude" (hour 10)))
          before (anchor! env nb (hour 11))
          _ (write-actors! env ["claude" claude noon] ["seb" seb])
          cut (anchor! env nb (hour 13))
          held-late (put! nb claude (revision "claude" (hour 9)))
          _ (put! nb seb (revision "seb" (hour 14)))
          after (anchor! env nb (hour 15))
          forged (put! nb claude (revision "claude" "2026-03-01T11:59:59.500Z"))]
      (assoc env :nb nb :honest honest :held-late held-late :forged forged
             :before before :cut cut :after after))))

(defn- anchor-file ^File [{:keys [anchors]} nm] (io/file (:dir anchors) nm))

(defn- entries-of [b] (set (mapcat :entries (:unanchored-records b))))

(defn- refused [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(deftest records-dated-back-after-the-cutover-are-listed
  (when-let [{:keys [nb honest held-late forged cut claude] :as env} (cut-over)]
    (let [b (k/backdating nb)
          [k1 :as ks] (:keys b)]
      (is (= :checked (:state b)))
      (is (= 2 (:unanchored b)))
      (is (= #{held-late forged} (entries-of b)) "also the one a later anchor holds")
      (is (= [held-late forged] (mapcat :entries (:unanchored-records b))) "the oldest date first")
      (is (= 1 (count ks)) "seb's key has no end")
      (is (= {:actor "claude" :valid-before [noon] :records 3 :state :checked :anchor cut :unanchored 2
              :checkpoint-at (hour 13)}
             (dissoc k1 :key)))
      (is (str/includes? (:key k1) "SHA256:"))
      (testing "the key is named as ssh-keygen names it"
        (is (str/includes? (:out (sh/sh "ssh-keygen" "-l" "-f" (str claude ".pub"))) (:key k1)))))
    (testing "the selector term"
      (is (= #{held-late forged} (set (map :entry (k/search nb "unanchored")))))
      (is (contains? (set (map :entry (k/search nb "not unanchored"))) honest))
      (is (= #{honest forged held-late} (set (map :entry (k/search nb (str "unanchored|link=" honest "|actor=claude"))))))
      (is (empty? (k/search nb "unanchored bad-signature")) "their signatures verify"))
    (testing "the status, the command line, MCP and the home page"
      (is (= (k/backdating nb) (:backdating (k/checkpoint-status nb))))
      (is (= 2 (get-in (cli/run-command nb ["checkpoint"]) [:backdating :unanchored])))
      (is (= 2 (get-in (mcp/call-tool nb {:actor "seb"} "kajero_checkpoint" {}) [:backdating :unanchored])))
      (let [page (:body (web/respond nb {:actor "seb"} "t0ken" {:method "GET" :path "/" :query nil}))]
        (is (str/includes? page "2 records signed with a retired key"))
        (is (str/includes? page forged))))
    (testing "store verify reports them and passes"
      (let [r (#'cli/store-check nb)]
        (is (= 2 (get-in r [:backdating :unanchored])))
        (is (zero? (:kajero/exit (meta r))))))
    (testing "a notebook opened afresh answers the same"
      (is (= (k/backdating nb) (k/backdating (open env)))))))

(deftest without-a-retired-key-nothing-is-asked
  (when-let [{:keys [claude] :as env} (setup)]
    (let [nb (open env)]
      (put! nb claude (revision "claude" (hour 10)))
      (with-redefs [anchor/judged-dir (fn [& _] (throw (ex-info "an anchor was read" {})))]
        (is (nil? (k/backdating nb)))
        (is (not (contains? (k/checkpoint-status nb) :backdating)))
        (is (= [] (k/search nb "unanchored")))))))

(deftest a-key-another-line-grants-without-end-is-not-retired
  (when-let [{:keys [claude] :as env} (setup)]
    (let [nb (open env)]
      (put! nb claude (revision "claude" (hour 10)))
      (write-actors! env ["claude" claude noon] ["claude" claude])
      (anchor! env nb (hour 13))
      (put! nb claude (revision "claude" (hour 9)))
      (is (= {:state :checked :unanchored 0 :keys []} (select-keys (k/backdating nb) [:state :unanchored :keys]))))))

(deftest a-later-anchor-never-replaces-the-cutover-anchor
  (doseq [[what break!]
          {"the cutover anchor deleted"
           (fn [{:keys [cut] :as env}] (io/delete-file (anchor-file env cut)))
           "its witness signature removed"
           (fn [{:keys [cut witness] :as env}] (io/delete-file (anchor-file env (anchor/sidecar-name cut (:fingerprint witness)))))
           "the anchor before it damaged"
           (fn [{:keys [before] :as env}] (spit (anchor-file env before) "{}\n"))
           "an unreadable anchor in between"
           (fn [env] (spit (anchor-file env "20260301T120000000Z-0000000000000000.anchor") "no anchor"))}]
    (testing what
      (when-let [{:keys [nb] :as env} (cut-over)]
        (is (= :checked (:state (k/backdating nb))) "the positive control")
        (break! env)
        (let [b (k/backdating nb)]
          (is (= :unknown (:state b)))
          (is (str/includes? (:reason b) "can not be relied on"))
          (is (not (contains? b :unanchored)) "and no count that reads as none"))
        (is (= :kajero/cutover-unknown (refused #(k/search nb "unanchored"))))
        (is (= :kajero/cutover-unknown (refused #(k/search nb "label:kind=fact not unanchored"))))))))

(deftest every-anchor-after-the-bound-deleted-is-unknown
  (when-let [{:keys [nb cut after witness] :as env} (cut-over)]
    (doseq [a [cut after]
            f [a (anchor/sidecar-name a (:fingerprint witness))]]
      (io/delete-file (anchor-file env f)))
    (is (re-find #"no anchor was made after" (:reason (k/backdating nb))))))

(deftest a-checkpoint-within-the-bounds-second-is-no-cutover
  (when-let [{:keys [claude] :as env} (setup)]
    (let [nb (open env)]
      (put! nb claude (revision "claude" (hour 10)))
      (write-actors! env ["claude" claude noon])
      (anchor! env nb "2026-03-01T12:00:00.900Z")
      (is (= :unknown (:state (k/backdating nb)))))))

(deftest what-the-witnesses-file-must-say
  (when-let [{:keys [nb anchors witness] :as env} (cut-over)]
    (let [f (:witnesses-file anchors)
          reason #(:reason (k/backdating nb))]
      (testing "a witness added later must sign the earlier anchors too"
        (spit f (str (:line witness) "\n" (:line (witness! "second")) "\n"))
        (is (re-find #"signature of witness .* is missing" (reason))))
      (testing "a line that pins nothing lowers no bar"
        (spit f (str (:line witness) "\nsecond mldsa87-p384 AAAA\n"))
        (is (re-find #"pins nothing" (reason))))
      (testing "a file without a witness"
        (spit f "# none\n")
        (is (re-find #"pins no witness" (reason))))
      (testing "a file that is gone"
        (io/delete-file f)
        (is (re-find #"can not be read" (reason))))
      (testing "no file named"
        (is (re-find #"names no witnesses file" (:reason (k/backdating (open (update env :anchors dissoc :witnesses-file))))))
        (is (re-find #"names no witnesses file" (:reason (k/backdating (open (dissoc env :anchors))))))))))

(deftest two-keys-retired-one-after-the-other
  (when-let [{:keys [claude seb] :as env} (setup)]
    (let [nb (open env)
          _ (put! nb claude (revision "claude" (hour 10)))
          _ (put! nb seb (revision "seb" (hour 10)))
          _ (write-actors! env ["claude" claude noon] ["seb" seb])
          a1 (anchor! env nb (hour 13))
          forged (put! nb claude (revision "claude" (hour 9)))
          late (put! nb seb (revision "seb" (hour 14)))
          _ (write-actors! env ["claude" claude noon] ["seb" seb "20260301150000Z"])]
      (testing "while the second key has no anchor, what the first shows stays listed"
        (k/sign-checkpoint! nb)
        (let [b (k/backdating nb)]
          (is (= :unknown (:state b)))
          (is (= 1 (:unanchored b)))
          (is (= [:checked :unknown] (map :state (:keys b))))
          (is (not (contains? (second (:keys b)) :unanchored)))))
      (put! nb seb (revision "seb" "2026-03-01T14:30:00Z"))
      (let [a2 (anchor! env nb (hour 16))
            b (k/backdating nb)]
        (is (= :checked (:state b)))
        (is (= [["claude" a1 1] ["seb" a2 0]] (map (juxt :actor :anchor :unanchored) (:keys b))))
        (is (= #{forged} (entries-of b)) "although the second anchor holds it")
        (is (not (contains? (entries-of b) late)))))))

(defn- record-file
  ^File [{:keys [dir]} entry]
  (first (filter #(str/ends-with? (.getName ^File %) ".edn") (.listFiles (io/file dir "entries" entry "revisions")))))

(defn- signature-file ^File [env entry] (io/file (str (record-file env entry) ".sig")))

(deftest a-signature-the-anchor-does-not-hold-counts
  (when-let [{:keys [claude] :as env} (setup)]
    (let [nb (open env)
          data {:a/x 1 :a/y 2}
          other (revision "claude" (hour 10) data)
          bare (revision "claude" (hour 9))]
      (put! nb claude other)
      (store/append! (:store nb) :revision bare nil)
      (write-actors! env ["claude" claude noon])
      (anchor! env nb (hour 13))
      (is (= [] (:unanchored-records (k/backdating nb))) "the positive control")
      (testing "a record held unsigned and signed afterwards"
        (io/copy (record/sign claude bare) (signature-file env (:entry bare)))
        (is (= #{(:entry bare)} (entries-of (k/backdating (open env))))))
      (testing "a record held under another signature that verifies too"
        (io/copy (ssh-sign/sign-bytes claude (record/legacy-bytes other) record/signature-namespace)
                 (signature-file env (:entry other)))
        (is (= #{(:entry bare) (:entry other)} (entries-of (k/backdating (open env)))))))))

(deftest a-record-the-anchor-carries-as-missing-is-held
  (when-let [{:keys [claude] :as env} (setup)]
    (let [nb (open env)
          entry (put! nb claude (revision "claude" (hour 10)))
          _ (put! nb claude (revision "claude" (hour 9)))
          _ (binding [k/*now* (instant (hour 11))] (k/sign-checkpoint! nb))
          files [(record-file env entry) (signature-file env entry)]
          kept (mapv #(java.nio.file.Files/readAllBytes (.toPath ^File %)) files)]
      (run! io/delete-file files)
      (write-actors! env ["claude" claude noon])
      (anchor! env (open env) (hour 13))
      (doseq [[f b] (map vector files kept)] (io/copy b f))
      (is (= {:state :checked :unanchored 0}
             (select-keys (k/backdating (open env)) [:state :unanchored]))))))

(deftest a-tree-judged-under-another-actors-file-is-unknown
  (when-let [{:keys [nb claude seb] :as env} (cut-over)]
    (write-actors! env ["claude" claude noon] ["seb" seb] ["other" (keys/key-file)])
    (is (re-find #"not all judged" (:reason (k/backdating nb))))
    (put! nb seb (revision "seb" (hour 16)))
    (is (= :unknown (:state (k/backdating nb))) "nor while only the new records are judged under it")
    (testing "an edit taken back leaves the records judged as they were"
      (let [nb (open env)
            text (slurp (:actors env))
            before (k/backdating nb)]
        (spit (:actors env) "# another file\n" :append true)
        (is (= :unknown (:state (k/backdating nb))))
        (spit (:actors env) text)
        (is (= 2 (:unanchored before)))
        (is (= before (k/backdating nb)))))
    (k/sign-checkpoint! nb)
    (is (= 2 (:unanchored (k/backdating nb))))))

(deftest without-checkpoints-or-before-the-warm-up-it-is-unknown
  (when-let [{:keys [held-late forged] :as env} (cut-over)]
    (testing "checkpoints off"
      (let [nb (open (dissoc env :cfg))
            page (:body (web/respond nb {:actor "seb"} "t0ken" {:method "GET" :path "/" :query nil}))]
        (is (= :unknown (get-in (k/checkpoint-status nb) [:backdating :state])))
        (is (false? (:enabled? (k/checkpoint-status nb))))
        (is (str/includes? page "dated back is not known: checkpoints are off"))
        (is (= :kajero/cutover-unknown (refused #(k/search nb "unanchored"))))
        (is (= 400 (:status (web/respond nb {:actor "seb"} "t0ken"
                                         {:method "GET" :path "/view" :query "selector=unanchored"}))))))
    (testing "warming up"
      (let [nb (open env {:warm-up :background})]
        (is (= :unknown (:state (k/backdating nb))))
        (is (= :kajero/warming-up (refused #(k/search nb "unanchored"))))
        (is (= 503 (:status (web/respond nb {:actor "seb"} "t0ken"
                                         {:method "GET" :path "/view" :query "selector=unanchored"}))))
        (k/warm-up! nb)
        (is (= #{held-late forged} (set (map :entry (k/search nb "unanchored")))))))))

(deftest a-warm-up-that-ends-while-the-answer-is-made-vouches-for-no-earlier-tree
  (when-let [{:keys [held-late forged] :as env} (cut-over)]
    (doseq [[what ask expected]
            [["the status" #(select-keys (k/backdating %) [:state :unanchored :reason :warming?])
              {:state :unknown :reason "the notebook is warming up"}]
             ["the search" (fn [nb] (refused #(k/search nb "unanchored"))) :kajero/warming-up]]]
      (testing what
        (let [nb (open env {:warm-up :background})
              tree index/tree
              warmed (atom false)]
          (is (= expected
                 (with-redefs [index/tree (fn [s]
                                            (let [t (tree s)]
                                              (when (compare-and-set! warmed false true) (k/warm-up! nb))
                                              t))]
                   (ask nb))))
          (is @warmed)
          (is (= #{held-late forged} (entries-of (k/backdating nb))) "the next answer has them"))))))

(deftest a-comparison-that-fails-is-unknown
  (when-let [{:keys [nb] :as env} (cut-over)]
    (with-redefs [anchor/judged-dir (fn [& _] (throw (ex-info "no memory left on the device" {})))]
      (is (= {:state :unknown :reason "comparing the records with the anchors failed: no memory left on the device"}
             (k/backdating nb)))
      (is (true? (:enabled? (k/checkpoint-status nb))))
      (is (= :kajero/cutover-unknown (refused #(k/search nb "unanchored")))))
    (is (= 2 (:unanchored (k/backdating nb))) "and is made again")
    (testing "judging a key"
      (let [nb (open env)]
        (with-redefs [cutover/report (fn [& _] (throw (java.io.IOException. "no ssh-keygen")))]
          (is (= :unknown (:state (k/backdating nb)))))))))

(deftest every-command-reads-the-anchor-variables
  (when-let [{:keys [dir actors anchors cfg held-late forged]} (cut-over)]
    (let [moved (str (temp/temp-dir) "/elsewhere")
          _ (.renameTo (io/file (:dir anchors)) (io/file moved))
          env {"KAJERO_DIR" dir "KAJERO_ACTORS" actors "KAJERO_CHECKPOINT_PUBKEY" (:pubkey cfg)
               "KAJERO_ANCHOR_DIR" moved "KAJERO_ANCHOR_WITNESSES" (:witnesses-file anchors)}
          served (fn [open-with] (let [nb (open-with env)] (k/warm-up! nb) (k/backdating nb)))
          command (fn [env]
                    (let [r (atom nil)]
                      (with-redefs-fn {#'cli/env env}
                        #(with-out-str (reset! r (#'cli/run-env-notebook (#'cli/parse ["checkpoint"])))))
                      (:backdating @r)))]
      (doseq [[what answer] {"serve" #(served (fn [e] (#'web/open-notebook e (scans/budget (scans/from-env e (.maxMemory (Runtime/getRuntime)))))))
                             "mcp" #(served #'mcp/open-notebook)
                             "the command line" #(command env)}]
        (testing what
          (let [b (answer)]
            (is (= :checked (:state b)))
            (is (= #{held-late forged} (entries-of b)))))))))

(deftest anchors-are-read-again-only-when-they-change
  (when-let [{:keys [nb seb cut witness] :as env} (cut-over)]
    (let [reads (atom 0)
          judged anchor/judged-dir]
      (with-redefs [anchor/judged-dir (fn [& args] (swap! reads inc) (apply judged args))]
        (dotimes [_ 3] (k/checkpoint-status nb))
        (is (= 1 @reads))
        (testing "a write changes the records, not the anchors"
          (put! nb seb (revision "seb" (hour 16)))
          (is (= 2 (:unanchored (k/backdating nb))))
          (is (= 1 @reads)))
        (testing "a removed signature is noticed"
          (io/delete-file (anchor-file env (anchor/sidecar-name cut (:fingerprint witness))))
          (is (= :unknown (:state (k/backdating nb))))
          (is (= 2 @reads)))))))

(deftest a-retired-key-writes-nothing-new
  (when-let [{:keys [nb claude]} (cut-over)]
    (is (= :kajero/bad-signature
           (refused #(k/write! nb {:title "new" :labels {"kind" "fact"} :actor "claude" :key claude}))))
    (testing "nor a record that names a time inside the window"
      (is (= :kajero/bad-signature
             (refused #(binding [k/*now* (instant (hour 10))]
                         (k/write! nb {:title "new" :labels {"kind" "fact"} :actor "claude" :key claude}))))))))

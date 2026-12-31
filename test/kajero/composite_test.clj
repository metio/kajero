;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.composite-test
  "Records with a composite signature: judged by the actors file's
   mldsa87-p384 lines and the record's kind, kept and synced by every
   store, stated by checkpoints, and written only by who holds the key."
  (:require [briko.ssh-sign :as sign]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.blob :as blob]
            [kajero.blob-store :as blob-store]
            [kajero.checkpoint :as checkpoint]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.index :as index]
            [kajero.layout :as layout]
            [kajero.log :as log]
            [kajero.record :as record]
            [kajero.recheck.scheduler :as scheduler]
            [kajero.replica :as replica]
            [kajero.signature :as signature]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp]
            [kajero.tokens :as tokens]
            [kajero.verify :as verify]
            [kajero.web :as web]))

(use-fixtures :each temp/each)

(def ^:private verified {:signature :verified :form :canonical :scheme :mldsa87-p384})
(def ^:private bad {:signature :bad-signature})

(def ^:private records
  "One record of each kind, by claude."
  (let [at "2026-12-31T00:00:00Z"
        revision {:entry "e-1" :seq 1 :base nil :actor "claude" :at at :title "t" :body "b"
                  :labels {"kind" "fact"} :evidence [] :data {:a/x 1 :a/y 2}}]
    {:revision revision
     :observation {:entry "e-1" :revision (record/hash-of revision) :outcome "held" :evidence ["seen"]
                   :actor "claude" :at at}
     :link {:source "e-1" :type "see-also" :target "e-1" :actor "claude" :at at}
     :page {:name "p" :title "P" :intro "" :selector "" :group-by nil :actor "claude" :at at}}))

(defn- actors!
  "A new actors file of `lines`; its path."
  [& lines]
  (apply keys/write-lines! (str (temp/temp-dir) "/actors") lines))

(defn- refusal
  "The ex-data of what `f` throws with its :message, or nil."
  [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (assoc (ex-data e) :message (ex-message e)))))

(defn- logged
  "[result lines] of `f`, with every log line it wrote."
  [f]
  (let [lines (atom [])]
    [(with-redefs [log/write-line! #(swap! lines conj %)] (f)) @lines]))

(defn- flipped
  "The bytes `b` with the lowest bit of the byte at `i` changed."
  ^bytes [^bytes b i]
  (doto (aclone b) (aset-byte i (unchecked-byte (bit-xor 1 (aget b i))))))

;; ---------------------------------------------------------------- verdicts

(deftest a-composite-verifies-for-its-actor-and-its-kind-only
  (let [ck (keys/composite-key)
        v (verify/verifier (actors! (keys/composite-line "claude" ck)))]
    (doseq [[kind rec] records
            :let [signed (keys/composite-signed ck kind rec)]]
      (is (= verified (verify/verdict v kind signed)) kind)
      (is (= verified (verify/verdict v kind signed (record/hash-of rec))) "and from the cache")
      (doseq [other (remove #{kind} (keys signature/contexts))]
        (is (= bad (verify/verdict v other signed)) (str kind " kept as " other)))
      (is (= bad (verify/verdict v kind (assoc signed :actor "seb"))))
      (is (= bad (verify/verdict v kind (assoc signed :at "2027-01-01T00:00:00Z")))))
    (testing "each half counts"
      (let [signed (keys/composite-signed ck :revision (:revision records))
            ^bytes sig (:sig signed)]
        (is (= bad (verify/verdict v :revision (assoc signed :sig (flipped sig 178)))) "ML-DSA-87")
        (is (= bad (verify/verdict v :revision (assoc signed :sig (flipped sig (dec (alength sig)))))) "ECDSA P-384")))))

(deftest a-composite-covers-the-canonical-bytes-only
  (let [ck (keys/composite-key)
        v (verify/verifier (actors! (keys/composite-line "claude" ck)))
        rec (:revision records)]
    (is (= bad (verify/verdict v :revision (assoc rec :sig ((:signer ck) :revision (record/legacy-bytes rec))))))))

(deftest a-composite-needs-a-line-that-grants-its-key-for-the-kind
  (let [a (keys/composite-key)
        b (keys/composite-key)
        rec (:revision records)
        by-a (keys/composite-signed a :revision rec)
        state (fn [actors rec] (:signature (verify/verdict (verify/verifier actors) :revision rec)))]
    (is (= :bad-signature (state nil by-a)) "no actors file")
    (is (= :bad-signature (state (actors! (keys/composite-line "claude" b)) by-a)) "another key")
    (is (= :bad-signature (state (actors! (keys/composite-line "seb" a)) by-a)) "another actor")
    (is (= :bad-signature (state (actors! (keys/composite-line "claude" a [:observation :link :page])) by-a)) "other kinds")
    (is (= :verified (state (actors! (keys/composite-line "claude" a [:revision])) by-a)))
    (testing "one actor may have two keys, and the slot says which one signed"
      (let [actors (actors! (keys/composite-line "claude" a) (keys/composite-line "claude" b))
            sig (:signature (signature/parse (:sig by-a)))]
        (is (= :verified (state actors by-a)))
        (is (= :verified (state actors (keys/composite-signed b :revision rec))))
        (is (= :bad-signature (state actors (assoc rec :sig (signature/slot (:fingerprint b) sig)))))))
    (testing "a removed line turns the records of its key bad"
      (let [actors (actors! (keys/composite-line "claude" a))
            v (verify/verifier actors)]
        (is (= verified (verify/verdict v :revision by-a)))
        (keys/write-lines! actors (keys/composite-line "claude" b))
        (is (= bad (verify/verdict v :revision by-a)))))))

(deftest openssh-lines-verify-beside-a-composite-line
  (when-let [ed (keys/key-file)]
    (let [ck (keys/composite-key)
          rsa (str (temp/temp-dir) "/rsa")
          _ (is (zero? (:exit (sh/sh "ssh-keygen" "-q" "-t" "rsa" "-b" "2048" "-N" "" "-C" "" "-f" rsa))))
          actors (actors! (keys/composite-line "claude" ck) (keys/actors-line "claude" ed) (keys/actors-line "claude" rsa))
          v (verify/verifier actors)
          rec (:revision records)]
      (doseq [key [ed rsa]]
        (is (= {:signature :verified :form :canonical} (verify/verdict v :revision (assoc rec :sig (record/sign key rec))))))
      (is (= verified (verify/verdict v :revision (keys/composite-signed ck :revision rec))))
      (testing "and neither SSHSIG reader takes a composite slot, as an older kajero shows"
        (let [slot (:sig (keys/composite-signed ck :revision rec))]
          (is (false? (verify/check-signature (verify/registry v) (record/->bytes rec) slot "claude")))
          (is (not (sign/verify-bytes actors (record/->bytes rec) slot "claude" record/signature-namespace))))))))

(deftest a-composite-stands-beside-a-retired-openssh-key
  (when-let [key (keys/key-file)]
    (let [ck (keys/composite-key)
          ended (str/replace (keys/actors-line "claude" key) "namespaces=\"kajero\"" "namespaces=\"kajero\",valid-before=\"20261201000000Z\"")
          rec (:revision records)
          composite (keys/composite-signed ck :revision rec)
          ssh (assoc rec :at "2026-11-30T00:00:00Z")
          ssh (assoc ssh :sig (record/sign key ssh))
          v (verify/verifier (actors! (keys/composite-line "claude" ck) ended))
          reg (verify/registry v)]
      (is (str/includes? ended "valid-before"))
      (is (= verified (verify/verdict v :revision composite)))
      (is (nil? (verify/retired-signer v reg composite verified)) "no line retires a composite")
      (is (= {:signature :verified :form :canonical} (verify/verdict v :revision ssh)))
      (is (some? (verify/retired-signer v reg ssh (verify/verdict v :revision ssh))))
      (testing "the retired key signs nothing new, whatever time the record names"
        (is (= bad (verify/admit v :revision (dissoc ssh :sig) (:sig ssh))))
        (is (= verified (verify/admit v :revision rec (:sig composite)))))
      (testing "no verdict is seeded while the file has a window"
        (is (zero? (verify/seed! reg (:digest reg) [(checkpoint/leaf :revision composite (record/hash-of rec) verified)])))))))

(deftest signatures-joined-in-one-slot-are-bad
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [ck (keys/composite-key)
          _ (spit actors (str (keys/composite-line "claude" ck) "\n") :append true)
          rec (:revision records)
          cat (fn [& bs] (let [out (java.io.ByteArrayOutputStream.)] (doseq [^bytes b bs] (.write out b 0 (alength b))) (.toByteArray out)))
          ssh (record/sign key rec)
          composite (:sig (keys/composite-signed ck :revision rec))
          type-line (java.util.Arrays/copyOf ^bytes composite 78)
          v (verify/verifier actors)]
      (doseq [[why slot] {"SSHSIG, composite" (cat ssh composite) "composite, SSHSIG" (cat composite ssh)
                          "type line, SSHSIG" (cat type-line ssh) "SSHSIG twice" (cat ssh ssh)}]
        (is (= bad (verify/verdict v :revision (assoc rec :sig slot))) why)
        (testing "even where an older reader's checkpoint said verified"
          (let [h (record/hash-of rec)
                fresh (verify/verifier actors)
                reg (verify/registry fresh)]
            (verify/seed! reg (:digest reg) [{:hash h :sig (record/sha256 slot) :verdict "verified:canonical" :kind :revision}])
            (is (= bad (verify/verdict fresh reg :revision (assoc rec :sig slot) h)) why)))))))

(deftest a-line-that-grants-nothing-is-logged-once-per-text
  (let [ck (keys/composite-key)
        line (keys/composite-line "claude" ck)
        actors (actors! "# keys" (str/replace line #"namespaces=\"[^\"]*\"" "namespaces=\"kajero\""))
        v (verify/verifier actors)
        signed (keys/composite-signed ck :revision (:revision records))
        [_ lines] (logged #(dotimes [_ 3] (verify/verdict v :revision signed)))]
    (is (= 1 (count lines)))
    (is (re-find #"line 2 of the actors file grants nothing: .*kajero" (first lines)))
    (keys/write-lines! actors line (str/replace line "claude " "seb "))
    (let [[verdict lines] (logged #(verify/verdict v :revision signed))]
      (is (= bad verdict) "the key is on two lines, so neither grants it")
      (is (= 2 (count lines))))))

;; ---------------------------------------------------------- failing checks

(defn- failing-while
  "A composite check that throws while the atom `down` holds true."
  [down]
  (fn [& args] (if @down (throw (ex-info "the backend is down" {})) (apply signature/check args))))

(deftest a-check-that-fails-is-not-remembered
  (let [ck (keys/composite-key)
        down (atom true)
        v (verify/verifier (actors! (keys/composite-line "claude" ck)) {:check-composite (failing-while down)})
        signed (into {} (for [[kind rec] records] [kind (keys/composite-signed ck kind rec)]))
        [judged lines] (logged #(verify/judge-all v (verify/registry v) signed nil))]
    (is (= 4 (count judged)) "every record has an answer")
    (is (every? #(= {:signature :bad-signature :unjudged "the backend is down"} (second %)) judged))
    (is (= 1 (count lines)) "logged once")
    (is (= [:bad-signature "the backend is down"]
           ((juxt :signature :unjudged) (verify/admit v :revision (:revision records) (:sig (:revision signed))))))
    (reset! down false)
    (is (every? #(= verified (verify/verdict v (key %) (val %))) signed))))

(defn- setup
  "A flat-file notebook whose actor claude holds the composite key :ck,
   with a checkpoint key; nil without ssh-keygen."
  []
  (when-let [pin (keys/key-file)]
    (let [ck (keys/composite-key)
          notes (str (temp/temp-dir) "/notes")]
      {:dir notes :ck ck :actors (actors! (keys/composite-line "claude" ck))
       :writer {:actor "claude" :key (:signer ck)}
       :cfg (merge checkpoint/defaults {:dir (str notes ".checkpoints") :key pin
                                        :pubkey (str/trim (slurp (str pin ".pub")))})})))

(defn- open [{:keys [dir actors cfg]} & [opts]]
  (k/notebook (merge {:dir dir :actors actors :signing :required :checkpoint cfg} opts)))

(defn- write! [nb {:keys [writer]} title]
  (k/write! nb (merge writer {:title title :labels {"kind" "fact"}})))

(defn- fill!
  "One record of each kind in `nb`; the entry's id."
  [nb {:keys [writer] :as env}]
  (let [{:keys [entry]} (write! nb env "first")]
    (k/observe! nb entry (merge writer {:outcome "held" :evidence ["seen"]}))
    (k/link! nb (merge writer {:source entry :type "see-also" :target entry}))
    (k/save-page! nb (merge writer {:name "p" :selector ""}))
    entry))

(deftest no-checkpoint-states-a-verdict-nobody-reached
  (when-let [env (setup)]
    (let [down (atom false)
          nb (open env {:check-composite (failing-while down)})]
      (fill! nb env)
      (is (= 4 (count (:leaves (k/sign-checkpoint! nb)))))
      (k/close! nb)
      (write! (open env) env "written by another process")
      (reset! down true)
      (logged
       (fn []
         (index/refresh! (:store nb))
         (is (:stale? (index/tree (:store nb))))
         (dotimes [_ 2] (is (= :kajero/signature-unjudged (:reason (refusal #(k/sign-checkpoint! nb))))))
         (testing "nor does a start that can not judge"
           (let [cold (open env {:check-composite (failing-while down) :warm-up :background})]
             (is (= :kajero/signature-unjudged (:reason (refusal #(k/warm-up! cold)))))
             (is (= :kajero/signature-unjudged (:reason (refusal #(k/sign-checkpoint! cold)))))
             (reset! down false)
             (is (= 5 (count (:leaves (k/sign-checkpoint! cold)))) "signed once the check answers")))))
      (let [{:keys [leaves]} (k/sign-checkpoint! nb)]
        (is (= 5 (count leaves)))
        (is (= #{"verified:mldsa87-p384"} (set (map :verdict leaves))))))))

;; ----------------------------------------------------------------- seeding

(deftest a-checkpoint-with-the-word-of-a-composite-seeds-its-verdict
  (when-let [env (setup)]
    (let [nb (open env)]
      (fill! nb env)
      (k/sign-checkpoint! nb)
      (let [calls (atom 0)
            again (open env {:check-composite (fn [& args] (swap! calls inc) (apply signature/check args))})]
        (is (zero? @calls))
        (is (= 4 (:seeded (k/checkpoint-status again)) (:covered (k/checkpoint-status again))))
        (is (= 1 (count (k/search again "not unverified"))))
        (is (zero? @calls))))))

(deftest a-verdict-of-an-older-reader-does-not-stick
  (when-let [env (setup)]
    (fill! (open env) env)
    ;; a kajero that knows no composite calls every one of them bad
    (let [old (open env {:check-composite (constantly false)})]
      (is (= #{"bad-signature"} (set (map :verdict (:leaves (k/sign-checkpoint! old)))))))
    (let [nb (open env)]
      (is (zero? (:seeded (k/checkpoint-status nb))))
      (is (empty? (k/search nb "unverified")))
      (is (= #{"verified:mldsa87-p384"} (set (map :verdict (:leaves (k/sign-checkpoint! nb)))))))))

(deftest a-seeded-verdict-counts-for-its-kind-only
  (let [ck (keys/composite-key)
        v (verify/verifier (actors! (keys/composite-line "claude" ck)))
        reg (verify/registry v)
        rec (keys/composite-signed ck :revision (:revision records))
        leaf (checkpoint/leaf :revision rec (record/hash-of rec) verified)]
    (is (= 1 (verify/seed! reg (:digest reg) [leaf])))
    (is (= bad (verify/verdict v reg :page rec nil)))
    (is (= verified (verify/verdict v reg :revision rec nil)))))

;; ------------------------------------------------------- stores and copies

(defn- places
  "A new place for each kind of store, as a function opening it."
  []
  (let [d (temp/temp-dir)]
    {:files #(store/open {:dir (str d "/files")})
     :sqlite #(store/open {:path (str d "/n.db")})
     :bucket #(blob-store/open (blob/directory (str d "/bucket")) {})}))

(deftest every-store-keeps-and-syncs-a-composite
  (let [ck (keys/composite-key)
        v (verify/verifier (actors! (keys/composite-line "claude" ck)))
        source (store/open {:dir (str (temp/temp-dir) "/source")})
        _ (doseq [[kind rec] records] (store/put! source kind rec (:sig (keys/composite-signed ck kind rec))))
        fp (replica/fingerprint source)
        added {:revision 1 :observation 1 :link 1 :page 1}]
    (doseq [[from-name from] (places)
            :let [first-sync (replica/sync! source (from) v {})]]
      (is (= added (:added first-sync)) from-name)
      (is (= fp (replica/fingerprint (from))) from-name)
      (is (= {:verified 4} (:signatures (layout/check (from) v))) from-name)
      (is (= {:mldsa87-p384 4} (:schemes (layout/check (from) v))) from-name)
      (doseq [[to-name to] (places)]
        (is (= added (:added (replica/sync! (from) (to) v {}))) (str from-name " to " to-name))
        (is (= {} (:added (replica/sync! (from) (to) v {}))) "a second sync copies nothing")
        (is (= fp (replica/fingerprint (to))) (str from-name " to " to-name))))))

(deftest the-first-signature-of-a-record-stays
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [ck (keys/composite-key)
          _ (spit actors (str (keys/composite-line "claude" ck) "\n") :append true)
          v (verify/verifier actors)
          rec (:revision records)
          ssh (record/sign key rec)
          composite (:sig (keys/composite-signed ck :revision rec))]
      (doseq [[held later scheme] [[ssh composite :sshsig] [composite ssh :mldsa87-p384]]
              [store-name place] (places)]
        (is (= :added (store/put! (place) :revision rec held)))
        (is (= :present (store/put! (place) :revision rec later)))
        (is (= {scheme 1} (:schemes (layout/check (place) v))) store-name)))))

(deftest a-stripped-composite-reads-unsigned-and-is-not-copied
  (let [actors (actors! (keys/composite-line "claude" (keys/composite-key)))
        v (verify/verifier actors)]
    (doseq [[store-name place] (dissoc (places) :files)
            :let [to (store/open {:path (str (temp/temp-dir) "/to.db")})]]
      (store/put! (place) :revision (:revision records) nil)
      (is (= {:unsigned 1} (:signatures (layout/check (place) v))) store-name)
      (is (true? (:refused (replica/sync! (place) to v {}))) store-name)
      (is (empty? (store/entries to)) store-name))
    (is (= :kajero/unsigned
           (:reason (refusal #(k/write! (k/notebook {:dir (str (temp/temp-dir) "/n") :actors actors :signing :required})
                                        {:title "t" :labels {"kind" "fact"} :actor "claude"})))))))

(deftest a-sync-refuses-what-it-can-not-judge
  (let [ck (keys/composite-key)
        source (store/open {:dir (str (temp/temp-dir) "/source")})
        to (store/open {:path (str (temp/temp-dir) "/to.db")})
        v (verify/verifier (actors! (keys/composite-line "claude" ck)) {:check-composite (failing-while (atom true))})]
    (store/put! source :revision (:revision records) (:sig (keys/composite-signed ck :revision (:revision records))))
    (let [[r] (logged #(replica/sync! source to v {:allow-unsigned? true}))]
      (is (true? (:refused r)))
      (is (= ["the signature could not be judged: the backend is down"] (map :problem (:problem-records r))))
      (is (empty? (store/entries to))))))

;; ------------------------------------------------------------------ writes

(defn- held [dir] (count (store/listing (store/open {:dir dir}))))

(deftest the-command-line-signs-with-a-composite-key
  (let [ck (keys/composite-key)
        dir (str (temp/temp-dir) "/notes")
        actors (actors! (keys/composite-line "claude" ck))
        nb (k/notebook {:dir dir :actors actors :signing :required})
        writer (#'cli/writer {"KAJERO_ACTOR" "claude" "KAJERO_KEY" (:key-file ck)})]
    (with-redefs [cli/writer (constantly writer)]
      (let [{:keys [entry]} (cli/run-command nb ["write" "By composite" "--label" "kind=fact"])]
        (cli/run-command nb ["observe" entry "held" "--evidence" "seen"])
        (cli/run-command nb ["link" entry "see-also" entry])
        (is (= :verified (:signature (k/entry nb entry))))
        (is (= [entry] (map :entry (k/search nb "not unverified"))))
        (is (every? :signed? (k/history nb entry)))
        (is (str/includes? (:body (web/respond nb {:actor "seb"} "t0ken" {:method "GET" :path (str "/e/" entry) :query nil}))
                           "By composite"))))
    (is (= {:mldsa87-p384 3} (:schemes (#'cli/store-check nb))))
    (testing "an OpenSSH key stays a path"
      (is (= "/some/id_ed25519" (:key (#'cli/writer {"KAJERO_KEY" "/some/id_ed25519"}))))
      (is (nil? (:key (#'cli/writer {})))))))

(deftest a-signature-that-does-not-verify-appends-nothing
  (let [ck (keys/composite-key)
        other (keys/composite-key)
        dir (str (temp/temp-dir) "/notes")
        actors (actors! (keys/composite-line "claude" ck))
        entry {:title "t" :labels {"kind" "fact"} :actor "claude"}]
    (doseq [[why signer] {"another key" (:signer other)
                          "another kind" (fn [_ message] ((:signer ck) :page message))
                          "other bytes" (fn [kind _] ((:signer ck) kind (byte-array 3)))
                          "no signature" (fn [_ _] (byte-array 3))}]
      (is (= :kajero/bad-signature
             (:reason (refusal #(k/write! (k/notebook {:dir dir :actors actors}) (assoc entry :key signer))))) why))
    (testing "nor one nobody can judge"
      (let [nb (k/notebook {:dir dir :actors actors :check-composite (failing-while (atom true))})
            [r] (logged (fn [] (refusal #(k/write! nb (assoc entry :key (:signer ck))))))]
        (is (= :kajero/signature-unjudged (:reason r)))))
    (is (zero? (held dir)))))

(deftest a-signature-over-the-legacy-bytes-is-read-and-not-written
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (let [nb {:signing :optional :verifier (verify/verifier actors)}
          rec (:revision records)
          legacy (sign/sign-bytes key (record/legacy-bytes rec) record/signature-namespace)]
      (is (= :kajero/bad-signature (:reason (refusal #(#'k/check-seal nb :revision rec legacy)))))
      (is (= {:signature :verified :form :legacy} (verify/verdict (:verifier nb) :revision (assoc rec :sig legacy))))
      (is (= :kajero/bad-signature (:reason (refusal #(#'k/check-seal nb :revision rec legacy)))) "nor once it was read")
      (let [good (record/sign key rec)]
        (is (identical? good (#'k/check-seal nb :revision rec good)))))))

(deftest every-other-signer-refuses-a-composite-key-by-name
  (let [ck (keys/composite-key)
        key (:key-file ck)
        actors (actors! (keys/composite-line "claude" ck))
        dir (str (temp/temp-dir) "/notes")
        nb (k/notebook {:dir dir :actors actors})
        named (fn [what f]
                (let [{:keys [reason message]} (refusal f)]
                  (is (= :kajero/composite-key-file reason) what)
                  (is (str/starts-with? (str message) (str what " names a composite key file")))))]
    (named "the signing key" #(k/write! nb {:title "t" :labels {"kind" "fact"} :actor "claude" :key key}))
    (is (zero? (held dir)))
    (named "--key" #(tokens/issue! (str (temp/temp-dir) "/tokens.edn") {:actor "claude" :key key :actors actors}))
    (named ":key of the re-check configuration" #(scheduler/check-actor! nb {:actor "claude" :key key} []))
    (named "KAJERO_KEY" #(cli/skill-command {"KAJERO_ACTOR" "claude" "KAJERO_KEY" key} (delay {:skills []}) ["manifest"]))
    (doseq [variable ["KAJERO_KEY" "KAJERO_MCP_KEY"]]
      (named variable #(#'web/open-notebook {"KAJERO_DIR" (str dir "-new") variable key} nil)))
    (is (not (.exists (io/file (str dir "-new")))) "refused before the notebook is opened")))

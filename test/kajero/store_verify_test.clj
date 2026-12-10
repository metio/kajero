;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.store-verify-test
  "kajero store verify under a pinned checkpoint key: it fails when no
   checkpoint vouches for the store - no checkpoint at all, one that
   covers none of its records, a pinned key that turns checkpoints off,
   a newer checkpoint that does not verify - and passes a store that is a
   few records ahead of its latest checkpoint, as a healthy notebook
   between two checkpoints is."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.checkpoint :as checkpoint]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp])
  (:import (java.io File)))

(use-fixtures :each temp/each)

(def ^:private failures #'cli/checkpoint-failures)

;; ------------------------------------------------------- the definition

(def ^:private latest {:file "x.checkpoint" :root "sha256-r" :at "2026-12-06T00:00:00Z"})

(def ^:private healthy
  {:enabled? true :records 10 :covered 10 :missing 0 :latest latest :ignored [] :warnings []})

(deftest a-store-its-checkpoint-covers-whole-passes
  (is (= [] (failures healthy true)))
  (is (= [] (failures healthy false))))

(deftest records-written-after-the-checkpoint-do-not-fail-it
  (testing "one record ahead, as the live notebook often is between two checkpoints"
    (is (= [] (failures (assoc healthy :records 11) true))))
  (testing "many records ahead: each one is checked by its own signature"
    (is (= [] (failures (assoc healthy :records 5000 :covered 1) true)))))

(deftest no-checkpoint-under-a-pinned-key-fails
  (let [ck (assoc healthy :latest nil :covered 0)]
    (is (= 1 (count (failures ck true))))
    (is (re-find #"no checkpoint is valid under the pinned key" (first (failures ck true))))
    (testing "without a pinned key nothing promises a checkpoint"
      (is (= [] (failures ck false))))))

(deftest no-checkpoint-fails-an-empty-store-too
  ;; a pinned key promises a checkpoint; an empty restore of a backup
  ;; that never got one is no exception
  (is (seq (failures (assoc healthy :latest nil :records 0 :covered 0) true))))

(deftest a-checkpoint-covering-none-of-the-records-fails
  (let [ck (assoc healthy :records 4 :covered 0)]
    (is (= ["the latest checkpoint covers none of the records of the store"] (failures ck true)))
    (is (= [] (failures ck false)))))

(deftest an-empty-checkpoint-of-an-empty-store-passes
  (is (= [] (failures (assoc healthy :records 0 :covered 0) true))))

(deftest missing-records-fail-with-or-without-a-pinned-key
  (doseq [pinned? [true false]]
    (is (re-find #"2 records of the latest checkpoint are missing" (first (failures (assoc healthy :missing 2) pinned?))))))

(deftest a-pinned-key-that-turns-checkpoints-off-fails
  (let [ck {:enabled? false :signing? false
            :warnings ["the actors file grants the checkpoint key to a record signer; checkpoints are off"]}
        [f :as fs] (failures ck true)]
    (is (= 1 (count fs)))
    (is (str/includes? f "pinned but checkpoints are off"))
    (is (str/includes? f "grants the checkpoint key"))
    (is (= [] (failures {:enabled? false} false)))))

(deftest a-newer-checkpoint-that-does-not-verify-fails
  (let [ck (assoc healthy :ignored [{:file "/c/20991231T000000000Z-ab.checkpoint" :reason "the signature does not verify"}])]
    (is (re-find #"1 checkpoints newer than the latest valid one do not verify" (first (failures ck true))))
    (is (= [] (failures ck false)))))

(deftest a-store-not-yet-compared-fails-under-a-pinned-key
  (is (= ["the checkpoints were not compared with the store"]
         (failures {:enabled? true :missing :pending :warnings [] :ignored []} true)))
  (is (= [] (failures {:enabled? true :missing :pending :warnings [] :ignored []} false))))

(deftest every-reason-is-listed
  (is (= 3 (count (failures (assoc healthy :latest nil :missing 1 :ignored [{:file "f" :reason "r"}]) true)))))

;; ------------------------------------------------------ real notebooks

(defn- setup
  "A notebook directory, a writer key granted to claude, and a checkpoint
   key the actors file does not grant; nil without ssh-keygen."
  []
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (when-let [ck (keys/key-file)]
      (let [notes (str (temp/temp-dir) "/notes")]
        {:dir notes :actors actors :key key :ck ck
         :cfg (merge checkpoint/defaults {:dir (str notes ".checkpoints") :key ck
                                          :pubkey (str/trim (slurp (str ck ".pub")))})}))))

(defn- write!
  [nb key title]
  (k/write! nb {:title title :labels {"kind" "fact"} :actor "claude" :key key}))

(defn- signer
  "The notebook of `env` that signs checkpoints."
  [{:keys [dir actors cfg]}]
  (k/notebook {:dir dir :actors actors :checkpoint cfg}))

(defn- verify
  "What kajero store verify reports on the notebook of `env`: pinned under
   `cfg` (its key left out, as the command line reads only), or unpinned
   when `cfg` is nil."
  [{:keys [dir actors]} cfg]
  (let [nb (k/notebook (cond-> {:dir dir :actors actors} cfg (assoc :checkpoint (dissoc cfg :key))))]
    (try (#'cli/store-check nb) (finally (k/close! nb)))))

(defn- exit [r] (:kajero/exit (meta r)))

(deftest a-store-without-any-checkpoint-fails-only-when-a-key-is-pinned
  (when-let [{:keys [key cfg] :as env} (setup)]
    (let [nb (k/notebook {:dir (:dir env) :actors (:actors env)})]
      (write! nb key "one")
      (write! nb key "two")
      (k/close! nb))
    (is (not (.exists (io/file (:dir cfg)))) "no checkpoint directory at all")
    (let [r (verify env cfg)]
      (is (= 1 (exit r)))
      (is (zero? (get-in r [:checkpoint :covered])))
      (is (some #(str/includes? % "no checkpoint is valid") (get-in r [:checkpoint :failures]))))
    (let [r (verify env nil)]
      (is (zero? (exit r)))
      (is (nil? (get-in r [:checkpoint :failures]))))))

(deftest an-empty-checkpoint-directory-fails-under-a-pinned-key
  (when-let [{:keys [key cfg] :as env} (setup)]
    (let [nb (k/notebook {:dir (:dir env) :actors (:actors env)})]
      (write! nb key "one")
      (k/close! nb))
    (.mkdirs (io/file (:dir cfg)))
    (is (= 1 (exit (verify env cfg))))))

(deftest a-store-covered-by-its-latest-checkpoint-passes
  (when-let [{:keys [key cfg] :as env} (setup)]
    (let [nb (signer env)]
      (write! nb key "one")
      (write! nb key "two")
      (is (some? (k/sign-checkpoint! nb)))
      (k/close! nb))
    (let [r (verify env cfg)]
      (is (zero? (exit r)))
      (is (= 2 (get-in r [:checkpoint :records]) (get-in r [:checkpoint :covered])))
      (is (zero? (get-in r [:checkpoint :uncovered])))
      (is (nil? (get-in r [:checkpoint :failures]))))))

(deftest a-record-written-after-the-latest-checkpoint-passes
  (when-let [{:keys [key cfg] :as env} (setup)]
    (let [nb (signer env)]
      (write! nb key "one")
      (write! nb key "two")
      (is (some? (k/sign-checkpoint! nb)))
      (write! nb key "three")
      (k/close! nb))
    (let [r (verify env cfg)]
      (is (zero? (exit r)))
      (is (= 3 (get-in r [:checkpoint :records])))
      (is (= 2 (get-in r [:checkpoint :covered])))
      (is (= 1 (get-in r [:checkpoint :uncovered]))))))

(deftest a-checkpoint-of-the-empty-notebook-covers-none-of-the-later-records
  (when-let [{:keys [key cfg] :as env} (setup)]
    (let [nb (signer env)
          signed (k/sign-checkpoint! nb)]
      (write! nb key "one")
      (k/close! nb)
      (if signed
        (let [r (verify env cfg)]
          (is (zero? (get-in r [:checkpoint :covered])))
          (is (= 1 (exit r)))
          (is (some #(str/includes? % "covers none") (get-in r [:checkpoint :failures]))))
        (testing "no checkpoint of an empty notebook is signed, so the store has none"
          (is (= 1 (exit (verify env cfg)))))))))

(deftest a-record-missing-from-the-checkpoint-fails-with-or-without-a-pin
  (when-let [{:keys [key cfg dir] :as env} (setup)]
    (let [nb (signer env)
          {:keys [entry]} (write! nb key "one")]
      (write! nb key "two")
      (is (some? (k/sign-checkpoint! nb)))
      (k/close! nb)
      (doseq [^File f (.listFiles (io/file dir "entries" entry "revisions"))] (.delete f)))
    (is (= 1 (exit (verify env cfg))))))

(deftest a-checkpoint-signed-under-another-key-fails
  (when-let [{:keys [key cfg] :as env} (setup)]
    (let [nb (signer env)]
      (write! nb key "one")
      (is (some? (k/sign-checkpoint! nb)))
      (k/close! nb))
    (when-let [other (keys/key-file)]
      (let [r (verify env (assoc cfg :pubkey (str/trim (slurp (str other ".pub")))))]
        (is (= 1 (exit r)))
        (is (nil? (get-in r [:checkpoint :latest])))
        (testing "the checkpoint it found and could not verify is named"
          (is (some #(str/includes? % "do not verify under the pinned key") (get-in r [:checkpoint :failures]))))))))

(deftest a-newer-checkpoint-that-does-not-verify-fails-the-store
  (when-let [{:keys [key cfg] :as env} (setup)]
    (let [nb (signer env)]
      (write! nb key "one")
      (is (some? (k/sign-checkpoint! nb)))
      (k/close! nb))
    (is (zero? (exit (verify env cfg))) "the positive control: the store passes before the forgery")
    (let [forged (io/file (:dir cfg) "29991231T000000000Z-0000000000000000.checkpoint")]
      (spit forged "{:format 1}\n")
      (spit (io/file (str forged ".sig")) "not a signature")
      (let [r (verify env cfg)]
        (is (= 1 (exit r)))
        (is (some? (get-in r [:checkpoint :latest])) "the older valid checkpoint is still found")
        (is (some #(str/includes? % (.getName forged)) (get-in r [:checkpoint :failures])))))))

(deftest a-pinned-key-the-actors-file-grants-turns-checkpoints-off-and-fails
  (when-let [{:keys [key cfg actors] :as env} (setup)]
    (let [nb (signer env)]
      (write! nb key "one")
      (is (some? (k/sign-checkpoint! nb)))
      (k/close! nb))
    (spit actors (str "checkpointer namespaces=\"kajero\" " (:pubkey cfg) "\n") :append true)
    (let [r (verify env cfg)]
      (is (= 1 (exit r)))
      (is (false? (get-in r [:checkpoint :enabled?])))
      (is (some #(str/includes? % "pinned but checkpoints are off") (get-in r [:checkpoint :failures]))))))

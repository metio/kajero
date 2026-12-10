;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.s3-pool-test
  "kajero sync to a bucket uploads the records of one level through a
   bounded pool, against the fake of kajero.test-s3: it uploads several
   records at once and never more than the pool allows, the bucket ends
   the same whatever the pool size, and an upload failing in the middle of
   the pool leaves every record in the bucket signed, every revision with
   the one it builds on, and nothing of a later level; the next sync
   finishes it, and kajero store verify of a restore of the partial copy
   fails under a pinned checkpoint key."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.checkpoint :as checkpoint]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.record :as record]
            [kajero.replica :as replica]
            [kajero.s3 :as s3]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-s3 :as fake]
            [kajero.test-temp :as temp]))

(use-fixtures :each temp/each)

(defn- notebook
  "A signed flat-file notebook of 12 entries, a third revised once and a
   third twice, with observations, links and a signed checkpoint: levels
   of 12, 8 and 4 revisions, then 12 observations and 11 links. nil
   without ssh-keygen."
  []
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (when-let [ck (keys/key-file)]
      (let [dir (str (temp/temp-dir) "/notes")
            cfg (merge checkpoint/defaults {:dir (str dir ".checkpoints") :key ck
                                            :pubkey (str/trim (slurp (str ck ".pub")))})
            nb (k/notebook {:dir dir :actors actors :signing :required :checkpoint cfg})
            ids (vec (for [i (range 12)]
                       (let [{:keys [entry revision]} (k/write! nb {:title (str "entry " i) :labels {"kind" "fact"}
                                                                    :actor "claude" :key key})
                             r (cond-> revision
                                 (pos? (mod i 3)) (as-> r (:revision (k/revise! nb entry {:base r :body "two" :actor "claude" :key key})))
                                 (= 2 (mod i 3)) (as-> r (:revision (k/revise! nb entry {:base r :body "three" :actor "claude" :key key}))))]
                         (k/observe! nb entry {:outcome "held" :revision r :evidence ["checked"] :actor "claude" :key key})
                         entry)))]
        (doseq [[a b] (partition 2 1 ids)]
          (k/link! nb {:source a :type "see-also" :target b :actor "claude" :key key}))
        (k/sign-checkpoint! nb)
        (k/close! nb)
        {:dir dir :actors actors :cfg cfg :records (+ 24 12 11)}))))

(defn- sync!
  [env actors from to]
  (#'cli/run-sync (fn [k] (if (= "KAJERO_ACTORS" k) actors (env k))) (#'cli/parse ["sync" from to])))

(defn- fp [dir] (replica/fingerprint (store/files dir {:read-only? true})))

(defn- bucket-records
  "{key record} of every record object under the prefix n/ of the bucket."
  [state]
  (into {} (for [[k bs] (fake/objects state "backups")
                 :when (and (str/ends-with? k ".edn") (re-find #"^n/(entries|links)/" k))]
             [k (edn/read-string (String. ^bytes bs "UTF-8"))])))

(defn- check-partial
  "Asserts what an interrupted backup must leave in the bucket."
  [state]
  (let [ks (set (keys (fake/objects state "backups")))
        recs (bucket-records state)
        revs (filter #(re-find #"/revisions/" (key %)) recs)
        hashes (set (map #(second (re-find #"/(sha256-[0-9a-f]+)\.edn$" (key %))) revs))]
    (testing "every record in the bucket carries its signature"
      (is (every? #(contains? ks (str % ".sig")) (keys recs))))
    (testing "every revision in the bucket has the revision it builds on"
      (is (every? (fn [[_ r]] (or (nil? (:base r)) (contains? hashes (:base r)))) revs)))
    (testing "no checkpoint was copied"
      (is (not-any? #(str/includes? % "checkpoints/") ks)))
    recs))

(defn- verify-report
  [dir actors cfg]
  (let [nb (k/notebook {:dir dir :actors actors :checkpoint (assoc (dissoc cfg :key) :dir (str dir ".checkpoints"))})]
    (try (#'cli/store-check nb) (finally (k/close! nb)))))

(deftest the-upload-pool-size-is-configured-and-checked
  (let [cfg #(s3/config (fake/env "http://127.0.0.1:9" {"KAJERO_S3_UPLOAD_PARALLELISM" %}) "s3://backups/n")]
    (is (= s3/default-upload-parallelism (:upload-parallelism (cfg nil))))
    (is (= s3/default-upload-parallelism (:upload-parallelism (cfg ""))))
    (doseq [[v n] [["1" 1] ["4" 4] ["16" 16] ["59" 59] ["64" 64]]]
      (is (= n (:upload-parallelism (cfg v))) v))
    (doseq [bad ["0" "65" "100" "-1" "4.0" "four" " 4" "08"]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"KAJERO_S3_UPLOAD_PARALLELISM" (cfg bad)) bad))))

(deftest a-backup-uploads-several-records-at-once-and-no-more-than-the-pool
  (when-let [{:keys [dir actors records]} (notebook)]
    (doseq [n [1 3 8]]
      (let [state (fake/new-state)]
        (fake/slow-puts state 20)
        (fake/with-s3
          state
          (fn [{:keys [url]}]
            (let [env (fake/env url {"KAJERO_S3_UPLOAD_PARALLELISM" (str n)})
                  r (sync! env actors dir "s3://backups/n")
                  restored (str (temp/temp-dir) "/restored-" n)]
              (is (= records (reduce + (vals (:added r)))))
              (is (<= (fake/in-flight-puts state) n) (str "pool of " n))
              (when (> n 1) (is (> (fake/in-flight-puts state) 1) (str "pool of " n " uploads in parallel")))
              (sync! env actors "s3://backups/n" restored)
              (is (= (fp dir) (fp restored)) (str "pool of " n)))))))))

(deftest the-bucket-ends-the-same-whatever-the-pool-size
  (when-let [{:keys [dir actors]} (notebook)]
    (let [objects (fn [n]
                    (let [state (fake/new-state)]
                      (fake/with-s3 state
                        (fn [{:keys [url]}]
                          (sync! (fake/env url {"KAJERO_S3_UPLOAD_PARALLELISM" (str n)}) actors dir "s3://backups/n")))
                      (into {} (map (fn [[k v]] [k (vec v)])) (fake/objects state "backups"))))]
      (is (= (objects 1) (objects 8))))))

(defn- revision-keys-at
  "The bucket keys of the revisions of `dir` at depth `sq`, sorted."
  [dir sq]
  (sort (for [{:keys [kind record]} (store/listing (store/files dir {:read-only? true}))
              :when (and (= :revision kind) (= sq (:seq record)))]
          (str "n/" (store/record-key kind (dissoc record :sig) (record/hash-of (dissoc record :sig)))))))

(deftest a-record-upload-failing-in-the-middle-of-the-pool-leaves-no-unsigned-record
  (when-let [{:keys [dir actors cfg records]} (notebook)]
    (let [victim (nth (revision-keys-at dir 1) 5)
          state (fake/new-state)]
      (fake/fail-puts-matching state #(= % victim))
      (fake/with-s3
        state
        (fn [{:keys [url]}]
          (let [env (fake/env url {"KAJERO_S3_UPLOAD_PARALLELISM" "4"})]
            (is (thrown-with-msg? clojure.lang.ExceptionInfo #"S3 answered 500"
                                  (sync! env actors dir "s3://backups/n")))
            (let [recs (check-partial state)]
              (is (not (contains? recs victim)) "the failed record is not in the bucket")
              (testing "nothing of a later level was uploaded"
                (is (every? #(= 1 (:seq %)) (vals recs)))
                (is (< (count recs) 12)))
              (testing "a restore of the partial copy fails store verify under the pinned key"
                (let [partial (str (temp/temp-dir) "/partial")]
                  (sync! env actors "s3://backups/n" partial)
                  (let [r (verify-report partial actors cfg)]
                    (is (= 1 (:kajero/exit (meta r))))
                    (is (zero? (get-in r [:checkpoint :covered])))))))
            (fake/fail-puts-matching state nil)
            (let [finished (sync! env actors dir "s3://backups/n")
                  restored (str (temp/temp-dir) "/restored")]
              (is (true? (:copied (:checkpoint finished))))
              (sync! env actors "s3://backups/n" restored)
              (is (= (fp dir) (fp restored)))
              (is (= records (count (fp restored))))
              (let [r (verify-report restored actors cfg)]
                (is (zero? (:kajero/exit (meta r))))
                (is (= records (get-in r [:checkpoint :covered])))))))))))

(deftest a-signature-upload-failing-in-the-middle-of-the-pool-leaves-its-record-out
  (when-let [{:keys [dir actors]} (notebook)]
    (let [victim (nth (revision-keys-at dir 2) 3)
          state (fake/new-state)]
      (fake/fail-puts-matching state #(= % (str victim ".sig")))
      (fake/with-s3
        state
        (fn [{:keys [url]}]
          (let [env (fake/env url {"KAJERO_S3_UPLOAD_PARALLELISM" "4"})]
            (is (thrown? clojure.lang.ExceptionInfo (sync! env actors dir "s3://backups/n")))
            (let [recs (check-partial state)]
              (is (not (contains? recs victim)))
              (testing "the first level is whole, the third never started"
                (is (= 12 (count (filter #(= 1 (:seq %)) (vals recs)))))
                (is (not-any? #(= 3 (:seq %)) (vals recs)))
                (is (not-any? #(re-find #"/observations/|^n/links/" %) (keys recs)))))))))))

(deftest a-sync-cut-off-by-a-failing-service-leaves-whole-levels-under-any-pool
  (when-let [{:keys [dir actors]} (notebook)]
    (doseq [n [2 8] after [1 20 40]]
      (let [state (fake/new-state)]
        (fake/fail-puts-after state after)
        (fake/with-s3
          state
          (fn [{:keys [url]}]
            (let [env (fake/env url {"KAJERO_S3_UPLOAD_PARALLELISM" (str n)})]
              (is (thrown? clojure.lang.ExceptionInfo (sync! env actors dir "s3://backups/n")))
              (let [recs (check-partial state)
                    depths (frequencies (keep :seq (vals recs)))]
                (testing (str "pool " n ", cut after " after " puts: a deeper level only once the one above is whole")
                  (when (depths 2) (is (= 12 (depths 1))))
                  (when (depths 3) (is (= 8 (depths 2)))))))))))))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.s3-test
  "kajero sync to and from S3-compatible object storage, against the
   in-process fake of kajero.test-s3: a notebook backed up to a bucket and
   restored into an empty directory holds the same records, signatures
   and checkpoint; a tampered object refuses the restore; a sync cut off
   midway leaves a bucket every record of which is whole and signed, and
   the next sync finishes it; a second sync uploads nothing; and no
   credential reaches an answer, a refusal or the output."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.blob :as blob]
            [kajero.blob-store :as blob-store]
            [kajero.checkpoint :as checkpoint]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.replica :as replica]
            [kajero.s3 :as s3]
            [kajero.s3.credentials :as creds]
            [kajero.s3.sigv4 :as sigv4]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-s3 :as fake]
            [kajero.test-temp :as temp]
            [kajero.verify :as verify])
  (:import (java.time Instant)))

(use-fixtures :each temp/each)

;; ------------------------------------------------------------------ signing

(deftest the-signature-matches-the-aws-example
  ;; the GET Object example of the S3 Signature Version 4 documentation
  (let [eh (sigv4/sha256-hex "")
        [creq signed] (sigv4/canonical-request
                       {:method "GET" :path "/test.txt" :query ""
                        :headers {"host" "examplebucket.s3.amazonaws.com" "range" "bytes=0-9"
                                  "x-amz-content-sha256" eh "x-amz-date" "20130524T000000Z"}
                        :payload-hash eh})
        secret (str "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY")]
    (is (= "host;range;x-amz-content-sha256;x-amz-date" signed))
    (is (= "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
           (:signature (sigv4/signature creq "20130524T000000Z" "us-east-1" secret))))
    (testing "sign builds the same Authorization header"
      (let [h (sigv4/sign {:method "GET" :host "examplebucket.s3.amazonaws.com" :path "/test.txt" :query ""
                           :headers {"Range" "bytes=0-9"} :payload nil}
                          {:access-key-id (str "AKIA" "IOSFODNN7EXAMPLE") :secret secret}
                          "us-east-1" (Instant/parse "2013-05-24T00:00:00Z"))]
        (is (str/ends-with? (get h "authorization")
                            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"))
        (is (not (contains? h "host")))))))

(deftest queries-and-paths-are-encoded-once-as-sigv4-wants
  (is (= "a%20b/c~d_e.f-g%2B" (sigv4/uri-encode "a b/c~d_e.f-g+" true)))
  (is (= "a%2Fb" (sigv4/uri-encode "a/b" false)))
  (is (= "continuation-token=x%2Fy%3D&list-type=2&prefix="
         (sigv4/canonical-query {"prefix" "" "list-type" "2" "continuation-token" "x/y="}))))

;; ------------------------------------------------------------ configuration

(deftest locations-and-endpoints-are-checked
  (is (= {:bucket "backups" :prefix "team/notes/"} (s3/parse-location "s3://backups/team/notes/")))
  (is (= {:bucket "backups" :prefix ""} (s3/parse-location "s3://backups")))
  (doseq [bad ["s3://ab" "s3://Upper/x" "s3://key:secret@bucket/x" "s3://bucket/../x" "s3://bucket/x?y" "file:///x"]]
    (is (thrown? clojure.lang.ExceptionInfo (s3/parse-location bad)) bad))
  (is (= {:scheme "https" :host "fsn1.your-objectstorage.com" :authority "fsn1.your-objectstorage.com"}
         (s3/parse-endpoint "https://fsn1.your-objectstorage.com:443/")))
  (is (= "127.0.0.1:9000" (:authority (s3/parse-endpoint "http://127.0.0.1:9000"))))
  (testing "plain http only to a loopback address, and never with user info or a path"
    (doseq [bad ["http://minio.example.org:9000" "https://u:p@s3.example.org" "https://s3.example.org/base" "ftp://x"]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"S3 endpoint" (s3/parse-endpoint bad)) bad)))
  (testing "a region is required, the endpoint defaults to AWS in virtual-hosted style"
    (let [e (fake/env "https://unused.example.org" {"KAJERO_S3_ENDPOINT" nil})]
      (is (= {:scheme "https" :host "s3.us-east-1.amazonaws.com" :authority "s3.us-east-1.amazonaws.com"}
             (:endpoint (s3/config e "s3://backups/x"))))
      (is (false? (:path-style? (s3/config e "s3://backups/x"))))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"no S3 region"
                            (s3/config (fake/env "https://s3.example.org" {"KAJERO_S3_REGION" nil}) "s3://backups/x")))))
  (testing "server-side encryption is one of the modes S3 knows"
    (is (= {"x-amz-server-side-encryption" "aws:kms" "x-amz-server-side-encryption-aws-kms-key-id" "k-1"}
           (:sse (s3/config (fake/env "https://s3.example.org" {"KAJERO_S3_SSE" "aws:kms" "KAJERO_S3_SSE_KMS_KEY_ID" "k-1"})
                            "s3://backups/x"))))
    (is (thrown? clojure.lang.ExceptionInfo
                 (s3/config (fake/env "https://s3.example.org" {"KAJERO_S3_SSE" "rot13"}) "s3://backups/x")))))

(deftest credentials-come-from-the-environment-or-a-private-file
  (let [dir (temp/temp-dir)
        f (io/file dir "credentials")
        ak (fake/access-key-id)
        sk (fake/secret)]
    (spit f (str "# comment\n[default]\naws_access_key_id = " ak "\naws_secret_access_key=" sk "\n\n[other]\naws_access_key_id=x\naws_secret_access_key=y\n"))
    (.setReadable f false false) (.setWritable f false false) (.setReadable f true true) (.setWritable f true true)
    (let [c (creds/resolve-credentials {"AWS_SHARED_CREDENTIALS_FILE" (str f)})]
      (is (= ak (:access-key-id (creds/for-signing c))))
      (is (= sk (:secret (creds/for-signing c))))
      (is (= {:file (str f) :profile "default"} (creds/source c)))
      (testing "the value never prints its secret"
        (is (= "#kajero.s3/credentials[redacted]" (pr-str c) (str c)))
        (is (not (str/includes? (pr-str {:c c}) sk)))))
    (is (= "y" (:secret (creds/for-signing (creds/resolve-credentials {"AWS_SHARED_CREDENTIALS_FILE" (str f) "AWS_PROFILE" "other"})))))
    (is (= :env (creds/source (creds/resolve-credentials {"AWS_ACCESS_KEY_ID" ak "AWS_SECRET_ACCESS_KEY" sk}))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"set together"
                          (creds/resolve-credentials {"AWS_ACCESS_KEY_ID" ak})))
    (testing "a credentials file others may read is refused before it is read"
      (.setReadable f true false)
      (let [e (try (creds/resolve-credentials {"AWS_SHARED_CREDENTIALS_FILE" (str f)}) nil
                   (catch clojure.lang.ExceptionInfo e e))]
        (is (some? e))
        (is (re-find #"owner only" (ex-message e)))
        (is (not (str/includes? (str (ex-message e) (pr-str (ex-data e))) sk)))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"no S3 credentials"
                          (creds/resolve-credentials {"AWS_SHARED_CREDENTIALS_FILE" (str dir "/none")})))
    (testing "the region of a named profile comes from the config file"
      (spit (io/file dir "config") "[default]\nregion = eu-central-1\n[profile other]\nregion = fsn1\n")
      (is (= "fsn1" (creds/profile-region {"AWS_CONFIG_FILE" (str dir "/config") "AWS_PROFILE" "other"})))
      (is (= "eu-central-1" (creds/profile-region {"AWS_CONFIG_FILE" (str dir "/config")}))))))

(deftest a-listing-is-read-without-an-xml-parser
  (is (= {:keys ["a/b.edn" "a&b" "x y"] :next "t&1"}
         (s3/parse-listing (str "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e \"boom\">]><ListBucketResult>"
                                "<IsTruncated>true</IsTruncated><NextContinuationToken>t&amp;1</NextContinuationToken>"
                                "<Contents><Key>a/b.edn</Key></Contents><Contents><Key>a%26b</Key></Contents>"
                                "<Contents><Key>x+y</Key><Size>1</Size></Contents><Key>&e;</Key></ListBucketResult>"))))
  (is (= {:keys [] :next nil} (s3/parse-listing "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"))))

;; ------------------------------------------------------------- notebooks

(defn- notebook
  "A signed flat-file notebook with entries, revisions, an observation, a
   link and a checkpoint signed with an Ed25519 key, or a composite one
   with :composite?; nil without ssh-keygen."
  [& [{:keys [layout composite?]}]]
  (when-let [{:keys [key actors]} (keys/keypair "claude")]
    (when-let [[ck pub] (if composite?
                          ((juxt :key-file :pubkey) (keys/composite-key))
                          (when-let [f (keys/key-file)] [f (str/trim (slurp (str f ".pub")))]))]
      (let [dir (str (temp/temp-dir) "/notes")
            cfg (merge checkpoint/defaults {:dir (str dir ".checkpoints") :key ck
                                            :pubkey pub})
            nb (k/notebook (cond-> {:dir dir :actors actors :signing :required :checkpoint cfg}
                             layout (assoc :layout layout)))
            w #(k/write! nb {:title % :labels {"kind" "fact"} :actor "claude" :key key})
            {a :entry ra :revision} (w "first")
            {b :entry} (w "second")
            _ (w "third")
            ra2 (:revision (k/revise! nb a {:base ra :body "more" :actor "claude" :key key}))]
        (k/observe! nb a {:outcome "held" :revision ra2 :evidence ["checked"] :actor "claude" :key key})
        (k/link! nb {:source b :type "see-also" :target a :actor "claude" :key key})
        (let [signed (k/sign-checkpoint! nb)]
          (k/close! nb)
          {:dir dir :actors actors :key key :cfg cfg :checkpoint (:file signed)})))))

(defn- sync!
  "Runs `kajero sync from to` with the environment `env` and KAJERO_ACTORS."
  [env actors from to & flags]
  (#'cli/run-sync (fn [k] (if (= "KAJERO_ACTORS" k) actors (env k)))
                  (#'cli/parse (into ["sync" from to] flags))))

(defn- verify-report
  "What `kajero store verify` reports on the notebook in `dir`, with the
   checkpoint settings `cfg` (its key left out: verify only reads)."
  [dir actors cfg]
  (let [nb (k/notebook {:dir dir :actors actors :checkpoint (assoc (dissoc cfg :key) :dir (str dir ".checkpoints"))})]
    (try (#'cli/store-check nb) (finally (k/close! nb)))))

(defn- fp [dir] (replica/fingerprint (store/files dir {:read-only? true})))

(defn- puts [requests] (count (filter #(= "PUT" (:method %)) (requests))))

(deftest a-backup-restores-into-an-empty-directory-with-the-same-records-and-checkpoint
  (when-let [{:keys [dir actors cfg checkpoint]} (notebook)]
    (fake/with-s3
      (fake/new-state :page-size 3)
      (fn [{:keys [url state requests]}]
        (let [env (fake/env url)
              backup (sync! env actors dir "s3://backups/team/notes")
              restored (str (temp/temp-dir) "/restored")]
          (is (= {:revision 4 :observation 1 :link 1} (:added backup)))
          (is (= {:checkpoint (.getName (io/file checkpoint)) :copied true} (:checkpoint backup)))
          (testing "objects use the flat-file layout under the prefix, each record with its signature"
            (let [ks (set (keys (fake/objects state "backups")))]
              (is (contains? ks "team/notes/layout.edn"))
              (is (= 12 (count (filter #(re-find #"^team/notes/(entries|links)/.*\.edn(\.sig)?$" %) ks))))
              (is (contains? ks (str "team/notes/checkpoints/" (.getName (io/file checkpoint)))))))
          (testing "a second sync uploads nothing"
            (let [before (puts requests)
                  again (sync! env actors dir "s3://backups/team/notes")]
              (is (= {} (:added again)))
              (is (zero? (:signed again)))
              (is (= {:checkpoint (.getName (io/file checkpoint)) :copied false} (:checkpoint again)))
              (is (= before (puts requests)))))
          (let [restore (sync! env actors "s3://backups/team/notes" restored)]
            (is (= {:revision 4 :observation 1 :link 1} (:added restore)))
            (is (true? (:copied (:checkpoint restore)))))
          (testing "the restored copy holds the same records and signatures"
            (is (= (fp dir) (fp restored))))
          (testing "kajero store verify shows the same counts, signatures and checkpoint coverage"
            (let [a (verify-report dir actors cfg)
                  b (verify-report restored actors cfg)
                  shown #(-> (select-keys % [:records :signatures :entries :forked :problems])
                             (assoc :checkpoint (select-keys (:checkpoint %) [:records :covered :missing :root])))]
              (is (= (shown a) (shown b)))
              (is (= 6 (get-in b [:checkpoint :covered])))
              (is (zero? (get-in b [:checkpoint :missing])))
              (is (zero? (:kajero/exit (meta b))))))
          (testing "every request was signed: none was refused"
            (is (empty? (filter #(str/includes? (str (:status %)) "403") (requests))))))))))

(deftest a-composite-checkpoint-travels-through-the-bucket
  (when-let [{:keys [dir actors cfg checkpoint]} (notebook {:composite? true})]
    (fake/with-s3
      (fn [{:keys [url state]}]
        (let [env (fake/env url)
              restored (str (temp/temp-dir) "/restored")]
          (sync! env actors dir "s3://backups/n")
          (let [ks (set (keys (fake/objects state "backups")))]
            (is (contains? ks (str "n/checkpoints/" checkpoint ".csig")))
            (is (not (contains? ks (str "n/checkpoints/" checkpoint ".sig")))))
          (is (= {:checkpoint checkpoint :copied true} (:checkpoint (sync! env actors "s3://backups/n" restored))))
          (let [report (verify-report restored actors cfg)]
            (is (= 6 (get-in report [:checkpoint :covered])))
            (is (zero? (:kajero/exit (meta report))))))))))

(deftest a-notebook-of-layout-1-backs-up-and-restores-as-layout-2
  (when-let [{:keys [dir actors]} (notebook {:layout 1})]
    (fake/with-s3
      (fn [{:keys [url]}]
        (let [env (fake/env url)
              restored (str (temp/temp-dir) "/restored")]
          (is (= {:revision 4 :observation 1 :link 1} (:added (sync! env actors dir "s3://backups/n"))))
          (sync! env actors "s3://backups/n" restored)
          (is (= (fp dir) (fp restored)))
          (is (= 2 (store/layout (store/files restored {:read-only? true})))))))))

(deftest a-tampered-object-refuses-the-restore-and-writes-nothing
  (when-let [{:keys [dir actors]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url state]}]
        (let [env (fake/env url)]
          (sync! env actors dir "s3://backups/n")
          (let [text #(String. ^bytes (get (fake/objects state "backups") %) "UTF-8")
                k (first (filter #(and (re-find #"/revisions/.*\.edn$" %) (str/includes? (text %) "\"first\""))
                                 (keys (fake/objects state "backups"))))
                original (text k)]
            (swap! state assoc-in [:buckets "backups" k] (fake/utf-8-bytes (str/replace original "first" "forged")))
            (let [restored (str (temp/temp-dir) "/restored")
                  r (sync! env actors "s3://backups/n" restored)]
              (is (:refused r))
              (is (= 1 (:kajero/exit (meta r))))
              (is (pos? (:problems r)))
              (is (nil? (:checkpoint r)))
              (is (empty? (fp restored)))
              (is (not (.exists (io/file (str restored ".checkpoints"))))))))))))

(deftest a-key-climbing-out-of-entries-refuses-the-restore
  (when-let [{:keys [dir actors]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url state]}]
        (let [env (fake/env url)]
          (sync! env actors dir "s3://backups/n")
          (swap! state assoc-in [:buckets "backups" "n/entries/../revisions/sha256-x.edn"] (fake/utf-8-bytes "{}"))
          (let [r (sync! env actors "s3://backups/n" (str (temp/temp-dir) "/restored"))]
            (is (:refused r))
            (is (some #(re-find #"not a plain name" (:problem %)) (:problem-records r)))))))))

(deftest a-sync-cut-off-midway-leaves-whole-signed-records-and-the-next-one-finishes
  (when-let [{:keys [dir actors cfg]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url state]}]
        (let [env (fake/env url)]
          ;; layout.edn, then a signature and a record per put: 6 puts
          ;; land the layout file, two records and the signature of a third
          (fake/fail-puts-after state 6)
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #"S3 answered 500"
                                (sync! env actors dir "s3://backups/n")))
          (fake/fail-puts-after state nil)
          (let [ks (set (keys (fake/objects state "backups")))
                recs (filter #(re-find #"\.edn$" %) (remove #{"n/layout.edn"} ks))]
            (is (= 2 (count recs)))
            (testing "every record in the bucket carries its signature"
              (is (every? #(contains? ks (str % ".sig")) recs)))
            (testing "no checkpoint was copied, so a restore of the partial copy shows the backup incomplete"
              (is (not-any? #(str/includes? % "checkpoints/") ks))
              (let [partial (str (temp/temp-dir) "/partial")
                    r (sync! env actors "s3://backups/n" partial)]
                (is (not (:refused r)))
                (is (= [] (:forked r)) "a cut-off copy holds a prefix of each history, no false fork")
                (is (= {:checkpoint nil :copied false} (:checkpoint r)))
                (is (= 2 (count (fp partial))))
                (is (every? some? (map #(nth % 2) (fp partial))) "every restored record is signed"))))
          (let [finished (sync! env actors dir "s3://backups/n")
                restored (str (temp/temp-dir) "/restored")]
            (is (= 4 (reduce + (vals (:added finished)))))
            (is (true? (:copied (:checkpoint finished))))
            (sync! env actors "s3://backups/n" restored)
            (is (= (fp dir) (fp restored)))
            (is (zero? (get-in (verify-report restored actors cfg) [:checkpoint :missing])))))))))

(deftest a-checkpoint-signed-while-the-records-are-synced-is-left-for-the-next-sync
  (when-let [{:keys [dir actors key cfg checkpoint]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url]}]
        (let [env (fake/env url)
              sync-records replica/sync!
              later (atom nil)
              ;; a server on the notebook lands a write and signs a
              ;; checkpoint covering it after the sync listed the records
              backup (with-redefs [replica/sync!
                                   (fn [& args]
                                     (let [r (apply sync-records args)
                                           nb (k/notebook {:dir dir :actors actors :signing :required :checkpoint cfg})]
                                       (try (k/write! nb {:title "during the sync" :labels {"kind" "fact"} :actor "claude" :key key})
                                            (reset! later (.getName (io/file (:file (k/sign-checkpoint! nb)))))
                                            (finally (k/close! nb)))
                                       r))]
                       (sync! env actors dir "s3://backups/n"))
              restored (str (temp/temp-dir) "/restored")]
          (is (not= (.getName (io/file checkpoint)) @later))
          (is (= {:checkpoint (.getName (io/file checkpoint)) :copied true} (:checkpoint backup))
              "the checkpoint copied is the one signed before the records were listed")
          (sync! env actors "s3://backups/n" restored)
          (is (zero? (get-in (verify-report restored actors cfg) [:checkpoint :missing])))
          (testing "the next sync copies the newer checkpoint with the record it covers"
            (is (= {:checkpoint @later :copied true} (:checkpoint (sync! env actors dir "s3://backups/n"))))
            (sync! env actors "s3://backups/n" restored)
            (is (zero? (get-in (verify-report restored actors cfg) [:checkpoint :missing])))))))))

(deftest a-restore-cut-off-before-the-checkpoint-reports-missing-records
  (when-let [{:keys [dir actors cfg]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url]}]
        (let [env (fake/env url)
              restored (str (temp/temp-dir) "/restored")]
          (sync! env actors dir "s3://backups/n")
          ;; the restored copy got the checkpoint but lost a record since:
          ;; store verify must say so rather than pass
          (sync! env actors "s3://backups/n" restored)
          (let [victim (first (filter #(str/ends-with? % ".edn")
                                      (map str (file-seq (io/file restored "links")))))]
            (io/delete-file (str victim ".sig"))
            (io/delete-file victim))
          (let [r (verify-report restored actors cfg)]
            (is (= 1 (get-in r [:checkpoint :missing])))
            (is (= 1 (:kajero/exit (meta r))))))))))

(deftest a-service-without-conditional-writes-is-asked-with-head-first
  (when-let [{:keys [dir actors]} (notebook)]
    (fake/with-s3
      (fake/new-state :conditional? false)
      (fn [{:keys [url]}]
        (let [env (fake/env url)
              restored (str (temp/temp-dir) "/restored")]
          (is (= {:revision 4 :observation 1 :link 1} (:added (sync! env actors dir "s3://backups/n"))))
          (sync! env actors "s3://backups/n" restored)
          (is (= (fp dir) (fp restored))))))))

(deftest server-side-encryption-headers-are-sent-and-signed-on-every-upload
  (when-let [{:keys [dir actors]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url requests]}]
        (sync! (fake/env url {"KAJERO_S3_SSE" "aws:kms" "KAJERO_S3_SSE_KMS_KEY_ID" "kajero-backups"})
               actors dir "s3://backups/n")
        (let [ps (filter #(= "PUT" (:method %)) (requests))]
          (is (seq ps))
          (is (every? #(= "aws:kms" (get-in % [:headers "x-amz-server-side-encryption"])) ps))
          (is (every? #(= "kajero-backups" (get-in % [:headers "x-amz-server-side-encryption-aws-kms-key-id"])) ps))
          (is (every? #(str/includes? (get-in % [:headers "authorization"]) "x-amz-server-side-encryption-aws-kms-key-id") ps)))))))

(deftest no-credential-reaches-a-refusal-or-the-output
  (when-let [{:keys [dir actors]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url]}]
        (let [wrong (str "wrong-" (fake/secret))
              ak (fake/access-key-id)
              run (fn [env]
                    (let [out (java.io.StringWriter.)
                          err (java.io.StringWriter.)
                          e (binding [*out* out *err* err]
                              (try (sync! env actors dir "s3://backups/n") nil
                                   (catch clojure.lang.ExceptionInfo e e)))]
                      [e (str out err (some-> e ex-message) (some-> e ex-data pr-str))]))]
          (testing "a refused signature"
            (let [[e text] (run (fake/env url {"AWS_SECRET_ACCESS_KEY" wrong}))]
              (is (some? e))
              (is (re-find #"403 SignatureDoesNotMatch" (ex-message e)))
              (is (not (str/includes? text wrong)))
              (is (not (str/includes? text ak)))
              (is (not (str/includes? text "Signature=")))))
          (testing "a server that is not there"
            (let [port (with-open [s (java.net.ServerSocket. 0 1 (java.net.InetAddress/getByName "127.0.0.1"))] (.getLocalPort s))
                  [e text] (run (fake/env (str "http://127.0.0.1:" port) {"AWS_SESSION_TOKEN" (str "session-" (random-uuid))}))]
              (is (some? e))
              (is (not (str/includes? text (fake/secret))))
              (is (not (str/includes? text "session-")))
              (is (not (str/includes? text ak))))))))))

(deftest a-bucket-replica-refuses-writes-and-reads-like-a-notebook
  (when-let [{:keys [dir actors]} (notebook)]
    (fake/with-s3
      (fn [{:keys [url]}]
        (let [env (fake/env url)
              _ (sync! env actors dir "s3://backups/n")
              bs (blob-store/open (s3/bucket (s3/config env "s3://backups/n")) {:read-only? true})
              fs (store/files dir {:read-only? true})]
          (is (= (sort (store/entries fs)) (sort (store/entries bs))))
          (is (= (store/inventory fs) (store/inventory bs)))
          (is (zero? (:problems (replica/problem-report (replica/examine bs (verify/verifier actors) {})))))
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #"replica"
                                (store/append! bs :link {:source "a" :target "b"} nil)))
          (testing "a location nothing was written to is no notebook to read from"
            (is (thrown-with-msg? clojure.lang.ExceptionInfo #"no notebook at s3://backups/empty/"
                                  (sync! env actors "s3://backups/empty" (str (temp/temp-dir) "/x"))))))))))

(deftest a-directory-holds-blobs-under-plain-keys-only
  (let [d (blob/directory (str (temp/temp-dir) "/b"))]
    (is (= :written (blob/put-blob! d "a/b.edn" (fake/utf-8-bytes "1") true)))
    (is (= :exists (blob/put-blob! d "a/b.edn" (fake/utf-8-bytes "2") true)))
    (is (= "1" (String. ^bytes (blob/fetch d "a/b.edn") "UTF-8")))
    (is (= ["a/b.edn"] (blob/keys-under d "")))
    (doseq [bad ["../x" "a/../../x" "/abs" "a//b" "."]]
      (is (thrown? clojure.lang.ExceptionInfo (blob/fetch d bad)) bad))))

(deftest a-sync-writes-every-revision-after-the-one-it-builds-on
  (let [item (fn [kind h sq] {:kind kind :hash h :record (cond-> {:entry "e"} sq (assoc :seq sq))})
        order (map :hash (#'replica/wanted [(item :link "l" nil) (item :revision "a" 3) (item :observation "o" nil)
                                            (item :revision "b" 1) (item :revision "c" 2) (item :revision "d" 1)]
                                           {}))]
    (is (= ["b" "d" "c" "a" "o" "l"] order))))

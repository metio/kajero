;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.anchor-test
  "Retained anchors: made from the latest valid checkpoint, kept beside
   every later one, chained by digest, and counted only when every pinned
   witness signed them under kajero-anchor."
  (:require [briko.composite :as composite]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.anchor :as anchor]
            [kajero.checkpoint :as checkpoint]
            [kajero.cli :as cli]
            [kajero.core :as k]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp])
  (:import (java.nio.file Files)
           (java.util Base64)))

(use-fixtures :each temp/each)

(defn- witness!
  "A composite witness key written to a new key file in a temporary
   directory: {:key-file :line :fingerprint :public-key}."
  [nm]
  (let [{:keys [private-key public-key]} (composite/generate-key anchor/scheme)
        f (str (temp/temp-dir) "/" nm ".pem")]
    (composite/write-private-key! anchor/scheme f private-key)
    {:key-file f
     :public-key public-key
     :fingerprint (composite/fingerprint anchor/scheme public-key)
     :line (str nm " " anchor/key-type " " (.encodeToString (Base64/getEncoder) ^bytes public-key))}))

(defn- setup
  "A flat-file notebook whose checkpoints are signed with a key of `kind`,
   :ed25519 by default or :composite; nil without ssh-keygen. :env reads
   the environment the anchor commands see, :pubkey is the pinned line."
  ([] (setup :ed25519))
  ([kind]
   (when-let [{:keys [key actors]} (keys/keypair "claude")]
     (when-let [[ck pub] (if (= :composite kind)
                           ((juxt :key-file :pubkey) (keys/composite-key))
                           (when-let [ck (keys/key-file)] [ck (str/trim (slurp (str ck ".pub")))]))]
       (let [notes (str (temp/temp-dir) "/notes")
             cfg (merge checkpoint/defaults {:dir (str notes ".checkpoints") :key ck :pubkey pub})
             nb (k/notebook {:dir notes :actors actors :checkpoint cfg})
             vars (atom {"KAJERO_DIR" notes "KAJERO_ACTORS" actors "KAJERO_CHECKPOINT_PUBKEY" pub})]
         {:nb nb :key key :actors actors :notes notes :vars vars :env #(get @vars %) :pubkey pub})))))

(defn- write-and-checkpoint!
  [{:keys [nb key]} title]
  (k/write! nb {:title title :labels {"kind" "fact"} :actor "claude" :key key})
  (k/sign-checkpoint! nb))

(defn- run [{:keys [env]} & args] (cli/anchor-command env args))

(defn- witnesses-file!
  [{:keys [vars]} & ws]
  (let [f (str (temp/temp-dir) "/witnesses")]
    (spit f (str/join (map #(str (:line %) "\n") ws)))
    (swap! vars assoc "KAJERO_ANCHOR_WITNESSES" f)
    f))

(defn- exit [r] (:kajero/exit (meta r)))

(deftest an-anchor-signed-by-every-witness-holds
  (when-let [s (setup)]
    (try
      (write-and-checkpoint! s "first")
      (let [w (witness! "witness")
            _ (witnesses-file! s w)
            made (run s "make")
            path (str (:notes s) ".anchors/" (:file made))]
        (is (str/starts-with? (:digest made) "sha256-"))
        (is (nil? (:previous made)))
        (testing "unsigned, it does not hold"
          (let [r (run s "verify")]
            (is (= 1 (exit r)))
            (is (= {(:fingerprint w) :missing} (-> r :anchors first :signatures)))))
        (testing "signed, it holds and its digest is the digest of its bytes"
          (is (= (anchor/sidecar-name (:file made) (:fingerprint w)) (:file (run s "sign" path "--key" (:key-file w)))))
          (let [r (run s "verify")]
            (is (zero? (exit r)))
            (is (= (:digest made) (-> r :anchors first :digest)))
            (is (= (anchor/digest (Files/readAllBytes (.toPath (io/file path)))) (:digest made)))
            (is (= [] (-> r :anchors first :problems))))))
      (finally (k/close! (:nb s))))))

(deftest every-pinned-witness-must-sign
  (when-let [s (setup)]
    (try
      (write-and-checkpoint! s "first")
      (let [a (witness! "a") b (witness! "b")
            _ (witnesses-file! s a b)
            made (run s "make")
            path (str (:notes s) ".anchors/" (:file made))]
        (run s "sign" path "--key" (:key-file a))
        (is (= 1 (exit (run s "verify"))))
        (run s "sign" path "--key" (:key-file b))
        (is (zero? (exit (run s "verify")))))
      (finally (k/close! (:nb s))))))

(deftest a-signature-is-bound-to-the-bytes-the-key-and-the-context
  (when-let [s (setup)]
    (try
      (write-and-checkpoint! s "first")
      (let [w (witness! "witness") other (witness! "other")
            _ (witnesses-file! s w)
            made (run s "make")
            path (str (:notes s) ".anchors/" (:file made))
            side (io/file (str path ".csig." (:fingerprint w)))
            b (Files/readAllBytes (.toPath (io/file path)))]
        (testing "a signature under another context does not verify"
          (let [sk (composite/read-private-key anchor/scheme (:key-file w))]
            (io/copy (composite/sign anchor/scheme sk "tik-anchor" b) side))
          (is (= :bad-signature (-> (run s "verify") :anchors first :signatures (get (:fingerprint w))))))
        (testing "another key's signature under the witness's name does not verify"
          (let [sk (composite/read-private-key anchor/scheme (:key-file other))]
            (io/copy (composite/sign anchor/scheme sk anchor/context b) side))
          (is (= 1 (exit (run s "verify")))))
        (testing "a changed byte breaks the signature"
          (run s "sign" path "--key" (:key-file w))
          (is (zero? (exit (run s "verify"))))
          (spit path (str/replace (slurp path) "\nL " "\nL  ") :encoding "UTF-8")
          (is (= 1 (exit (run s "verify"))))))
      (finally (k/close! (:nb s))))))

(deftest anchors-are-retained-and-chained
  (when-let [s (setup)]
    (try
      (let [w (witness! "witness")
            _ (witnesses-file! s w)
            first-made (do (write-and-checkpoint! s "first") (run s "make"))
            _ (testing "nothing new is not anchored again"
                (is (thrown-with-msg? clojure.lang.ExceptionInfo #"already holds root" (run s "make"))))
            ;; checkpoints are pruned to :keep, anchors never
            _ (dotimes [i 10] (write-and-checkpoint! s (str "more " i)))
            second-made (run s "make")
            dir (str (:notes s) ".anchors/")]
        (is (= (:digest first-made) (:previous second-made)))
        (doseq [m [first-made second-made]] (run s "sign" (str dir (:file m)) "--key" (:key-file w)))
        (let [r (run s "verify")]
          (is (zero? (exit r)))
          (is (= [(:digest first-made) (:digest second-made)] (mapv :digest (:anchors r)))))
        (testing "an anchor removed from the chain breaks its successor"
          (doseq [^java.io.File f (.listFiles (io/file dir)) :when (str/starts-with? (.getName f) (:file first-made))]
            (io/delete-file f))
          (let [r (run s "verify")]
            (is (= 1 (exit r)))
            (is (some #(str/includes? % "predecessor") (-> r :anchors first :problems))))))
      (finally (k/close! (:nb s))))))

(deftest witnesses-that-pin-nothing
  (let [w (witness! "w")]
    (testing "a key named twice pins nothing"
      (let [{:keys [witnesses warnings]} (anchor/parse-witnesses (str (:line w) "\n" (str/replace (:line w) #"^w " "x ")))]
        (is (empty? witnesses))
        (is (= 1 (count warnings)))))
    (testing "a malformed line pins nothing"
      (is (empty? (:witnesses (anchor/parse-witnesses "w ssh-ed25519 AAAA\n")))))
    (testing "a witness key the actors file grants a record signer pins nothing"
      (let [b64 (last (str/split (:line w) #" "))
            {:keys [witnesses warnings]} (anchor/prepare (:line w) (str "claude namespaces=\"kajero\" mldsa87-p384 " b64 "\n"))]
        (is (empty? witnesses))
        (is (= 1 (count warnings)))))
    (testing "a key whose base64 is not its canonical text pins nothing"
      (let [line (str/replace (:line w) #"=+$" "")
            b64 (last (str/split line #" "))]
        (is (not= line (:line w)))
        (is (= 2689 (alength (.decode (java.util.Base64/getDecoder) ^String b64))))
        (let [{:keys [witnesses warnings]} (anchor/parse-witnesses line)]
          (is (empty? witnesses))
          (is (= 1 (count warnings))))))
    (testing "a name may hold a plus sign"
      (is (= ["w+1"] (map :name (:witnesses (anchor/parse-witnesses (str/replace (:line w) #"^w " "w+1 ")))))))
    (testing "a fourth field pins nothing"
      (let [{:keys [witnesses warnings]} (anchor/parse-witnesses (str (:line w) " comment"))]
        (is (empty? witnesses))
        (is (= 1 (count warnings)))))
    (testing "an actors line of other namespaces or separated by tabs still names the key"
      (let [b64 (last (str/split (:line w) #" "))]
        (is (empty? (:witnesses (anchor/prepare (:line w) (str "claude namespaces=\"tik\" mldsa87-p384 " b64 "\n")))))
        (is (empty? (:witnesses (anchor/prepare (:line w) (str "claude\tnamespaces=\"kajero\"\tmldsa87-p384\t" b64 "\n")))))))
    (testing "a commented actors line names no key"
      (let [b64 (last (str/split (:line w) #" "))
            {:keys [witnesses warnings]} (anchor/prepare (:line w) (str "# claude namespaces=\"kajero\" mldsa87-p384 " b64 "\n"))]
        (is (= ["w"] (map :name witnesses)))
        (is (empty? warnings))))
    (testing "no witness pinned, no anchor holds"
      (when-let [s (setup)]
        (try
          (write-and-checkpoint! s "first")
          (run s "make")
          (let [r (run s "verify")]
            (is (= 1 (exit r)))
            (is (some #(= "no witness is pinned" %) (-> r :anchors first :problems))))
          (finally (k/close! (:nb s))))))))

(deftest an-anchor-of-a-composite-checkpoint-holds
  (when-let [s (setup :composite)]
    (try
      (write-and-checkpoint! s "first")
      (let [w (witness! "witness")
            _ (witnesses-file! s w)
            made (run s "make")
            path (str (:notes s) ".anchors/" (:file made))]
        (run s "sign" path "--key" (:key-file w))
        (is (zero? (exit (run s "verify")))))
      (finally (k/close! (:nb s))))))

(deftest a-checkpoint-key-that-is-a-witness-is-refused
  (when-let [s (setup :composite)]
    (try
      (write-and-checkpoint! s "first")
      (let [w (witness! "witness")
            ck {:line (str "server " (:pubkey s))}
            _ (witnesses-file! s w)
            made (run s "make")]
        (run s "sign" (str (:notes s) ".anchors/" (:file made)) "--key" (:key-file w))
        (witnesses-file! s w ck)
        (doseq [command ["make" "verify"]]
          (testing command
            (let [e (try (run s command) nil (catch clojure.lang.ExceptionInfo e e))]
              (is (= :anchor/checkpoint-key-is-witness (:reason (ex-data e))))
              (is (str/includes? (ex-message e) (checkpoint/fingerprint (:pubkey s))))))))
      (finally (k/close! (:nb s))))))

(deftest an-anchor-states-the-composite-verdicts-of-its-checkpoint
  (when-let [s (setup)]
    (try
      (let [writer (keys/composite-key)
            w (witness! "witness")]
        (spit (:actors s) (str (keys/composite-line "claude" writer) "\n") :append true)
        (k/write! (:nb s) {:title "by composite" :labels {"kind" "fact"} :actor "claude" :key (:signer writer)})
        (write-and-checkpoint! s "by SSHSIG")
        (witnesses-file! s w)
        (let [made (run s "make")
              path (str (:notes s) ".anchors/" (:file made))]
          (is (= {"verified:canonical" 1 "verified:mldsa87-p384" 1}
                 (frequencies (map :verdict (:leaves (anchor/read-anchor (Files/readAllBytes (.toPath (io/file path)))))))))
          (run s "sign" path "--key" (:key-file w))
          (is (zero? (exit (run s "verify")))))
        (testing "a writer's composite key pins no witness"
          (let [line (str "w " anchor/key-type " " (.encodeToString (Base64/getEncoder) ^bytes (:public-key writer)))
                {:keys [witnesses warnings]} (anchor/prepare line (keys/composite-line "claude" writer [:observation]))]
            (is (empty? witnesses))
            (is (= 1 (count warnings))))))
      (finally (k/close! (:nb s))))))

(deftest sign-reads-only-the-anchor-and-the-key
  (when-let [s (setup :composite)]
    (try
      (write-and-checkpoint! s "first")
      (let [w (witness! "witness")
            made (run s "make")]
        (swap! (:vars s) assoc "KAJERO_CHECKPOINT_PUBKEY" (str (temp/temp-dir) "/missing"))
        (is (= (:fingerprint w)
               (:fingerprint (run s "sign" (str (:notes s) ".anchors/" (:file made)) "--key" (:key-file w))))))
      (finally (k/close! (:nb s))))))

(deftest make-needs-a-pinned-checkpoint-key
  (when-let [s (setup)]
    (try
      (swap! (:vars s) dissoc "KAJERO_CHECKPOINT_PUBKEY")
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"KAJERO_CHECKPOINT_PUBKEY" (run s "make")))
      (finally (k/close! (:nb s))))))

(deftest sign-refuses-an-invalid-anchor
  (let [w (witness! "w")
        f (str (temp/temp-dir) "/x.anchor")]
    (spit f "{:format 1}\n")
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"not valid" (anchor/sign! f (:key-file w))))
    (is (not (.exists (io/file (str f ".csig." (:fingerprint w))))))))

(deftest an-anchor-or-signature-that-can-not-be-read-is-reported
  (when-let [s (setup)]
    (try
      (let [w (witness! "witness")
            _ (witnesses-file! s w)
            dir (str (:notes s) ".anchors/")
            made (vec (for [t ["first" "second" "third"]]
                        (do (write-and-checkpoint! s t)
                            (let [m (run s "make")]
                              (run s "sign" (str dir (:file m)) "--key" (:key-file w))
                              m))))
            problems #(mapv :problems (:anchors (run s "verify")))
            unreadable! (fn [f] (Files/setPosixFilePermissions (.toPath (io/file f)) #{}))]
        (is (= [[] [] []] (problems)))
        (is (= #{:file :digest :root :at :anchored :previous :signatures :problems}
               (set (keys (first (:anchors (run s "verify")))))))
        ;; root reads every file, whatever its mode
        (when-not (= "root" (System/getProperty "user.name"))
          (unreadable! (str dir (anchor/sidecar-name (:file (made 2)) (:fingerprint w))))
          (is (= :bad-signature (-> (run s "verify") :anchors last :signatures (get (:fingerprint w)))))
          (unreadable! (str dir (:file (made 1))))
          (let [[a b c] (problems)]
            (is (= [] a))
            (is (= 1 (count b)))
            (is (str/starts-with? (first b) "unreadable: "))
            (is (some #(str/includes? % "predecessor") c)))
          (is (not (contains? (second (:anchors (run s "verify"))) :digest)))))
      (finally (k/close! (:nb s))))))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.signature-test
  "The signature slot has one reading: an SSHSIG armor alone, or a type
   line and one raw composite. Its bytes and the lines of composite keys
   are held to literals."
  (:require [briko.composite :as composite]
            [briko.composite.signers :as signers]
            [briko.digest :as digest]
            [clojure.java.shell :as sh]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.record :as record]
            [kajero.signature :as signature]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp])
  (:import (java.nio.charset StandardCharsets)
           (java.nio.file Files)
           (java.nio.file.attribute PosixFilePermissions)))

(use-fixtures :each temp/each)

(defn- latin ^bytes [^String s] (.getBytes s StandardCharsets/ISO_8859_1))
(defn- text ^String [^bytes b] (String. b StandardCharsets/ISO_8859_1))
(defn- joined ^bytes [& parts] (latin (str/join (map #(if (string? %) % (text %)) parts))))

(def ^:private fingerprint (str/join (repeat 32 "a9")))

(defn- raw
  "`n` bytes in the place of a raw composite signature."
  ^bytes [n]
  (byte-array (map #(unchecked-byte (mod % 251)) (range n))))

(def ^:private armor
  "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n")

(deftest a-composite-slot-reads-back-as-it-was-made
  (doseq [n [4635 4700 4731]]
    (let [b (signature/slot fingerprint (raw n))
          parsed (signature/parse b)]
      (is (= (+ 78 n) (alength b)))
      (is (= {:type :mldsa87-p384 :fingerprint fingerprint} (dissoc parsed :signature)))
      (is (= (seq (raw n)) (seq (:signature parsed)))))))

(deftest a-composite-slot-has-one-text
  (let [sig (raw 4700)]
    (doseq [[why b] {"type in upper case" (joined "MLDSA87-P384 " fingerprint "\n" sig)
                     "fingerprint in upper case" (joined "mldsa87-p384 " (str/upper-case fingerprint) "\n" sig)
                     "CRLF" (joined "mldsa87-p384 " fingerprint "\r\n" sig)
                     "two spaces" (joined "mldsa87-p384  " fingerprint "\n" sig)
                     "a leading newline" (joined "\nmldsa87-p384 " fingerprint "\n" sig)
                     "a short fingerprint" (joined "mldsa87-p384 " (subs fingerprint 1) "\n" sig)
                     "a long fingerprint" (joined "mldsa87-p384 " fingerprint "a\n" sig)
                     "an unknown type" (joined "mldsa87-ed448 " fingerprint "\n" sig)
                     "no newline" (joined "mldsa87-p384 " fingerprint)
                     "no signature" (joined "mldsa87-p384 " fingerprint "\n")
                     "a truncated signature" (joined "mldsa87-p384 " fingerprint "\n" (raw 4634))
                     "an oversized signature" (joined "mldsa87-p384 " fingerprint "\n" (raw 4732))
                     "nothing" (byte-array 0)
                     "text" (latin "not a signature")}]
      (is (nil? (signature/parse b)) why))))

(deftest an-sshsig-slot-holds-one-armor-and-nothing-else
  (doseq [[why b] {"as ssh-keygen writes it" armor
                   "without the last newline" (str/trimr armor)
                   "with CRLF" (str/replace armor "\n" "\r\n")
                   "with blank lines after it" (str armor "\n \n")}]
    (is (= {:type :sshsig} (signature/parse (latin b))) why))
  (let [slot (signature/slot fingerprint (raw 4700))]
    (doseq [[why b] {"text before it" (joined "x\n" armor)
                     "a newline before it" (joined "\n" armor)
                     "text after it" (joined armor "x\n")
                     "text on the END line" (joined (str/trimr armor) " x\n")
                     "a second armor" (joined armor armor)
                     "a BEGIN line inside" (joined "-----BEGIN SSH SIGNATURE-----\n" armor)
                     "a BEGIN marker briko would take" (joined "-----BEGIN SSH SIGNATURE-----\n-----BEGIN SSH SIGNATURE x\nU1NI\n-----END SSH SIGNATURE-----\n")
                     "no END line" (joined "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n")
                     "a composite after it" (joined armor slot)
                     "a composite before it" (joined slot armor)
                     "a type line before it" (joined "mldsa87-p384 " fingerprint "\n" armor)}]
      (is (nil? (signature/parse b)) why))))

(deftest what-ssh-keygen-writes-is-an-sshsig-slot
  (when-let [key (keys/key-file)]
    (is (= {:type :sshsig} (signature/parse (record/sign key {:entry "e"}))))))

;; ----------------------------------------------------------- golden bytes

(def ^:private golden-key
  "A fixed public key that verifies nothing: byte i is i mod 251, except
   the 0x04 that marks the uncompressed P-384 point. tik holds the same key
   to the same fingerprint and public key line."
  (doto (byte-array (map #(unchecked-byte (mod % 251)) (range 2689)))
    (aset-byte 2592 (byte 4))))

(deftest the-bytes-of-a-composite-key-and-its-slot-are-golden
  (let [fpr "f6d305e5af2e962d273c99fe9c0c002ac600d0e9d721ba9f681674683a854315"]
    (is (= fpr (signers/fingerprint golden-key) (digest/sha256-hex golden-key)))
    (is (= "3e135ae2cadffc6554cbe665462e48d05acb68d6c1bf7be4422f58409dfcf734"
           (digest/sha256-hex (signers/public-key-line golden-key))))
    (is (= "mldsa87-p384 f6d305e5af2e962d273c99fe9c0c002ac600d0e9d721ba9f681674683a854315\n"
           (subs (text (signature/slot fpr (raw 4700))) 0 78)))
    (testing "an actors line for every kind of record"
      (let [line (keys/composite-line "claude" {:public-key golden-key})]
        (is (str/starts-with? line (str "claude namespaces=\"kajero-link,kajero-observation,kajero-page,kajero-revision\""
                                        " mldsa87-p384 AAECAwQF")))
        (is (= "0d57e526b30096b76eeceaa00b800ef734d58a61f815d491a3d91f98ff20f8d6" (digest/sha256-hex line)))
        (is (= fpr (:fingerprint (signature/grant (signature/read-grants line) :page "claude" fpr))))))))

(deftest the-contexts-are-golden-and-apart
  (is (= {:revision "kajero-revision" :observation "kajero-observation" :link "kajero-link" :page "kajero-page"}
         signature/contexts))
  (is (empty? (set/intersection signature/reserved-contexts (set (vals signature/contexts)))))
  (doseq [context (conj signature/reserved-contexts "kajero" "tik-event" "kajero-*")]
    (let [line (str "claude namespaces=\"" context "\" " (signers/public-key-line golden-key))
          {:keys [errors] :as grants} (signature/read-grants line)]
      (is (empty? (:signers grants)) context)
      (is (= [1] (map :line errors)) context))))

;; --------------------------------------------------------------- key files

(defn- ssh-keygen-key!
  "A key ssh-keygen makes with `args`; its path."
  [& args]
  (let [f (str (temp/temp-dir) "/id")
        {:keys [exit err]} (apply sh/sh "ssh-keygen" "-q" "-N" "" "-C" "" "-f" f args)]
    (is (zero? exit) err)
    f))

(deftest only-a-composite-private-key-is-a-composite-key-file
  (let [{:keys [key-file]} (keys/composite-key)]
    (is (true? (signature/composite-key-file? key-file)))
    (testing "whatever its permissions, so a loose one is refused by name and not handed to ssh-keygen"
      (Files/setPosixFilePermissions (.toPath (java.io.File. ^String key-file)) (PosixFilePermissions/fromString "rw-r--r--"))
      (is (true? (signature/composite-key-file? key-file)))
      (is (= ::composite/not-private
             (try (signature/composite-signer key-file) nil (catch clojure.lang.ExceptionInfo e (:type (ex-data e)))))))
    (testing "a file over the bound is none"
      (spit key-file (str/join (repeat 65536 "\n")) :append true)
      (is (false? (signature/composite-key-file? key-file)))))
  (doseq [path [nil "" (str (temp/temp-dir) "/missing") (temp/temp-dir)]]
    (is (false? (signature/composite-key-file? path)) (pr-str path)))
  (when (keys/key-file)
    (is (false? (signature/composite-key-file? (ssh-keygen-key! "-t" "ed25519"))))
    (is (false? (signature/composite-key-file? (ssh-keygen-key! "-t" "rsa" "-b" "2048" "-m" "PKCS8")))
        "an RSA key in PKCS#8 has the same first line")))

(deftest a-server-refuses-a-composite-key-by-the-variable-that-names-it
  (let [{:keys [key-file]} (keys/composite-key)]
    (doseq [variable ["KAJERO_KEY" "KAJERO_MCP_KEY"]]
      (let [e (try (signature/refuse-server-keys! {variable key-file}) nil (catch clojure.lang.ExceptionInfo e e))]
        (is (= :kajero/composite-key-file (:reason (ex-data e))))
        (is (str/starts-with? (ex-message e) (str variable " names a composite key file")))))
    (is (nil? (signature/refuse-server-keys! {})))))

(deftest a-signer-prints-nothing-of-its-key
  (let [{:keys [signer key-file]} (keys/composite-key)
        body (second (str/split-lines (slurp key-file)))]
    (is (not (str/includes? (pr-str {:key signer}) body)))))

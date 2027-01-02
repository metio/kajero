;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.test-keys
  "Signing keys and actors files for the tests."
  (:require [briko.composite :as composite]
            [briko.composite.signers :as signers]
            [briko.ssh-sign :as ssh-sign]
            [clojure.string :as str]
            [kajero.record :as record]
            [kajero.signature :as signature]
            [kajero.test-temp :as temp]))

(defn key-file
  "A fresh ed25519 private key file, or nil without ssh-keygen."
  []
  (when (ssh-sign/ssh-keygen-available?)
    (:key-file (ssh-sign/generate-key! (temp/temp-dir)))))

(defn actors-line
  "The actors file line that gives the key in `key` to `actor` for kajero."
  [actor key]
  (str actor " namespaces=\"kajero\" " (str/trim (slurp (str key ".pub")))))

(defn write-actors!
  "Writes the actors file at `path` giving each key to its actor, from
   `grants` [[actor key] ...]; returns the path."
  [path grants]
  (spit path (str (str/join "\n" (map #(apply actors-line %) grants)) "\n"))
  path)

(defn keypair
  "A fresh key and an actors file giving it to `actor`, or nil without
   ssh-keygen."
  [actor]
  (when-let [k (key-file)]
    {:key k :actors (write-actors! (str (temp/temp-dir) "/actors") [[actor k]])}))

(defn composite-key
  "A fresh composite key in a new owner-only file: {:key-file :public-key
   :pubkey :fingerprint :signer}, :pubkey its public key line and :signer
   as kajero.signature/composite-signer makes it."
  []
  (let [{:keys [private-key public-key]} (composite/generate-key signature/scheme)
        f (str (temp/temp-dir) "/composite.pem")]
    (composite/write-private-key! signature/scheme f private-key)
    {:key-file f
     :public-key public-key
     :pubkey (signers/public-key-line public-key)
     :fingerprint (signers/fingerprint public-key)
     :signer (signature/composite-signer f)}))

(defn composite-line
  "The actors file line that gives the composite key `k` to `actor` for
   records of `kinds`, by default every kind."
  ([actor k] (composite-line actor k (keys signature/contexts)))
  ([actor k kinds]
   (signers/signers-line actor (map signature/contexts kinds) (:public-key k) (vals signature/contexts))))

(defn write-lines!
  "Writes `lines` as the actors file at `path`; returns the path."
  [path & lines]
  (spit path (str (str/join "\n" lines) "\n"))
  path)

(defn composite-signed
  "`rec` of `kind` with the slot of a composite signature by `k`."
  [k kind rec]
  (assoc rec :sig ((:signer k) kind (record/->bytes rec))))

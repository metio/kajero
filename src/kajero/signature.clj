;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.signature
  "The signature slot of a record: which bytes it may hold, and the
   composite signatures among them.

   A record has one signature, kept in one slot: the .sig file of a
   flat-file notebook, the sig column of a SQLite one, the <key>.sig object
   of a bucket. The slot holds one of two things:

   - an SSHSIG as ssh-keygen -Y sign writes it, one armor with nothing
     before it and only whitespace after it;
   - a composite signature: the ASCII line
     `mldsa87-p384 <64 lowercase hex digits>`, a newline, and the raw
     RFC 10073 id-MLDSA87-ECDSA-P384-SHA512 signature. The digits are the
     SHA-256 of the signer's raw public key.

   Any other bytes are no signature, so a slot has one reading and two
   signatures can not be joined in it. The fingerprint only says which key
   to look for; the key itself comes from the actors file, on a line

     <actor> namespaces=\"kajero-revision,...\" mldsa87-p384 <base64>

   read by briko.composite.signers. A composite is made under the context
   string of the record's kind (`contexts`), so a line may admit an actor
   to some kinds only, and a signature moved to a record of another kind
   does not verify. It covers the record's canonical bytes.

   Neither the slot's format nor a context can change once a record
   carries a composite: docs/decisions/0009 holds the reasons."
  (:require [briko.composite :as composite]
            ;; required by name so a native image holds the ML-DSA half,
            ;; which briko.composite resolves at run time
            [briko.composite.bc]
            [briko.composite.signers :as signers]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:import (java.io File)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files)
           (java.util Arrays)))

(set! *warn-on-reflection* true)

(def scheme
  "The composite a record is signed with."
  signers/scheme)

(def key-type
  "The type that names `scheme` in a slot's first line and on a line of the
   actors file."
  signers/key-type)

(def contexts
  "The context string a composite signature of each kind of record is made
   under."
  {:revision "kajero-revision"
   :observation "kajero-observation"
   :link "kajero-link"
   :page "kajero-page"})

(def reserved-contexts
  "Context strings of kajero that sign something other than a record:
   checkpoints, anchors, key bindings and requests. No line of the actors
   file grants one, so a line naming one grants nothing."
  #{"kajero-checkpoint" "kajero-anchor" "kajero-binding" "kajero-request"})

;; ---------------------------------------------------------------- the slot

(def ^:private type-line-bytes
  "The length of a composite slot's first line with its newline."
  (+ (count key-type) 1 64 1))

(def ^:private armor-begin "-----BEGIN SSH SIGNATURE-----")

(def ^:private armor-end "-----END SSH SIGNATURE-----")

(defn- armor?
  "Whether `s` is one SSHSIG armor: it begins with the BEGIN line, holds
   no second one, and has only whitespace after the first END line. The
   markers inside are looked for without their last dashes, as
   briko.sshsig finds them, so no text it would take for one slips by."
  [^String s]
  (boolean
   (and (or (str/starts-with? s (str armor-begin "\n")) (str/starts-with? s (str armor-begin "\r\n")))
        (neg? (.indexOf s "-----BEGIN SSH SIGNATURE" 1))
        (let [end (.indexOf s "\n-----END SSH SIGNATURE")]
          (and (nat-int? end)
               (let [tail (subs s (inc end))]
                 (and (str/starts-with? tail armor-end)
                      (str/blank? (subs tail (count armor-end))))))))))

(defn parse
  "What the slot bytes `b` hold: {:type :sshsig}, {:type :mldsa87-p384
   :fingerprint hex :signature bytes}, or nil when they are no signature.
   A slot that begins like a composite is never read as an SSHSIG."
  [^bytes b]
  (let [head (String. b 0 (min (alength b) (long type-line-bytes)) StandardCharsets/ISO_8859_1)
        [_ fingerprint] (re-matches #"mldsa87-p384 ([0-9a-f]{64})\n" head)
        size (- (alength b) (long type-line-bytes))
        [smallest largest] (:signature-bytes scheme)]
    (cond
      fingerprint (when (<= (long smallest) size (long largest))
                    {:type :mldsa87-p384
                     :fingerprint fingerprint
                     :signature (Arrays/copyOfRange b (int type-line-bytes) (alength b))})
      (armor? (String. b StandardCharsets/ISO_8859_1)) {:type :sshsig})))

(defn slot
  "The slot bytes of the raw composite `signature` by the key whose
   fingerprint is `fingerprint`."
  ^bytes [fingerprint ^bytes signature]
  (let [line (.getBytes (str key-type " " fingerprint "\n") StandardCharsets/US_ASCII)
        out (Arrays/copyOf line (+ (alength line) (alength signature)))]
    (System/arraycopy signature 0 out (alength line) (alength signature))
    out))

;; --------------------------------------------------------- the actors file

(defn read-grants
  "The composite grants of the actors file text `text`, as
   briko.composite.signers/read-signers reads them under `contexts`:
   {:signers [...] :errors [{:line :error :reason} ...]}."
  [text]
  (signers/read-signers text (vals contexts)))

(defn grant
  "The grant of `grants` that gives the key with fingerprint `fingerprint`
   to `actor` for records of `kind`, or nil."
  [grants kind actor fingerprint]
  (some #(when (= fingerprint (:fingerprint %)) %)
        (signers/signers-for grants actor (contexts kind))))

(defn check
  "Whether the composite `parsed` - see parse - is a signature over
   `message`, the canonical bytes of a record of `kind`, by the
   :public-key of `granted`. The grant is a value, so the key may come
   from somewhere other than the actors file. Throws when the ML-DSA
   backend fails, which says nothing about the signature."
  [granted kind ^bytes message parsed]
  (composite/verify scheme (:public-key granted) (contexts kind) message (:signature parsed)))

;; --------------------------------------------------------------- key files

(def ^:private max-key-file-bytes
  "The largest file read as a key: what briko.composite reads at most."
  65536)

(defn composite-key-file?
  "Whether the file at `path` holds a composite private key, whatever its
   permissions. The whole key is parsed, because an RSA key in PKCS#8 has
   the same first line and ssh-keygen signs with it."
  [path]
  (let [^File f (when-not (str/blank? (str path)) (io/file (str path)))]
    (boolean
     (when (and f (.isFile f) (<= (.length f) (long max-key-file-bytes)))
       (try
         (let [^bytes sk (composite/pem->private-key scheme (String. (Files/readAllBytes (.toPath f))
                                                                     StandardCharsets/UTF_8))]
           (Arrays/fill sk (byte 0))
           true)
         (catch Exception _ false))))))

(defn refuse-composite-key!
  "Refuses the key file at `path`, which `what` names, when it holds a
   composite key: only the command line signs with one."
  [path what]
  (when (composite-key-file? path)
    (throw (ex-info (str what " names a composite key file, " path "; this signs with an OpenSSH key, and only the"
                         " writing commands of the command line sign with a composite one")
                    {:reason :kajero/composite-key-file :key (str path)}))))

(defn refuse-server-keys!
  "Refuses the environment `env` (a function of a variable's name) of a
   server's notebook when a key it signs with is a composite one."
  [env]
  (doseq [variable ["KAJERO_KEY" "KAJERO_MCP_KEY"]]
    (refuse-composite-key! (env variable) variable)))

(defn composite-signer
  "A function of a record's kind and its canonical bytes that returns the
   slot bytes of a composite signature by the private key in the file at
   `path`, which only its owner may read. The key is held in the function
   alone, which prints as an opaque object."
  [path]
  (let [sk (composite/read-private-key scheme path)
        fingerprint (composite/fingerprint scheme (composite/public-key scheme sk))]
    (fn [kind ^bytes message]
      (slot fingerprint (composite/sign scheme sk (contexts kind) message)))))

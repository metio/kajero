;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.tls
  "TLS of the server's own, from a PEM certificate chain and a PEM PKCS#8
   private key, with the JDK's JSSE: TLS 1.3 and 1.2 only.

   The key file must belong to this user and be readable by nobody else.
   A key in the older PKCS#1 (`BEGIN RSA PRIVATE KEY`) or SEC1 (`BEGIN EC
   PRIVATE KEY`) form is refused with the command that converts it.
   Certificates are read once at the start, so a renewed certificate takes
   effect when the server restarts."
  (:require [briko.fs :as bfs]
            [clojure.string :as str])
  (:import (com.sun.net.httpserver HttpsConfigurator HttpsParameters)
           (java.io ByteArrayInputStream)
           (java.security KeyFactory KeyStore PrivateKey)
           (java.security.cert Certificate CertificateFactory)
           (java.security.spec PKCS8EncodedKeySpec)
           (java.util Base64)
           (javax.net.ssl KeyManagerFactory SSLContext)))

(set! *warn-on-reflection* true)

(def protocols
  "The TLS versions the server speaks."
  ["TLSv1.3" "TLSv1.2"])

(def named-groups
  "The key exchange groups the server accepts, hybrid ML-KEM ones first. A
   client picks among them: the JDK takes the first key share of the client
   it supports, whatever the order here. The classical groups serve clients
   without a hybrid, and secp521r1 is also what lets a certificate on that
   curve work with TLS 1.2. A JDK before 25.0.5 has no ML-KEM group and
   drops the two hybrid names without an error."
  ["SecP384r1MLKEM1024" "X25519MLKEM768" "x25519" "secp384r1" "secp256r1" "secp521r1"])

(defn- refuse!
  [message]
  (throw (ex-info message {:reason :kajero/bad-tls-config})))

(defn- read-key-file
  [path]
  (when-let [problem (bfs/ownership-problem path {:type :file})]
    (refuse! (str "TLS key " path " cannot be trusted: " (name problem))))
  (let [perms (bfs/permissions path)]
    (when (and perms (not (str/ends-with? perms "------")))
      (refuse! (str "TLS key " path " is " perms "; it must be accessible to its owner only"))))
  (slurp (str path) :encoding "US-ASCII"))

(defn private-key
  "The private key of the PEM text `pem`, which must be PKCS#8; RSA, EC
   and Ed25519 keys are read."
  ^PrivateKey [pem]
  (when (re-find #"-----BEGIN (RSA|EC|ENCRYPTED) PRIVATE KEY-----" pem)
    (refuse! (str "the TLS key must be an unencrypted PKCS#8 key (BEGIN PRIVATE KEY); "
                  "convert it with: openssl pkcs8 -topk8 -nocrypt -in key.pem -out key.pk8.pem")))
  (let [[_ body] (or (re-find #"(?s)-----BEGIN PRIVATE KEY-----(.*?)-----END PRIVATE KEY-----" pem)
                     (refuse! "the TLS key file holds no BEGIN PRIVATE KEY block"))
        der (try (.decode (Base64/getMimeDecoder) ^String body)
                 (catch IllegalArgumentException _ (refuse! "the TLS key is not valid base64")))
        spec (PKCS8EncodedKeySpec. der)]
    (or (some (fn [alg] (try (.generatePrivate (KeyFactory/getInstance ^String alg) spec)
                             (catch Exception _ nil)))
              ["RSA" "EC" "Ed25519"])
        (refuse! "the TLS key is neither an RSA, an EC nor an Ed25519 key"))))

(defn certificates
  "The certificate chain of the PEM text `pem`, leaf first."
  [^String pem]
  (let [certs (try (vec (.generateCertificates (CertificateFactory/getInstance "X.509")
                                               (ByteArrayInputStream. (.getBytes pem "US-ASCII"))))
                   (catch Exception _ (refuse! "the TLS certificate file holds no readable PEM certificates")))]
    (when (empty? certs) (refuse! "the TLS certificate file holds no certificate"))
    certs))

(defn ssl-context
  "The SSLContext of the certificate chain at `cert-path` and the key at
   `key-path`."
  ^SSLContext [cert-path key-path]
  (let [k (private-key (read-key-file key-path))
        chain (certificates (slurp (str cert-path) :encoding "US-ASCII"))
        password (char-array 0)
        ks (doto (KeyStore/getInstance "PKCS12") (.load nil nil))
        _ (.setKeyEntry ks "kajero" k password ^"[Ljava.security.cert.Certificate;" (into-array Certificate chain))
        kmf (doto (KeyManagerFactory/getInstance (KeyManagerFactory/getDefaultAlgorithm)) (.init ks password))]
    (doto (SSLContext/getInstance "TLS") (.init (.getKeyManagers kmf) nil nil))))

(defn configurator
  "The HttpsConfigurator of `ctx` that speaks `protocols` only and accepts
   `named-groups` only; the client's key share decides which group a
   connection uses."
  ^HttpsConfigurator [^SSLContext ctx]
  (proxy [HttpsConfigurator] [ctx]
    (configure [^HttpsParameters params]
      (let [p (.getDefaultSSLParameters ctx)]
        (.setProtocols p ^"[Ljava.lang.String;" (into-array String protocols))
        (.setNamedGroups p ^"[Ljava.lang.String;" (into-array String named-groups))
        (.setSSLParameters params p)))))

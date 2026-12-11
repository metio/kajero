;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.record
  "The canonical bytes of a record, its content hash and its signature.

   A record is a map of plain data. Its canonical form prints every map with
   sorted keys, so the same record always gives the same bytes, the same
   hash and a signature that verifies wherever the bytes are read; and the
   order keeps every key apart, so two different records never give the
   same bytes. A record holding two keys that print alike, which only
   ##NaN can do, has no canonical form and is refused. The
   text is printed by kajero.print under fixed print settings, so the
   bytes do not depend on the thread or process that prints them."
  (:require [briko.digest :as digest]
            [briko.ssh-sign :as sign]
            [clojure.string :as str]
            [kajero.print :as kp])
  (:import (java.nio.charset StandardCharsets)))

(def signature-namespace
  "The ssh-keygen -Y namespace of kajero signatures, so a kajero signature
   can never pass as a tik event signature and the reverse."
  "kajero")

(defn- kind
  "The group a value sorts in before its own order applies: nil first,
   then every number, then each kind of collection and each other class by
   name. Collections group by kind rather than class, so a key sorts the
   same whether it was read as an array map or built as a hash map."
  ^String [x]
  (cond
    (nil? x) "0"
    (number? x) "1"
    (map? x) "map"
    (set? x) "set"
    (vector? x) "vector"
    (sequential? x) "seq"
    :else (.getName (class x))))

(defn- infinite-or-nan?
  [x]
  (or (and (instance? Double x) (or (Double/isNaN x) (Double/isInfinite x)))
      (and (instance? Float x) (or (Float/isNaN x) (Float/isInfinite x)))))

(defn- number-tier
  "Where a number lies on the line: -Infinity, finite, +Infinity, NaN."
  ^long [x]
  (cond
    (not (infinite-or-nan? x)) 1
    (Double/isNaN (double x)) 3
    (pos? (double x)) 2
    :else 0))

(defn- number-order
  "Numbers by exact value, then by class and printed form. compare ranks
   1, 1.0 and 1M as equal and ##NaN as equal to every number; this order
   keeps each of them apart and ranks NaN above +Infinity, so it is total.
   It agrees with compare wherever compare answers non-zero, because
   rounding to a double never reverses the order of two values."
  [a b]
  (let [ta (number-tier a) tb (number-tier b)
        c (cond
            (not= ta tb) (compare ta tb)
            (= 1 ta) (compare (rationalize a) (rationalize b))
            :else 0)]
    (if (zero? c)
      (let [c (compare (.getName (class a)) (.getName (class b)))]
        (if (zero? c) (compare (str a) (str b)) c))
      c)))

(declare canonical canonical-order)

(defn- seq-order
  "Sequences by length, then element by element, as vectors compare."
  [a b]
  (let [c (compare (count a) (count b))]
    (if (zero? c)
      (or (some #(when-not (zero? %) %) (map canonical-order a b)) 0)
      c)))

(defn- canonical-order
  "The total order canonical sorts map keys and set members by. It agrees
   with compare wherever compare orders two values, so a record that
   sorted under compare keeps its bytes; and it orders the values compare
   ranks as equal although they differ, and values of kinds compare can
   not mix, so no two keys collapse into one and sorting never throws."
  [a b]
  (if (and (identical? (class a) (class b)) (or (keyword? a) (string? a)))
    (compare a b)
    (let [ka (kind a) kb (kind b)]
      (if (not= ka kb)
        (compare ka kb)
        (case ka
          "0" 0
          "1" (number-order a b)
          ("vector" "seq") (seq-order a b)
          ("map" "set") (compare (kp/edn-str (canonical a)) (kp/edn-str (canonical b)))
          (if (instance? Comparable a)
            (compare a b)
            (compare (kp/edn-str a) (kp/edn-str b))))))))

(defn- sorted-or-refuse
  "`sorted`, the sorted form of `x`, when it kept every entry of `x`."
  [x sorted]
  (when (< (count sorted) (count x))
    (throw (ex-info "the record has two map keys or set members that print alike, so it has no canonical form"
                    {:type ::no-canonical-form})))
  sorted)

(defn- canonical
  [x]
  (cond
    (map? x) (sorted-or-refuse x (into (sorted-map-by canonical-order) (update-vals x canonical)))
    (set? x) (sorted-or-refuse x (into (sorted-set-by canonical-order) (map canonical x)))
    (sequential? x) (mapv canonical x)
    :else x))

(defn- render
  ^bytes [settings record]
  (.getBytes ^String (kp/edn-str settings (canonical (dissoc record :sig))) StandardCharsets/UTF_8))

(defn ->bytes
  "The canonical bytes of the record: what its hash covers and what a new
   signature signs."
  ^bytes [record]
  (render kp/settings record))

(defn legacy-bytes
  "The bytes the record printed as on a thread with *print-namespace-maps*
   true, as the CLI and the stdio MCP server signed them before the print
   settings were fixed; nil when they equal the canonical bytes, which is
   every record without a map whose keys share one namespace. `canonical`
   is the record's canonical bytes when the caller has them already."
  (^bytes [record] (legacy-bytes record (->bytes record)))
  (^bytes [record ^bytes canonical]
   (let [legacy (render (assoc kp/settings :namespace-maps true) record)]
     (when-not (java.util.Arrays/equals legacy canonical)
       legacy))))

(defn sha256
  "The sha256 of `b`, as `sha256-<hex>`."
  [^bytes b]
  (str "sha256-" (digest/sha256-hex b)))

(defn bytes+hash
  "[canonical bytes, hash] of the record, rendering it once."
  [record]
  (let [b (->bytes record)]
    [b (sha256 b)]))

(defn hash-of
  "The sha256 of the record's canonical bytes, as `sha256-<hex>`."
  [record]
  (sha256 (->bytes record)))

(defn sign
  "The detached signature of the record by the key in `key-file`."
  ^bytes [key-file record]
  (sign/sign-bytes key-file (->bytes record) signature-namespace))

(defn principal?
  "Whether `actor` can name the signer of a record: a non-blank string. A
   record without one verifies as nobody, never as whoever the actors file
   happens to grant the key to."
  [actor]
  (and (string? actor) (not (str/blank? actor))))

(defn verified?
  "Whether `sig` is the record's actor's signature over the record, per the
   allowed-signers file `actors`."
  [actors record ^bytes sig]
  (boolean (and actors sig (principal? (:actor record))
                (true? (sign/verify-bytes (str actors) (->bytes record) sig (:actor record)
                                          signature-namespace)))))

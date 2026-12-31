;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.cutover
  "Which verified records of a retired signing key were not in the store
   when the key was retired.

   A record verifies at the time it names (kajero.verify), and whoever
   signs a record chooses that time. A key that ends with valid-before
   therefore still signs records dated inside its window for anybody who
   kept a copy of it. What such a forger can not do is put the record into
   a retained anchor (kajero.anchor) made before the forgery, so the first
   anchor made after the key ended, its cutover anchor, tells the records
   that were there from those that came later.

   The cutover anchor of a record is the first anchor, oldest first, whose
   checkpoint was signed later than the record's time and at a time when
   the actors file no longer grants the key. It is known only when it and
   every anchor before it have no problem: a later anchor may already hold
   the forgery, so an anchor deleted, unsigned or damaged must never let a
   later one take its place.

   A record that its cutover anchor does not hold is a suspicion and no
   verdict. One written on another copy before the key ended and synced
   after the cutover reads the same as a forgery. A forgery that was in the
   store when the cutover anchor's checkpoint was signed is not found."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.anchor :as anchor]
            [kajero.verify :as verify])
  (:import (java.io File IOException)
           (java.time Instant)))

(set! *warn-on-reflection* true)

(defn- timed
  "The anchor with the time of its checkpoint under :time, and a problem
   when it has no other and that time can not be read."
  [a]
  (let [t (verify/record-time a)]
    (cond-> (assoc a :time t)
      (and (nil? t) (empty? (:problems a))) (assoc :problems ["its checkpoint names no time"]))))

(defn read-anchors
  "The anchors of the anchor settings `settings` (kajero.anchor/settings),
   oldest first, judged against its witnesses: {:anchors [...]}, or
   {:reason why} when the witnesses can not be told. A line of the
   witnesses file that pins nothing is such a reason, since it lowers the
   number of signatures an anchor needs."
  [{:keys [dir witnesses-file]} actors-text]
  (if (nil? witnesses-file)
    {:reason "KAJERO_ANCHOR_WITNESSES names no witnesses file"}
    (let [text (try (slurp witnesses-file) (catch IOException _ nil))
          {:keys [witnesses warnings]} (when text (anchor/prepare text actors-text))]
      (cond
        (nil? text) {:reason (str "the witnesses file " witnesses-file " can not be read")}
        (seq warnings) {:reason (str "the witnesses file has a line that pins nothing: " (first warnings))}
        (empty? witnesses) {:reason "the witnesses file pins no witness"}
        :else {:anchors (mapv timed (anchor/judged-dir dir witnesses))}))))

(defn state-key
  "What changes whenever `read-anchors` may answer differently: the status
   of every anchor and signature in the directory, that of the witnesses
   file, and the digest of the actors file."
  [{:keys [dir witnesses-file]} actors-digest]
  (let [status (fn [^File f] (try (verify/file-status (.toPath f)) (catch IOException _ :unreadable)))]
    [(when dir
       (into (sorted-map)
             (for [^File f (.listFiles (io/file dir))
                   :when (str/includes? (.getName f) ".anchor")]
               [(.getName f) (status f)])))
     (some-> witnesses-file io/file status)
     actors-digest]))

(defn cutover-of
  "The cutover anchor of a record dated `at` among `anchors`, oldest first,
   each with its :problems and the :time of its checkpoint: {:anchor a}, or
   {:reason why} when it is not known. `granted?` says whether the record's
   key was still granted at an instant."
  [anchors granted? ^Instant at]
  (loop [[{:keys [file problems ^Instant time] :as a} & more] anchors]
    (cond
      (nil? a) {:reason "no anchor was made after the key stopped being valid"}
      (seq problems) {:reason (str "the anchor " file " can not be relied on: " (first problems))}
      (and (.isAfter time at) (not (granted? time))) {:anchor a}
      :else (recur more))))

(defn- held?
  "Whether the anchor holds the leaf's record under the same signature."
  [anchor {:keys [hash sig]}]
  (contains? (get-in anchor [:held hash]) sig))

(defn- key-report
  "The report of the leaves `leaves` of one retired key of one actor."
  [anchors granted? signer-of [[actor k] leaves]]
  (let [judged (for [l leaves
                     :let [{:keys [at] :as signer} (signer-of l)
                           {:keys [anchor reason]} (cutover-of anchors #(granted? signer %) at)]]
                 {:leaf l :at at :anchor anchor :reason reason})
        unknown (some :reason judged)
        anchor (some :anchor judged)
        out (sort-by (juxt :at (comp :hash :leaf))
                     (filter #(and (:anchor %) (not (held? (:anchor %) (:leaf %)))) judged))]
    (cond-> {:actor actor :key k :records (count leaves)
             :state (if unknown :unknown :checked)
             :unanchored (mapv (fn [{:keys [leaf at]}]
                                 (assoc (select-keys leaf [:hash :kind :entries]) :actor actor :at (str at)))
                               out)}
      unknown (assoc :reason unknown)
      anchor (assoc :anchor (:file anchor) :checkpoint-at (:at anchor)))))

(defn report
  "What `anchors` say about the Merkle leaves `leaves`: one map per actor
   and retired key, {:actor :key :records :state :reason :anchor
   :checkpoint-at :unanchored}. `signer-of` gives the signer of a leaf as
   kajero.verify/retired-signer returned it, nil for a record of no retired
   key, which is left out; `granted?`, of a signer and an instant, says
   whether its key was granted then. :unanchored lists the records the
   cutover anchor does not hold as {:hash :kind :entries :actor :at}. A key
   is :checked when every one of its records has a cutover anchor, and
   :unknown with the :reason otherwise."
  [anchors leaves signer-of granted?]
  (->> (filter signer-of leaves)
       (group-by (comp (juxt :actor :key) signer-of))
       (sort-by key)
       (mapv #(key-report anchors granted? signer-of %))))

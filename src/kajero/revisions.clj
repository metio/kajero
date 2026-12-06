;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.revisions
  "How the revisions of one entry relate, derived from the revisions alone
   (ADR 0002). A revision names what it builds on: one revision as :base,
   or, when it joins the heads of a fork, every one of them as :bases. The
   heads of an entry are its revisions that no other revision names. One
   head is the current revision; several heads mean the entry is forked,
   because two writers revised the same revision without seeing each
   other.

   Nothing here picks a winner. A forked entry is shown with every head
   until a revision names all of them; `current` only chooses which head a
   reader sees first, by the writer's claimed depth :seq and then by hash,
   so every copy of the notebook shows the same one.")

(defn bases-of
  "The hashes the revision `rec` builds on: its :bases when it has them,
   else its :base, none for the first revision of an entry."
  [rec]
  (if-let [bs (:bases rec)]
    (vec (distinct bs))
    (if-let [b (:base rec)] [b] [])))

(defn- order-key
  [hash-of rec]
  [(long (or (:seq rec) 0)) (str (:at rec)) (hash-of rec)])

(defn ordered
  "`revisions` oldest first, each hash once: by :seq, then :at, then hash,
   so the order is the same whatever order the store listed them in. Of
   two copies of one record, the one with a signature is kept."
  [hash-of revisions]
  (->> revisions
       (reduce (fn [m r]
                 (let [h (hash-of r)
                       held (get m h)]
                   (if (and held (or (:sig held) (nil? (:sig r)))) m (assoc m h r))))
               {})
       vals
       (sort-by #(order-key hash-of %))
       vec))

(defn heads
  "{hash revision} of the heads of `revisions`: those no other revision of
   them names as a base. A base that is not among `revisions` - a copy
   that has not received it yet - changes nothing."
  [hash-of revisions]
  (let [named (into #{} (mapcat bases-of) revisions)]
    (reduce (fn [m r]
              (let [h (hash-of r)]
                (if (or (named h) (and (contains? m h) (:sig (get m h)))) m (assoc m h r))))
            {}
            revisions)))

(defn current
  "The head of `heads` ({hash revision}) a reader sees first: the deepest
   by :seq, and of equally deep heads the smallest hash. nil for none."
  [heads]
  (when (seq heads)
    (val (first (sort-by (fn [[h r]] [(- (long (or (:seq r) 0))) h]) heads)))))

(defn head-hashes
  "The hashes of `heads`, sorted, as a refusal and a merge name them."
  [heads]
  (vec (sort (keys heads))))

(defn forked?
  "Whether `heads` holds more than one head."
  [heads]
  (< 1 (count heads)))

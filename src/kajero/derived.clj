;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.derived
  "Values computed from records that never change, kept in bounded caches
   because every search would otherwise compute them again for every entry.

   A record's hash is cached by the record itself, and what a search reads
   from a revision by the revision's hash. A hash names exactly one content,
   so a cached value can never belong to another record. The caches are a
   value each notebook makes for itself (`caches`) and never shares: a hit
   or a miss in a cache two notebooks shared would tell one of them, by its
   timing, whether the other holds the same record. A nil cache computes
   every value afresh.

   Revisions are written rarely and read by every search, so a revision
   written through a notebook has its values computed when it is written
   (see `warm-revision!`); a revision another process wrote has them
   computed by the first read that needs them."
  (:require [clojure.string :as str]
            [briko.lru :as lru]
            [kajero.paths :as paths]
            [kajero.record :as record]))

(def hash-bound
  "The most records whose hash is remembered."
  65536)

(def revision-bound
  "The most values remembered per kind of value derived from a revision.
   It is well above the number of entries a notebook holds, so a search
   over all of them finds every value of the previous search."
  32768)

(defn caches
  "The empty caches of one notebook, for every function here."
  []
  {:hashes (lru/cache hash-bound) :by-revision (atom {})})

(defn hash-of
  "record/hash-of, remembered per record in the caches `c`."
  [c rec]
  (if c
    (lru/through (:hashes c) rec #(record/hash-of rec))
    (record/hash-of rec)))

(defn of-revision
  "The value of kind `k` for the revision whose hash is `revision`, computed
   by `f` from that revision alone when the caches `c` do not remember it."
  [c k revision f]
  (if-let [by-revision (:by-revision c)]
    (let [kc (or (get @by-revision k)
                 (get (swap! by-revision #(if (contains? % k) % (assoc % k (lru/cache revision-bound)))) k))]
      (lru/through kc revision f))
    (f)))

(defn cited-paths
  "The repository paths the revision `rev`, whose hash is `revision`, names
   in its title, body and evidence - see kajero.paths."
  [c revision {:keys [title body evidence]}]
  (of-revision c :paths revision #(into (paths/cited title) (mapcat paths/cited) (cons body evidence))))

(defn haystack
  "The lower-case text a ~text selector term looks in: title, body, data
   and labels of the revision `rev`, whose hash is `revision`."
  [c revision {:keys [title body data labels]}]
  (of-revision c :haystack revision
               #(str/lower-case (str/join " " (concat [title body (some-> data pr-str)]
                                                      (map (fn [l] (str/join "=" l)) labels))))))

(defn search-text
  "The searched text of the revision `rev`, whose hash is `revision`, by
   field, as kajero.rank reads it."
  [c revision {:keys [title body data labels]}]
  (of-revision c :text revision
               #(hash-map :title (or title "")
                          :labels (str/join " " (map (fn [l] (str/join "=" l)) (sort labels)))
                          :body (or body "")
                          :data (if (some? data) (pr-str data) ""))))

(defn warm-revision!
  "Computes and remembers in the caches `c` every value derived from the
   revision `rev`. Returns its hash."
  [c rev]
  (let [h (hash-of c rev)]
    (cited-paths c h rev)
    (haystack c h rev)
    (search-text c h rev)
    h))

;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.derived
  "Values computed from a revision, which never changes, so that a search
   does not compute them again for every entry.

   Nothing here remembers a revision. `values` gives the values of one
   revision, each computed on first use, and whoever holds them decides how
   long they live: kajero.index keeps the values of a head beside the head
   and drops both together, and a read that asks for the values of any
   other revision keeps them no longer than itself. Values are never
   looked up by comparing records, because = takes 1 and 1N for the same
   although records holding them have different hashes.

   Revisions are written rarely and read by every search, so a revision
   written through a notebook has its values computed when it is written
   (see `realise!`); a revision another process wrote has them computed by
   the first read that needs them."
  (:require [clojure.string :as str]
            [kajero.paths :as paths]
            [kajero.record :as record]))

(defn cited-paths
  "The repository paths the revision names in its title, body and evidence
   - see kajero.paths."
  [{:keys [title body evidence]}]
  (into (paths/cited title) (mapcat paths/cited) (cons body evidence)))

(defn search-text
  "The searched text of the revision by field, as kajero.rank scores it and
   as the ~text term of a selector looks in it."
  [{:keys [title body data labels]}]
  {:title (or title "")
   :labels (str/join " " (map (fn [l] (str/join "=" l)) (sort labels)))
   :body (or body "")
   :data (if (some? data) (pr-str data) "")})

(defn values
  "The values derived from the revision `rev`, each a delay: its :hash,
   the :paths it cites and its search :text. `hash` is the revision's hash
   when the caller has it already."
  ([rev] (assoc (values rev nil) :hash (delay (record/hash-of rev))))
  ([rev hash]
   {:hash (delay hash)
    :paths (delay (cited-paths rev))
    :text (delay (search-text rev))}))

(defn realise!
  "Computes every one of `values`, so no later read has to."
  [values]
  (run! deref (vals values)))

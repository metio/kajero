;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.provenance
  "Answer provenance: how an answer cites the revisions it rests on, and
   how a list of such citations is checked later.

   A citation is `<entry>@<revision>`: the entry's full id or a prefix of
   at least eight characters, `@`, and the full hash of the revision the
   answer read (`sha256-` and 64 lower-case hex digits). The revision hash
   is computed over the revision's canonical bytes, which name the entry,
   so a citation names one record wherever the notebook is copied, and it
   keeps naming that record when revisions are stored under their hash
   (ADR 0002).

   Checking a citation answers metadata only: whether the revision exists,
   whether it is still the entry's current revision or which revisions
   build on it, its signature verdict, its standing derived when asked,
   who wrote it and when, and whether the entry was retired or superseded
   by another entry. It never answers a title, body, label or data, of
   the cited entry or of any other, so verifying a citation list discloses
   nothing beyond what the list names.

   This namespace holds the pure half: the grammar, the bounds, and the
   summary of a checked list. kajero.core/verify-citations reads the
   notebook."
  (:require [clojure.string :as str]))

(def max-citations
  "How many citations one check takes. A longer list is refused whole,
   so a caller cannot make one request walk an unbounded number of
   entries."
  100)

(def max-citation-chars
  "The longest citation read, in characters: a full entry id (36), `@`
   and a revision hash (71) fit with room for surrounding whitespace. A
   longer one is answered as malformed without being echoed."
  128)

(def min-prefix
  "The shortest entry prefix a citation may use: the eight characters
   prose and tik quote. Shorter prefixes collide too easily to name one
   entry for long."
  8)

(def ^:private citation-pattern
  #"([0-9a-f][0-9a-f-]{7,35})@(sha256-[0-9a-f]{64})")

(def ^:private uuid-pattern
  #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

(defn full-id?
  "Whether `s` is a whole entry id rather than a prefix of one."
  [s]
  (boolean (and (string? s) (re-matches uuid-pattern s))))

(defn parse
  "The citation `s` as {:entry-ref :revision}, or {:malformed message}
   when it does not follow the grammar. Surrounding whitespace is ignored
   and letters are compared in lower case."
  [s]
  (cond
    (not (string? s))
    {:malformed "a citation is a string <entry>@<revision>"}

    (< max-citation-chars (count s))
    {:malformed (str "a citation is at most " max-citation-chars " characters")}

    :else
    (let [t (str/lower-case (str/trim s))]
      (if-let [[_ entry-ref revision] (re-matches citation-pattern t)]
        {:entry-ref entry-ref :revision revision}
        {:malformed (str "a citation is <entry id, or a prefix of at least " min-prefix
                         " characters>@sha256-<64 hex digits>")}))))

(defn split-list
  "The citations of `text`, separated by whitespace or commas, as the
   HTTP endpoint and the command line take a list."
  [text]
  (into [] (remove str/blank?) (str/split (or text "") #"[\s,]+")))

(defn successors
  "The hashes of the revisions among `revisions` that build on the
   revision whose hash is `h`: those naming it as :base, or among :bases
   once a revision may resolve a fork (ADR 0002). `hash-of` gives a
   record's hash. More than one successor means the entry forked there."
  [revisions hash-of h]
  (into []
        (comp (filter #(or (= h (:base %)) (some #{h} (:bases %))))
              (map hash-of)
              (distinct))
        revisions))

(defn intact?
  "Whether a checked citation still stands: it names the current revision
   of an entry that is neither retired, superseded by another entry nor
   forked, the revision's signature verifies, and nobody disputes it. A
   head of a forked entry is current, but another head disagrees with it
   until a writer joins them."
  [{:keys [status signature standing retired? superseded-by-entries forked?]}]
  (and (= :current status)
       (= :verified signature)
       (not forked?)
       (not (:disputed? standing))
       (not retired?)
       (empty? superseded-by-entries)))

(defn summarize
  "The answer of a check: the instant it was made, every checked
   citation in the order asked, how many fell into each status, and
   whether every one is intact."
  [checked-at results]
  {:checked-at checked-at
   :citations results
   :counts (frequencies (map :status results))
   :intact? (every? intact? results)})

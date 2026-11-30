;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.print
  "EDN text that does not depend on the printing thread.

   pr-str follows the dynamic print vars of whichever thread calls it.
   clojure.main sets *print-namespace-maps* to true on its main thread - the
   CLI and the stdio MCP loop - while the HTTP server's threads see false,
   and a caller may bind *print-length* or *print-level*, which truncate the
   text. A hash, a signature or a stored record printed under such settings
   would differ by process, so every text that is hashed, signed or stored
   goes through edn-str, which binds each of them to one fixed value.

   Records, their stored text and the data handed to clients stay on
   pr-str under fixed settings rather than briko.edn/write-string, which
   the usage counts use. write-string writes every hidden code point as
   \\uXXXX and refuses a ratio, which briko.edn reads: a record holding a
   zero-width joiner would hash and verify as other bytes than it was
   signed as, and data holding a ratio could not be printed at all.

   What kajero shows a person - the CLI's answers, data on the pages - goes
   through `pretty`, which escapes those code points instead, because a
   bidirectional override in a title or a value must not reorder what the
   reader sees."
  (:require [briko.edn :as bedn]
            [briko.text :as text]))

(def settings
  "The print settings of every EDN text kajero hashes, signs or stores.
   Namespaced maps print in full (`{:a/x 1}`, never `#:a{:x 1}`) because
   the HTTP service, which wrote nearly every record, printed them so."
  {:namespace-maps false})

(defn edn-str
  "`x` as EDN text, printed under the fixed settings. With
   {:namespace-maps true} it prints namespaced maps in the `#:a{...}` form
   clojure.main's thread uses, which only the verification of records
   signed under that form asks for."
  ([x] (edn-str settings x))
  ([{:keys [namespace-maps]} x]
   (binding [*print-namespace-maps* (boolean namespace-maps)
             *print-length* nil
             *print-level* nil
             *print-meta* false
             *print-dup* false
             *print-readably* true]
     (pr-str x))))

(def pretty-options
  "The briko.edn options `pretty` writes with: the width clojure.pprint
   breaks at, ratios as written, records as maps."
  {:width 72 :ratios? true :records :as-maps})

(defn pretty
  "`x` as EDN for a person to read: laid out over lines by
   briko.edn/write-pretty under `pretty-options`, the same whatever print
   vars the caller binds, with every hidden code point written as \\uXXXX,
   and ending in a newline. A value briko.edn refuses to write (##NaN, a
   symbol that does not read back, an object) is shown as one line of
   `edn-str` made printable by briko.text/printable, so it is still shown
   and its hidden code points are still visible."
  [x]
  (try
    (bedn/write-pretty x pretty-options)
    (catch clojure.lang.ExceptionInfo e
      (if (bedn/refusal? e)
        (str (text/printable (edn-str x)) "\n")
        (throw e)))))

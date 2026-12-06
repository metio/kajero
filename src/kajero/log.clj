;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.log
  "The server's log on stderr, which the service hands to the journal: one
   line per event, as text (the default) or as JSON lines when
   KAJERO_LOG_FORMAT=json.

   An event is a map of :event (its kind, such as \"http-request\"),
   :level, :msg (the line the text format prints) and fields. Every call
   site names its fields itself, and none passes a request body, a query,
   a header, an entry's title or content, or a token: what the log may
   hold is decided where an event is built, never by filtering a map that
   happens to be at hand. A field value is a string, a number, a boolean
   or nil (left out).

   The format is one setting of the process, since the process has one
   stderr: `configure!` sets it at the start of serve, and stdio MCP and
   the command line keep the text format, whose lines read as they always
   did."
  (:require [briko.json :as bj]
            [clojure.string :as str])
  (:import (java.io Writer)
           (java.time Instant)))

(set! *warn-on-reflection* true)

(def formats
  "The formats KAJERO_LOG_FORMAT names."
  #{:text :json})

(defonce ^:private format-setting (atom :text))

(defn format-of
  "The format the value of KAJERO_LOG_FORMAT names: :text when blank,
   else text or json. Anything else is refused, so a misspelt value
   fails the start instead of logging in a format nobody asked for."
  [value]
  (let [v (some-> value str/trim not-empty str/lower-case)]
    (cond
      (nil? v) :text
      (contains? formats (keyword v)) (keyword v)
      :else (throw (ex-info (str "KAJERO_LOG_FORMAT is text or json, not " (pr-str value))
                            {:reason :kajero/bad-log-format})))))

(defn configure!
  "Sets the format of every later line to `fmt`, one of `formats`."
  [fmt]
  (when-not (contains? formats fmt)
    (throw (ex-info (str "no log format " (pr-str fmt)) {:reason :kajero/bad-log-format})))
  (reset! format-setting fmt))

(defn current-format
  "The format lines are written in now."
  []
  @format-setting)

(defn- field-value
  [v]
  (cond
    (or (string? v) (number? v) (boolean? v)) v
    (keyword? v) (name v)
    :else (str v)))

(defn render
  "The line of `event` in the format `fmt`, at the wall-clock time
   `at-ms`: the event's :msg as text, or one JSON object holding ts,
   level, event and every other field whose value is not nil, msg
   included."
  [fmt at-ms {:keys [msg] :as event}]
  (case fmt
    :text (str msg)
    :json (bj/write-string
           (into (array-map "ts" (str (Instant/ofEpochMilli at-ms))
                            "level" (field-value (:level event "info"))
                            "event" (field-value (:event event "message")))
                 (keep (fn [[k v]] (when (some? v) [(name k) (field-value v)])))
                 (dissoc event :level :event)))))

(def ^:private lock (Object.))

(defn write-line!
  "Writes `line` and a newline to stderr as one write, so lines of
   concurrent requests never interleave."
  [line]
  (locking lock
    (let [^Writer w *err*]
      (.write w (str line \newline))
      (.flush w))))

(defn emit!
  "Writes the line of `event` in the process's format."
  [event]
  (write-line! (render @format-setting (System/currentTimeMillis) event)))

(defn message!
  "Writes one of kajero's own messages at `level`, such as a checkpoint
   that was ignored: `kajero: <parts>` in either format, as the msg of an
   event named \"message\" in JSON."
  [level & parts]
  (let [text (str/join " " parts)]
    (emit! {:event "message" :level level :msg (str "kajero: " text)})))

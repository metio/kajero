;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.cli
  "The command line. Every command prints EDN on stdout; a refusal prints its
   reason on stderr and exits 1.

   The environment names the notebook and the writer:
     KAJERO_DIR      a directory of flat files, for local testing
     KAJERO_DB       the database file, when KAJERO_DIR is unset (default notes.db)
     KAJERO_SIGNING  required or optional (default optional)
     KAJERO_ACTORS   the allowed-signers file signatures are checked against
     KAJERO_ACTOR    the actor a write names
     KAJERO_KEY      the private key a write is signed with: an OpenSSH key,
                     or a composite key file (ML-DSA-87 with P-384, PEM) that
                     only its owner may read, whose public key KAJERO_ACTORS
                     grants on an mldsa87-p384 line (see kajero.signature)
     KAJERO_TIK_ROOT the tik store whose tickets evidence cites as tik:<id>;
                     `get` shows a cited ticket as :verification :pending
                     unless --verify makes it wait for the verdicts
     KAJERO_EVIDENCE the EDN file configuring the resolvers that check Git
                     commits, digest-pinned URLs and GitHub pull requests
                     and issues cited as evidence (see
                     kajero.evidence.config); `get` shows their results
                     pending unless --verify waits for them too
     KAJERO_CHECKPOINT_PUBKEY, KAJERO_CHECKPOINT_DIR
                     the pinned checkpoint key and where checkpoints live -
                     see kajero.checkpoint/settings; the command line reads
                     checkpoints and never signs one
     KAJERO_ANCHOR_DIR, KAJERO_ANCHOR_WITNESSES
                     where retained anchors live and the witnesses file
                     that pins the witness keys - see kajero.anchor;
                     `anchor make` copies the latest checkpoint valid
                     under KAJERO_CHECKPOINT_PUBKEY into a new anchor,
                     and `anchor make` and `anchor verify` refuse a
                     checkpoint key that is also a witness; the notebook
                     commands compare the records of retired keys with the
                     anchors - see kajero.cutover
     KAJERO_RECHECKS the EDN file configuring the re-checks entries may name
                     (see kajero.recheck.config); `recheck run` runs the
                     due ones as its actor, and writes come back with a
                     warning when they name one that would not run
     KAJERO_MCP_TOKENS
                     the token store `token issue|list|revoke` change (see
                     kajero.tokens); they open no notebook

     KAJERO_S3_ENDPOINT, KAJERO_S3_REGION, KAJERO_S3_PATH_STYLE,
     KAJERO_S3_SSE, KAJERO_S3_SSE_KMS_KEY_ID, KAJERO_S3_PARALLELISM,
     KAJERO_S3_UPLOAD_PARALLELISM
                     where `sync` finds an s3:// location, with the AWS
                     credentials of the environment or the shared
                     credentials file (see kajero.s3)

   `store migrate` and `sync` open the notebooks they name as stores, with
   no index, checkpoint or usage counting, and never create one."
  (:require [briko.cli :as cli]
            [briko.composite :as composite]
            [briko.composite.signers :as signers]
            [kajero.anchor :as anchor]
            [briko.fs :as bfs]
            [briko.json :as bj]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.blob :as blob]
            [kajero.blob-store :as blob-store]
            [kajero.checkpoint :as checkpoint]
            [kajero.core :as k]
            [kajero.data :as data]
            [kajero.index :as index]
            [kajero.layout :as layout]
            [kajero.print :as kp]
            [kajero.limits :as limits]
            [kajero.provenance :as provenance]
            [kajero.recheck :as recheck]
            [kajero.recheck.config :as recheck-config]
            [kajero.recheck.scheduler :as scheduler]
            [kajero.replica :as replica]
            [kajero.s3 :as s3]
            [kajero.signature :as signature]
            [kajero.skills :as skills]
            [kajero.store :as store]
            [kajero.tokens :as tokens]
            [kajero.verify :as verify])
  (:gen-class))

(def ^:private option-specs
  "Every option a command takes, as briko.cli options. A value of - for
   --body, --data and the other single-valued text options is read from
   stdin after parsing (`one`), so briko.cli sees it as an ordinary value."
  {:body {:name :body :ref "B"}
   :data {:name :data :ref "EDN"}
   :data-patch {:name :data-patch :ref "EDN"}
   :body-edits {:name :body-edits :ref "EDN"}
   :body-append {:name :body-append :ref "TEXT"}
   :label {:name :label :ref "K=V" :repeat? true}
   :evidence {:name :evidence :ref "E" :repeat? true}
   :base {:name :base :ref "REV"}
   :bases {:name :bases :ref "REV" :repeat? true}
   :title {:name :title :ref "T"}
   :revision {:name :revision :ref "REV"}
   :selector {:name :selector :ref "S"}
   :reason {:name :reason :ref "R"}
   ;; both land in a selector term, so they are held to its value
   ;; grammar here: a day and a positive count, never selector text
   :since {:name :since :ref "DAY" :coerce #(re-matches #"[0-9]{4}-[0-9]{2}-[0-9]{2}" %)}
   :min {:name :min :ref "N" :coerce #(when (re-matches #"[1-9][0-9]{0,8}" %) (parse-long %))}
   :root {:name :root :ref "DIR"}
   :key {:name :key :ref "FILE"}
   :note {:name :note :ref "TEXT"}
   :token-file {:name :token-file :ref "FILE"}
   :verify {:name :verify :coerce :boolean}
   :apply {:name :apply :coerce :boolean}
   :dry-run {:name :dry-run :coerce :boolean}
   :allow-unsigned {:name :allow-unsigned :coerce :boolean}
   :entry {:name :entry :ref "ID" :repeat? true}})

(def ^:private commands
  "The commands of the command line, in the order the usage lists them.
   :path is the words that name the command, :args its positionals as the
   usage shows them and :max-args how many it takes (nil: any number),
   :options the keys of `option-specs` it reads. Parsing and the usage
   text both come from this table, so neither can name an option the
   other does not know."
  [{:path ["search"] :args "[SELECTOR]" :max-args nil :options [] :desc "entries the selector picks"}
   {:path ["get"] :args "ID" :max-args 1 :options [:verify] :desc "one entry with its standing (--verify: wait for tik verdicts and evidence checks)"}
   {:path ["history"] :args "ID" :max-args 1 :options [] :desc "every record of an entry"}
   {:path ["labels"] :max-args 0 :options [] :desc "labels in use, with counts"}
   {:path ["write"] :args "TITLE" :max-args 1 :options [:body :data :label :evidence]
    :desc "a new entry; it needs at least one --label"}
   {:path ["revise"] :args "ID" :max-args 1 :options [:base :bases :title :body :body-edits :body-append :data :data-patch :label :evidence]
    :desc (str "a new revision of an entry; --base names its current revision, and for a forked entry"
               " --bases names every head, once each; --data-patch, --body-edits and --body-append"
               " change part of the current data or body")}
   {:path ["observe"] :args "ID held|failed|missed" :max-args 2 :options [:revision :selector :evidence]
    :desc "held or failed needs --evidence; missed needs --selector, the search that did not find the entry"}
   {:path ["observe-many"] :args "[FILE]" :max-args 1 :options []
    :desc "several observations, an EDN list of {:entry :outcome :evidence [...]}; - or none reads stdin"}
   {:path ["retire"] :args "ID" :max-args 1 :options [:base :reason :evidence] :desc "hide an entry from search"}
   {:path ["restore"] :args "ID" :max-args 1 :options [:base :evidence] :desc "lift a retirement"}
   {:path ["link"] :args "SOURCE supersedes|see-also|contradicts TARGET" :max-args 3 :options []
    :desc "link two entries"}
   {:path ["migrate"] :args "MIGRATION-ID [dry-run]" :max-args 2 :options []
    :desc "move entries onto the migration's schema"}
   {:path ["usage"] :max-args 0 :options [:since :min]
    :desc "entries no search returned (since DAY, YYYY-MM-DD) and entries returned at least N times (default 3) that nobody opened"}
   {:path ["verify-citations"] :args "CITATION..." :max-args nil :options []
    :desc (str "check citations <entry>@<revision> (at most 100, separated by spaces or commas): whether each"
               " revision exists and is current, its signature and standing; exits 1 unless every one is intact")}
   {:path ["checkpoint"] :max-args 0 :options []
    :desc "the latest signed checkpoint: its root, age, key type, the records it covers and those now missing"}
   {:path ["key" "generate"] :args "FILE" :max-args 1 :options []
    :desc (str "a new mldsa87-p384 composite checkpoint key in the new owner-only file FILE; prints the public"
               " key line to pin as KAJERO_CHECKPOINT_PUBKEY and its fingerprint, and opens no notebook")}
   {:path ["anchor" "make"] :max-args 0 :options []
    :desc (str "a retained anchor of the latest checkpoint valid under KAJERO_CHECKPOINT_PUBKEY, unsigned,"
               " naming the newest anchor as its predecessor; prints its file and digest, which readers pin")}
   {:path ["anchor" "sign"] :args "FILE" :max-args 1 :options [:key]
    :desc (str "sign the anchor FILE with the composite witness key --key under the context kajero-anchor;"
               " opens no notebook, so it runs where the offline key is")}
   {:path ["anchor" "verify"] :max-args 0 :options []
    :desc (str "every anchor, its digest and whether every witness of KAJERO_ANCHOR_WITNESSES signed it and"
               " it names its predecessor; exits 1 unless there is an anchor and every one holds")}
   {:path ["store" "migrate"] :max-args 0 :options [:apply]
    :desc (str "move the notebook to content-addressed revisions (layout 2); without --apply only report what"
               " would change. Stop every kajero process on the notebook and back it up first")}
   {:path ["store" "verify"] :max-args 0 :options []
    :desc (str "the notebook's layout, record and signature counts, records whose name or signature does not fit,"
               " forked entries and the latest checkpoint's coverage; exits 1 on any problem")}
   {:path ["sync"] :args "FROM TO" :max-args 2 :options [:dry-run :allow-unsigned :selector]
    :desc (str "copy every record and signature of notebook FROM that notebook TO lacks, after checking each"
               " name and signature against KAJERO_ACTORS (--allow-unsigned also copies unsigned ones); a"
               " directory is a flat-file notebook, a file a SQLite one, s3://BUCKET/PREFIX a copy in"
               " S3-compatible object storage (KAJERO_S3_* and the AWS credentials, see the README), to or from"
               " which the newest checkpoint travels too; exits 1 and writes nothing when a record fails. --selector"
               " copies only the entries it picks in FROM, as search picks them, with their revisions,"
               " observations and signatures and the links between two of them; no page or checkpoint"
               " travels then")}
   {:path ["skill" "manifest"] :max-args 0 :options []
    :desc "the skill entries the MCP server serves, signed as KAJERO_ACTOR with KAJERO_KEY when both are set"}
   {:path ["skill" "verify"] :args "[FILE]" :max-args 1 :options [:root]
    :desc (str "check the manifest signature of every skill entry in FILE (JSON or EDN: an entry, a skills/list"
               " or skills/get result or response; - or none reads stdin) against KAJERO_ACTORS, and with DIR,"
               " a directory of skill directories, each file's bytes; exits 1 unless every entry verifies")}
   {:path ["token" "issue"] :args "ACTOR" :max-args 1 :options [:key :note :token-file]
    :desc (str "a new MCP bearer token for ACTOR, who signs with the private key FILE, which KAJERO_ACTORS must"
               " grant to ACTOR; the token is printed once (or written to a new owner-only --token-file) and never again")}
   {:path ["recheck" "list"] :max-args 0 :options []
    :desc "the re-checks KAJERO_RECHECKS configures, as agents see them"}
   {:path ["recheck" "due"] :max-args 0 :options []
    :desc "the re-checks due now with the argv each would run, and the entries naming one that cannot run, with why"}
   {:path ["recheck" "run"] :max-args 0 :options [:entry]
    :desc (str "run the re-checks due now (or only those of --entry), signed as the actor and key of KAJERO_RECHECKS,"
               " within the KAJERO_RATE_MCP_WRITES budget of this process; prints what each found")}
   {:path ["token" "list"] :max-args 0 :options [] :desc "every token of KAJERO_MCP_TOKENS, without its digest"}
   {:path ["token" "revoke"] :args "ID" :max-args 1 :options [:reason]
    :desc "revoke one token; its record stays, marked revoked, and no other token changes"}])

(defn- synopsis
  "The usage line of command: its words, positionals and options."
  [{:keys [path args options]}]
  (str/join " " (concat path
                        (when args [args])
                        (for [k options
                              :let [{option-name :name :keys [ref repeat?]} (option-specs k)]]
                          (str "[--" (name option-name) (when ref (str " " ref)) (when repeat? "...") "]")))))

(def ^:private spec
  "The briko.cli spec the usage text is rendered from. A command's :name
   is its words joined by a dot, which only keeps the names unique; the
   usage shows each command's synopsis."
  {:usage "kajero <command> [args]"
   :commands (mapv (fn [c] {:name (str/join "." (:path c)) :usage (synopsis c) :desc (:desc c)}) commands)
   :notes (str "A value of - for --body, --data or another text option reads it from stdin, for one option at most; a value"
               " that starts with - is written --name=-value. Data is EDN; an entry labelled kind=schema holds"
               " a malli schema, and schema=ID checks data against one. An entry labelled kind=migration holds"
               " {:from SCHEMA :to SCHEMA :steps [...]}.")})

(def ^:private usage
  "The usage text of the command line."
  (cli/help spec))

(defn- usage-refusal
  "An ex-info that prints as message followed by the usage text."
  [message]
  (ex-info (str message "\n\n" usage) {:reason :kajero/usage}))

(defn- unknown-word
  "The refusal message for word, which names none of words: briko.cli's,
   which names the nearest of words and never echoes a control character."
  [word words]
  (try (cli/parse [word] {:commands (mapv (fn [w] {:name w}) words)})
       (str "unknown command " (pr-str word))
       (catch clojure.lang.ExceptionInfo e (ex-message e))))

(defn- command-of
  "[command remaining-args] for args whose first words name a command of
   `commands`, else a usage refusal that names the unknown word and the
   commands nearest to it."
  [args]
  (loop [prefix [] [word & more :as rest-args] args]
    (let [candidates (filter #(= prefix (take (count prefix) (:path %))) commands)]
      (if-let [c (first (filter #(= prefix (:path %)) candidates))]
        [c rest-args]
        (let [words (distinct (keep #(get (:path %) (count prefix)) candidates))]
          (if (and word (some #{word} words))
            (recur (conj prefix word) more)
            (throw (usage-refusal
                    (if (nil? word)
                      (str "kajero " (str/join " " prefix) (when (seq prefix) " ") "needs a command")
                      (unknown-word word words))))))))))

(defn- parse
  "[command positional {option value}] read from args, the command's
   options parsed by briko.cli: an unknown option, a repeated one other
   than --label and --evidence, one without a value and more positionals
   than the command takes are refused with the command's usage line. So is
   a second option whose value is -, because the first one read leaves
   nothing on stdin for it."
  [args]
  (let [[command more] (command-of args)
        refuse #(throw (ex-info (str % "\nusage: kajero " (synopsis command)) {:reason :kajero/usage}))
        {pos :args flags :opts} (try (cli/parse (vec more) {:options (mapv option-specs (:options command))})
                                     (catch clojure.lang.ExceptionInfo e (refuse (ex-message e))))]
    (when (and (:max-args command) (< (:max-args command) (count pos)))
      (refuse (str "kajero " (str/join " " (:path command)) " takes at most " (:max-args command)
                   " argument" (when (not= 1 (:max-args command)) "s"))))
    (let [from-stdin (filter #(= "-" (get flags %)) (:options command))]
      (when (next from-stdin)
        (refuse (str "only one option may read stdin through -, not "
                     (str/join " and " (map #(str "--" (name %)) from-stdin))))))
    [command pos flags]))

(defn- env
  "The environment variable k, or nil when it is unset or empty."
  [k] (not-empty (System/getenv k)))

(defn- one
  "The value of the option k, read from stdin when it is -."
  [flags k]
  (let [v (get flags k)]
    (if (= "-" v) (slurp *in*) v)))

(defn- labels-of
  "The labels the --label key=value flags name, or nil."
  [flags]
  (when-let [ls (seq (get flags :label))]
    (into {} (map #(let [[k v] (str/split % #"=" 2)] [k (or v "")])) ls)))

(defn- data-of
  "{:data …} read from the EDN of --data, or nil without it."
  [flags]
  (when (contains? flags :data) {:data (data/read-edn (one flags :data))}))

(defn- partial-of
  "The partial changes of a revision the flags carry, as k/revise! takes
   them: :data-patch and :body-edits read from EDN, :body-append as text."
  [flags]
  (cond-> {}
    (contains? flags :data-patch) (assoc :data-patch (data/read-edn (one flags :data-patch)))
    (contains? flags :body-edits) (assoc :body-edits (data/read-edn (one flags :body-edits)))
    (contains? flags :body-append) (assoc :body-append (one flags :body-append))))

(defn- writer
  "The writer KAJERO_ACTOR and KAJERO_KEY name: :key is the path of an
   OpenSSH key, or the signer of a composite key file."
  ([] (writer env))
  ([getenv]
   (let [k (getenv "KAJERO_KEY")]
     {:actor (getenv "KAJERO_ACTOR")
      :key (if (signature/composite-key-file? k) (signature/composite-signer k) k)})))

(defn- usage-report
  "The two lists of the usage counts, with the day the counting began."
  [nb since at-least]
  (let [summary #(select-keys % [:entry :title :labels])]
    {:since (k/usage-since nb)
     :never-returned (mapv summary (k/search nb (cond-> "never-returned" since (str "=" since))))
     :returned-unopened (mapv summary (k/search nb (cond-> "returned-unopened" at-least (str "=" at-least))))}))

(defn- skill-entries
  "The skill entries in a parsed skills/list or skills/get result, a
   JSON-RPC response carrying one, a list of entries, or one entry."
  [x]
  (let [x (if (and (map? x) (contains? x :result)) (:result x) x)]
    (cond
      (sequential? x) (vec x)
      (contains? x :skills) (vec (:skills x))
      (contains? x :skill) [(:skill x)]
      :else [x])))

(def ^:private listing-options
  "How a skills listing is read as JSON: within the bound kajero.data
   reads the same listing as EDN, so the format a listing comes in does
   not change what can be verified."
  {:max-bytes data/max-edn-bytes :keys :keyword})

(defn- read-entries
  "The skill entries in text, a JSON or EDN skills/list or skills/get result, response or entry."
  [text]
  (skill-entries (try (bj/parse-string text listing-options)
                      (catch Exception _ (data/read-edn text)))))

(defn- run-skill
  "The result of the parsed skill command, with :kajero/exit 1 in its
   metadata when an entry does not verify. `getenv` reads the environment,
   and `served` derefs to the skill catalog `manifest` lists."
  [getenv served [command pos flags]]
  (case (second (:path command))
    "manifest" (let [catalog (or @served (throw (ex-info "this build serves no skill" {:reason :kajero/no-skills})))]
                 (signature/refuse-composite-key! (getenv "KAJERO_KEY") "KAJERO_KEY")
                 (skills/signed-entries catalog {:actor (getenv "KAJERO_ACTOR") :key (getenv "KAJERO_KEY")}))
    "verify" (let [f (first pos)
                   entries (read-entries (if (or (nil? f) (= "-" f)) (slurp *in*) (slurp f)))
                   root (one flags :root)
                   results (vec (for [entry entries
                                      :let [v (skills/verify-entry (getenv "KAJERO_ACTORS") entry)
                                            e (try (bj/parse-string (bj/write-string entry) listing-options)
                                                   (catch Exception _ nil))
                                            skill (some->> (:uri e) (re-find #"^skill://([^/]+)/") second)
                                            differ (when (and root skill)
                                                     (skills/verify-files e (fn [p]
                                                                              (let [file (io/file root skill p)]
                                                                                (when (.isFile file)
                                                                                  (java.nio.file.Files/readAllBytes (.toPath file)))))))]]
                                  (cond-> (assoc v :uri (:uri e))
                                    root (assoc :files-differ (vec differ)))))]
               (with-meta results
                 {:kajero/exit (if (and (seq results)
                                        (every? #(and (:verified? %) (empty? (:files-differ %))) results))
                                 0 1)}))))

(defn skill-command
  "The result of the skill command args (the words after `skill`), see
   `run-skill`; the build's skill catalog unless `served` is given. `-main`
   parses before it decides whether to open a notebook, so it calls
   `run-skill` itself; this is the entry for callers holding raw args."
  ([getenv args] (skill-command getenv skills/served args))
  ([getenv served args] (run-skill getenv served (parse (cons "skill" args)))))

(defn- run-token
  "The result of the parsed token command. `getenv` reads the
   environment. With --token-file the new token is written to that file,
   created owner-only and never over an existing one, and left out of the
   result."
  [getenv [command pos flags]]
  (let [store (or (getenv "KAJERO_MCP_TOKENS")
                  (throw (ex-info "KAJERO_MCP_TOKENS must name the token store" {:reason :kajero/no-token-store})))]
    (case (second (:path command))
      "issue" (let [out (one flags :token-file)
                    _ (when (and out (.exists (io/file out)))
                        (throw (ex-info (str out " exists; --token-file writes a new file only") {:reason :kajero/exists})))
                    issued (tokens/issue! store {:actor (first pos) :key (one flags :key) :note (one flags :note)
                                                 :actors (getenv "KAJERO_ACTORS")})]
                (if out
                  (do (bfs/write-private! out (str (:token issued) "\n"))
                      (-> issued (dissoc :token) (assoc :token-file out)))
                  issued))
      "list" (tokens/listing store)
      "revoke" (tokens/revoke! store (first pos) {:reason (one flags :reason)}))))

(defn token-command
  "The result of the token command args (the words after `token`), see
   `run-token`."
  [getenv args]
  (run-token getenv (parse (cons "token" args))))

(defn- notebook-path
  "{:dir d} or {:path p} for the notebook at `p`: an existing directory is
   a flat-file notebook, an existing file a SQLite one, and a missing path
   a new flat-file notebook unless it ends in .db. `must-exist?` refuses
   a missing one."
  [p must-exist?]
  (let [f (io/file p)]
    (cond
      (.isDirectory f) {:dir p}
      (.isFile f) {:path p}
      must-exist? (throw (ex-info (str "no notebook at " p) {:reason :kajero/no-notebook}))
      (str/ends-with? p ".db") {:path p}
      :else {:dir p})))

(defn- env-notebook
  "The notebook KAJERO_DIR or KAJERO_DB names, which must exist."
  [getenv]
  (notebook-path (or (getenv "KAJERO_DIR") (getenv "KAJERO_DB") "notes.db") true))

(defn- exit-unless
  "`result` with :kajero/exit 1 in its metadata unless `ok?`."
  [result ok?]
  (vary-meta result assoc :kajero/exit (if ok? 0 1)))

(defn- checkpoint-failures
  "Why the checkpoint status `ck` of a notebook does not vouch for its
   store, as sentences; empty when it does. `pinned?` says whether a
   checkpoint key is pinned. Unpinned, only records missing from the
   latest checkpoint count. Pinned, the store must also be covered: the
   key is usable, a checkpoint valid under it exists, no newer checkpoint
   was ignored because it does not verify, and the checkpoint covers at
   least one record of a store that holds any. Records written after the
   checkpoint do not count against it: each is checked by its own
   signature, and a notebook signs its next checkpoint only after some
   writes or some time, so a healthy store is often a few records ahead."
  [ck pinned?]
  (let [{:keys [enabled? records covered missing latest ignored warnings]} ck]
    (cond-> []
      (and (int? missing) (pos? (long missing)))
      (conj (str missing " records of the latest checkpoint are missing from the store"))

      (and pinned? (not enabled?))
      (conj (str "a checkpoint key is pinned but checkpoints are off"
                 (when (seq warnings) (str ": " (str/join "; " warnings)))))

      (and pinned? enabled? (not (int? missing)))
      (conj "the checkpoints were not compared with the store")

      (and pinned? enabled? (int? missing) (nil? latest))
      (conj "no checkpoint is valid under the pinned key, so nothing vouches that no record is missing")

      (and pinned? enabled? (seq ignored))
      (conj (str (count ignored) " checkpoints newer than the latest valid one do not verify under the pinned key: "
                 (str/join ", " (map :file ignored))))

      (and pinned? enabled? latest (int? records) (pos? (long records)) (zero? (long (or covered 0))))
      (conj "the latest checkpoint covers none of the records of the store"))))

(defn- store-check
  "What `kajero store verify` reports on nb: the layout check of its
   store, and the coverage of its latest checkpoint, with the reasons it
   fails under :checkpoint :failures - see checkpoint-failures. A
   checkpoint key is pinned when the notebook was opened with checkpoint
   settings. Records of retired keys that no anchor vouches for are
   reported under :backdating and fail nothing, since one synced late reads
   as one dated back - see kajero.core/backdating."
  [nb]
  (let [s (index/inner (:store nb))
        checked (layout/check s (verify/verifier (:actors nb)))
        ck (k/checkpoint-status nb)
        failures (checkpoint-failures ck (some? (:checkpoints nb)))
        report (cond-> (assoc checked :checkpoint
                              (cond-> (select-keys ck [:enabled? :records :covered :missing :root :latest :warnings])
                                (and (int? (:records ck)) (int? (:covered ck)))
                                (assoc :uncovered (- (long (:records ck)) (long (:covered ck))))
                                (seq failures) (assoc :failures failures)))
                 (:backdating ck) (assoc :backdating (:backdating ck)))]
    (exit-unless report (and (zero? (long (:problems checked)))
                             (zero? (long (get-in checked [:signatures :bad-signature] 0)))
                             (empty? failures)))))

(defn- refuse-witness-checkpoint-key!
  "Refuses the pinned checkpoint key `pubkey` when the witnesses file text
   `witnesses-text` names it: the online key that signs checkpoints must
   never also be an offline witness. A refusal and not a dropped witness,
   because a witness that pins nothing lowers the signatures an anchor
   needs."
  [pubkey witnesses-text]
  (when-let [fpr (checkpoint/fingerprint pubkey)]
    (when (some #(= fpr (:fingerprint %)) (:witnesses (anchor/parse-witnesses witnesses-text)))
      (throw (ex-info (str "the checkpoint key " fpr " is also a witness of KAJERO_ANCHOR_WITNESSES;"
                           " the key that signs checkpoints must never witness an anchor")
                      {:reason :anchor/checkpoint-key-is-witness})))))

(defn- run-anchor
  "The result of the parsed anchor command. `getenv` reads the
   environment. `make` and `verify` read files beside the notebook
   KAJERO_DIR or KAJERO_DB names and never open it; `sign` reads only
   the anchor file and the key."
  [getenv [command pos flags]]
  (let [store {:dir (getenv "KAJERO_DIR") :path (or (getenv "KAJERO_DB") "notes.db")}
        {:keys [dir witnesses-file]} (anchor/settings getenv store)
        ;; a pin may be the path of a file, which only make and verify read
        read-pin #(checkpoint/settings (fn [v] (when-not (= "KAJERO_CHECKPOINT_KEY" v) (getenv v))) store)]
    (case (second (:path command))
      "make" (let [pin-settings (read-pin)
                   _ (when witnesses-file
                       (refuse-witness-checkpoint-key! (:pubkey pin-settings) (slurp witnesses-file)))
                   cfg (checkpoint/prepare pin-settings (some-> (getenv "KAJERO_ACTORS") slurp))
                   c (or (:config cfg)
                         (throw (ex-info (str "KAJERO_CHECKPOINT_PUBKEY must pin the checkpoint key an anchor is made under"
                                              (when (seq (:warnings cfg)) (str ": " (str/join "; " (:warnings cfg)))))
                                         {:reason :anchor/no-checkpoint-key})))
                   latest (or (:latest (checkpoint/latest c))
                              (throw (ex-info "no checkpoint is valid under the pinned key" {:reason :anchor/no-checkpoint})))]
               (anchor/make! dir latest (java.time.Instant/now)))
      "sign" (let [f (or (first pos) (throw (ex-info "kajero anchor sign needs FILE" {:reason :kajero/usage})))
                   k (or (one flags :key) (throw (ex-info "kajero anchor sign needs --key" {:reason :kajero/usage})))]
               (anchor/sign! f k))
      "verify" (let [_ (when witnesses-file
                         (refuse-witness-checkpoint-key! (:pubkey (read-pin)) (slurp witnesses-file)))
                     {:keys [witnesses warnings]}
                     (if witnesses-file
                       (anchor/prepare (slurp witnesses-file) (some-> (getenv "KAJERO_ACTORS") slurp))
                       {:witnesses [] :warnings ["KAJERO_ANCHOR_WITNESSES names no witnesses file"]})
                     anchors (anchor/verify-dir dir witnesses)]
                 (exit-unless {:dir dir :witnesses (mapv #(select-keys % [:name :fingerprint]) witnesses)
                               :warnings warnings :anchors anchors}
                              (and (seq anchors) (every? (comp empty? :problems) anchors)))))))

(defn anchor-command
  "The result of the anchor command args (the words after `anchor`), see
   `run-anchor`."
  [getenv args]
  (run-anchor getenv (parse (cons "anchor" args))))

(defn key-generate!
  "Writes a new composite checkpoint key to the new file `file`,
   rw------- from the start, and returns {:file :public-key :fingerprint},
   the public key line to pin as KAJERO_CHECKPOINT_PUBKEY. Refuses with
   :kajero/key-exists when anything is at `file`, a symbolic link
   included."
  [file]
  (let [scheme composite/mldsa87-ecdsa-p384-sha512
        p (.toPath (io/file file))]
    (when (java.nio.file.Files/exists p (into-array java.nio.file.LinkOption [java.nio.file.LinkOption/NOFOLLOW_LINKS]))
      (throw (ex-info (str file " exists already") {:reason :kajero/key-exists})))
    (let [{sk :private-key pk :public-key} (composite/generate-key scheme)]
      (try
        (try (composite/write-private-key! scheme (str file) sk)
             (catch clojure.lang.ExceptionInfo e
               (if (= :briko.fs/exists (:type (ex-data e)))
                 (throw (ex-info (str file " exists already") {:reason :kajero/key-exists} e))
                 (throw e))))
        {:file (str file)
         :public-key (signers/public-key-line pk checkpoint/signature-namespace)
         :fingerprint (signers/fingerprint pk)}
        (finally (java.util.Arrays/fill ^bytes sk (byte 0)))))))

(defn- run-key
  "The result of the parsed key command, which opens no notebook."
  [[_ pos]]
  (key-generate! (or (first pos) (throw (ex-info "kajero key generate needs FILE" {:reason :kajero/usage})))))

(defn- run-store
  "The result of `kajero store migrate`, on the notebook the environment
   names, opened as a bare store."
  [getenv [_ _ flags]]
  (let [s (store/open (assoc (env-notebook getenv) :read-only? (not (:apply flags))))]
    (try (layout/migrate! s {:dry-run? (not (:apply flags))})
         (finally (when-let [c (:conn s)] (.close ^java.sql.Connection c))))))

(defn- open-side
  "{:store :checkpoints} of the sync side `p`: an S3 location
   (s3://bucket/prefix) as a kajero.blob-store over the bucket with its
   checkpoints under <prefix>/checkpoints/, else a directory or SQLite
   notebook (see notebook-path) with its checkpoints beside it."
  [getenv p {:keys [read-only? must-exist?]}]
  (if (s3/location? p)
    (let [cfg (s3/config getenv p)]
      {:store (blob-store/open (s3/bucket cfg) {:read-only? read-only? :parallelism (:parallelism cfg)})
       :checkpoints (s3/bucket cfg "checkpoints/")
       :uploads (:upload-parallelism cfg)})
    (let [o (notebook-path p must-exist?)]
      {:store (store/open (assoc o :read-only? read-only?))
       :checkpoints (blob/directory (checkpoint/beside o))})))

(defn- run-sync
  "The result of `kajero sync FROM TO`. A sync to or from an S3 location
   also carries FROM's newest checkpoint, after the records, unless
   --selector copies a part: FROM's checkpoint covers records the part
   leaves behind, so TO would report them missing under it."
  [getenv [_ [from to] flags]]
  (when-not (and from to)
    (throw (ex-info "kajero sync needs FROM and TO" {:reason :kajero/usage})))
  (let [actors (or (getenv "KAJERO_ACTORS")
                   (throw (ex-info "KAJERO_ACTORS must name the actors file signatures are checked against"
                                   {:reason :kajero/no-actors})))
        dry-run? (boolean (:dry-run flags))
        selector (some-> (one flags :selector) k/check-bare-selector!)
        src (open-side getenv from {:read-only? true :must-exist? true})
        dst (open-side getenv to {:read-only? dry-run? :must-exist? false})]
    (try
      (let [bucket? (and (nil? selector) (some s3/location? [from to]))
            ;; chosen before sync! lists the records, see sync-checkpoint!
            newest (when bucket? (replica/newest-checkpoint (:checkpoints src)))
            result (replica/sync! (:store src) (:store dst) (verify/verifier actors)
                                  (cond-> {:dry-run? dry-run? :allow-unsigned? (boolean (:allow-unsigned flags))
                                           ;; only a bucket is written to from several threads
                                           :parallelism (:uploads dst)}
                                    selector (assoc :select #(k/selected-entries % actors selector))))]
        (if (and (not (:refused result)) bucket?)
          (assoc result :checkpoint (replica/sync-checkpoint! (:checkpoints src) (:checkpoints dst) newest {:dry-run? dry-run?}))
          result))
      (finally
        (doseq [s [(:store src) (:store dst)]] (when-let [c (:conn s)] (.close ^java.sql.Connection c)))))))

(defn- run-recheck
  "The result of `kajero recheck list|due|run` on nb, under the
   re-check configuration the notebook was opened with."
  [nb command flags]
  (let [cfg (:rechecks nb)
        need-cfg #(or cfg (throw (ex-info "KAJERO_RECHECKS names no re-check configuration"
                                          {:reason :kajero/no-recheck-config})))]
    (case (second (:path command))
      "list" (recheck/listing cfg false)
      "due" (let [plan (scheduler/plan (scheduler/context nb (need-cfg) {}))]
              (update plan :due (fn [due] (mapv #(-> %
                                                     (select-keys [:entry :revision :argv :overdue-ms])
                                                     (assoc :check (get-in % [:check :id])))
                                                due))))
      "run" (let [cfg (need-cfg)
                  only (some->> (seq (get flags :entry)) (map #(k/resolve-id nb %)) set)]
              (scheduler/check-actor! nb cfg [(env "KAJERO_ACTOR")])
              (let [results (scheduler/tick! (scheduler/context nb cfg {:limiter (limits/limiter (limits/budgets env))})
                                             only)]
                (with-meta {:runs results}
                  {:kajero/exit (if (every? #(#{:held :failed} (:outcome %)) results) 0 1)}))))))

(defn- run-notebook
  "The result of the parsed notebook command on nb."
  [nb [command pos flags]]
  (case (first (:path command))
    "search" (k/search! nb nil (str/join " " pos))
    "get" (k/open! nb nil (first pos))
    "history" (k/history nb (first pos))
    "labels" (k/labels nb)
    "write" (k/write! nb (merge (writer) {:title (first pos) :body (one flags :body)
                                          :labels (labels-of flags) :evidence (get flags :evidence)}
                                (data-of flags)))
    "revise" (k/revise! nb (first pos) (merge (writer) {:base (one flags :base) :bases (get flags :bases)
                                                        :title (one flags :title)
                                                        :body (one flags :body) :labels (labels-of flags)
                                                        :evidence (get flags :evidence)}
                                              (data-of flags)
                                              (partial-of flags)))
    "observe" (k/observe! nb (first pos) (merge (writer) {:outcome (second pos) :revision (one flags :revision)
                                                          :evidence (get flags :evidence)
                                                          :selector (one flags :selector)}))
    "observe-many" (let [f (first pos)
                         items (data/read-edn (if (or (nil? f) (= "-" f)) (slurp *in*) (slurp f)))]
                     (k/observe-many! nb (assoc (writer) :observations items)))
    "retire" (k/retire! nb (first pos) (merge (writer) {:base (one flags :base) :reason (one flags :reason)
                                                        :evidence (get flags :evidence)}))
    "restore" (k/restore! nb (first pos) (merge (writer) {:base (one flags :base) :evidence (get flags :evidence)}))
    "link" (let [[source type target] pos]
             (k/link! nb (merge (writer) {:source source :type type :target target})))
    "migrate" (k/migrate! nb (first pos) (assoc (writer) :dry-run? (= "dry-run" (second pos))))
    "usage" (usage-report nb (get flags :since) (get flags :min))
    "checkpoint" (k/checkpoint-status nb)
    "recheck" (run-recheck nb command flags)
    "store" (store-check nb)
    "verify-citations" (let [result (k/verify-citations nb (into [] (mapcat provenance/split-list) pos))]
                         (with-meta result {:kajero/exit (if (:intact? result) 0 1)}))))

(defn run-command
  "The result of the notebook command args (its words, positionals and
   options) on nb, which a caller holding raw args opened itself; `-main`
   parses before it opens a notebook and calls `run-notebook`."
  [nb args]
  (run-notebook nb (parse args)))

(defn- run-env-notebook
  "Runs the parsed notebook command on the notebook the environment names,
   prints its result and returns it."
  [parsed]
  (let [store {:dir (env "KAJERO_DIR") :path (or (env "KAJERO_DB") "notes.db")}
        _ (when (= ["store" "verify"] (:path (first parsed))) (env-notebook env))
        nb (k/notebook (assoc store
                              :signing (keyword (or (env "KAJERO_SIGNING") "optional"))
                              :actors (env "KAJERO_ACTORS")
                              :tik-root (env "KAJERO_TIK_ROOT")
                              :evidence-config (env "KAJERO_EVIDENCE")
                              :rechecks (recheck-config/from-env env)
                              ;; a one-shot command has no later read to show a
                              ;; verdict in, so only --verify waits for one
                              :tik-verify (if (get (nth parsed 2) :verify) :sync :background)
                              ;; reading checkpoints needs no signing key, and
                              ;; only KAJERO_CHECKPOINT_PUBKEY pins the key they
                              ;; are read under
                              :checkpoint (checkpoint/settings #(when-not (= "KAJERO_CHECKPOINT_KEY" %) (env %)) store)
                              :anchors (anchor/settings env store)))]
    (try (let [r (run-notebook nb parsed)]
           (print (kp/pretty r))
           (flush)
           r)
         (finally (k/close! nb)))))

(defn- run-bare
  "Runs `kajero store migrate` or `kajero sync`, which open bare stores,
   never a notebook with an index or checkpoints; prints and returns the
   result."
  [parsed]
  (let [result (if (= ["sync"] (:path (first parsed))) (run-sync env parsed) (run-store env parsed))]
    (print (kp/pretty result))
    (flush)
    result))

(defn -main
  "kajero <command>: one command on the notebook, or a skill command, printed as EDN."
  [& args]
  (try
    ;; the arguments are read before any notebook is opened, so a mistyped
    ;; command line never creates or touches one
    (let [parsed (parse args)]
      (case (first (:path (first parsed)))
        ;; a skill command reads no notebook, so it opens none
        "skill"
        (let [result (run-skill env skills/served parsed)]
          (print (kp/pretty result))
          (flush)
          (shutdown-agents)
          (when (= 1 (:kajero/exit (meta result)))
            (System/exit 1)))
        ;; nor does an anchor command: anchors live beside the notebook
        "anchor"
        (let [result (run-anchor env parsed)]
          (print (kp/pretty result))
          (flush)
          (shutdown-agents)
          (when (= 1 (:kajero/exit (meta result)))
            (System/exit 1)))
        ;; nor does a key command: the key is a file of its own
        "key"
        (do (print (kp/pretty (run-key parsed)))
            (flush)
            (shutdown-agents))
        ;; nor does a token command: the token store lives outside it
        "token"
        (do (print (kp/pretty (run-token env parsed)))
            (flush)
            (shutdown-agents))
        (let [result (if (#{["sync"] ["store" "migrate"]} (:path (first parsed)))
                       (run-bare parsed)
                       (run-env-notebook parsed))]
          (shutdown-agents)
          ;; verify-citations, store verify and sync exit 1 when what they
          ;; check does not hold
          (when (= 1 (:kajero/exit (meta result)))
            (System/exit 1)))))
    (catch clojure.lang.ExceptionInfo e
      (binding [*out* *err*]
        (println (ex-message e))
        (when-let [current (:current (ex-data e))] (println "current revision:" current))
        (when-let [hs (:heads (ex-data e))] (println "heads:" (str/join " " hs)))
        (when-let [ps (:problems (ex-data e))] (print (kp/pretty ps)) (flush)))
      (System/exit 1))))

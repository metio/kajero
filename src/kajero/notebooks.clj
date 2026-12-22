;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.notebooks
  "Several notebooks served by one process, named in the file
   KAJERO_NOTEBOOKS names:

     {:kajero/notebooks 1
      :notebooks [{:name \"metio\"
                   :dir \"/srv/kajero/metio/notes\"
                   :actors \"/srv/kajero/metio/allowed_signers\"
                   :mcp-tokens \"/srv/kajero/metio/mcp-tokens.edn\"}
                  {:name \"metio-security\" ...}]}

   A notebook is the isolation boundary (docs/decisions/0004): each one
   has its own store, actors file, token store, usage counts and
   checkpoints, and the server keeps its index and caches apart. So the
   file is refused when two notebooks would share any of those files, or
   when one of them lies inside another notebook's: a shared actors file
   would let a key granted for one notebook sign into the other, a shared
   token store would let one notebook's token in on the other, and a
   store inside another store's directory would be copied with it.

   Each key of a notebook stands for the variable a single-notebook
   server reads (`variables`), so a notebook is configured exactly as a
   server of one notebook is, without a second set of meanings. A
   notebook reads its variables only from its own map, never from the
   process: a variable a notebook leaves out is unset for it. The process
   environment keeps the settings of the server as a whole - its address,
   TLS, the OIDC login and its allow-list, rate limits, logs, metrics -
   and the server refuses to start when it also sets a notebook's
   variable, since that variable would otherwise mean one notebook to the
   operator and none to the server.

   The file decides which directories the server reads and writes, so it
   must belong to the service user and be writable by nobody else, like
   the token store and the users file."
  (:require [briko.fs :as bfs]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [kajero.checkpoint :as checkpoint]
            [kajero.usage :as usage]
            [malli.core :as m]
            [malli.error :as me])
  (:import (java.io File)
           (java.nio.file Files LinkOption NoSuchFileException Path)))

(set! *warn-on-reflection* true)

(def name-pattern
  "What a notebook's name may be: lower-case letters, digits and dashes,
   starting with a letter or digit, at most 63 characters. It appears in
   every path of the notebook (/n/<name>/), so it needs no escaping.
   Anchored, since malli's :re finds the pattern anywhere in the text."
  #"^[a-z0-9][a-z0-9-]{0,62}$")

(def variables
  "The variable of a single-notebook server each key of a notebook stands
   for."
  {:dir "KAJERO_DIR"
   :db "KAJERO_DB"
   :actors "KAJERO_ACTORS"
   :signing "KAJERO_SIGNING"
   :tik-root "KAJERO_TIK_ROOT"
   :evidence "KAJERO_EVIDENCE"
   :checkpoint-key "KAJERO_CHECKPOINT_KEY"
   :checkpoint-pubkey "KAJERO_CHECKPOINT_PUBKEY"
   :checkpoint-dir "KAJERO_CHECKPOINT_DIR"
   :checkpoint-interval "KAJERO_CHECKPOINT_INTERVAL"
   :checkpoint-writes "KAJERO_CHECKPOINT_WRITES"
   :checkpoint-keep "KAJERO_CHECKPOINT_KEEP"
   :actor "KAJERO_ACTOR"
   :key "KAJERO_KEY"
   :mcp-tokens "KAJERO_MCP_TOKENS"
   :mcp-actor "KAJERO_MCP_ACTOR"
   :mcp-key "KAJERO_MCP_KEY"
   :spiffe-bundle "KAJERO_SPIFFE_BUNDLE"
   :spiffe-principals "KAJERO_SPIFFE_PRINCIPALS"
   :spiffe-audience "KAJERO_SPIFFE_AUDIENCE"
   :oidc-users "KAJERO_OIDC_USERS"
   :rechecks "KAJERO_RECHECKS"})

(def notebook-only
  "The variables that belong to one notebook and that a server of several
   notebooks refuses to find in its process environment. The single
   bearer token of KAJERO_MCP_TOKEN_FILE is among them: a server of
   several notebooks admits only per-agent tokens, each bound to the one
   notebook whose token store holds it. KAJERO_OIDC_USERS is not: in the
   process it names who may log in at all, in a notebook who may read
   that notebook."
  (-> (set (vals variables))
      (disj "KAJERO_OIDC_USERS")
      (conj "KAJERO_MCP_TOKEN_FILE")))

(def ^:private path-string [:string {:min 1 :max 4096}])

(def ^:private positive [:int {:min 1 :max 999999999}])

(def notebook-schema
  "The shape of one notebook."
  [:map {:closed true}
   [:name [:re name-pattern]]
   [:dir {:optional true} path-string]
   [:db {:optional true} path-string]
   [:actors path-string]
   [:signing {:optional true} [:enum :optional :required]]
   [:tik-root {:optional true} path-string]
   [:evidence {:optional true} path-string]
   [:checkpoint-key {:optional true} path-string]
   [:checkpoint-pubkey {:optional true} path-string]
   [:checkpoint-dir {:optional true} path-string]
   [:checkpoint-interval {:optional true} positive]
   [:checkpoint-writes {:optional true} positive]
   [:checkpoint-keep {:optional true} positive]
   [:actor {:optional true} [:re #"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"]]
   [:key {:optional true} path-string]
   [:mcp-tokens {:optional true} path-string]
   [:mcp-actor {:optional true} [:re #"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"]]
   [:mcp-key {:optional true} path-string]
   [:spiffe-bundle {:optional true} path-string]
   [:spiffe-principals {:optional true} path-string]
   [:spiffe-audience {:optional true} [:string {:min 1 :max 2048}]]
   [:oidc-users {:optional true} path-string]
   [:rechecks {:optional true} path-string]])

(def schema
  "The shape of the file of notebooks."
  [:map {:closed true}
   [:kajero/notebooks [:= 1]]
   [:notebooks [:vector {:min 1 :max 256} notebook-schema]]])

(defn- refuse!
  [message & [data]]
  (throw (ex-info message (assoc data :reason :kajero/bad-notebooks))))

(defn- path-of ^Path [p] (.toPath (File. (str p))))

(defn- check-file!
  "Refuses the file of notebooks unless it and its directory belong to
   this user and nobody else may write them."
  [path]
  (when-not (Files/exists (path-of path) (make-array LinkOption 0))
    (refuse! (str "notebooks file " path " does not exist") {:path (str path)}))
  (when-let [problem (bfs/ownership-problem (str path) {:type :file})]
    (refuse! (str "notebooks file " path " cannot be trusted: " (name problem)) {:path (str path)}))
  (when-let [dir (.getParent (.toAbsolutePath (path-of path)))]
    (when-let [problem (bfs/ownership-problem (str dir) {:type :directory})]
      (refuse! (str "the directory of notebooks file " path " cannot be trusted: " (name problem))
               {:path (str path)}))))

(defn parse
  "The notebooks of the EDN text `text`, read from `path`, checked
   against `schema`, each with exactly one store, the names distinct."
  [path text]
  (let [v (try (edn/read-string {:readers {} :default (fn [tag _] (throw (ex-info (str "unknown tag " tag) {})))} text)
               (catch Exception e
                 (refuse! (str "notebooks file " path " is not readable EDN: " (ex-message e)) {:path (str path)})))]
    (when-let [errors (some-> (m/explain schema v) me/humanize)]
      (refuse! (str "notebooks file " path " does not fit its schema: " (pr-str errors))
               {:path (str path) :errors errors}))
    (doseq [{nb-name :name :keys [dir db]} (:notebooks v)]
      (when-not (= 1 (count (remove nil? [dir db])))
        (refuse! (str "notebook " nb-name " needs exactly one of :dir and :db") {:notebook nb-name})))
    (let [names (map :name (:notebooks v))]
      (when-not (= (count names) (count (set names)))
        (refuse! (str "notebooks file " path " names a notebook twice") {:path (str path)})))
    (:notebooks v)))

(defn env-of
  "The environment of the notebook `spec` as a function of a variable's
   name: a variable of `variables` from the notebook's own map, unset
   when the map leaves it out, and every other variable from `process`."
  [spec process]
  (let [by-variable (into {} (map (fn [[k v]] [v k])) variables)]
    (fn [variable]
      (if-let [k (by-variable variable)]
        (let [v (get spec k)]
          (cond (nil? v) nil
                (keyword? v) (name v)
                :else (str v)))
        (process variable)))))

(defn- canonical
  "The absolute path `p` names with every link of its existing part
   resolved, so two spellings of one file compare equal."
  ^String [p]
  (.getCanonicalPath (.getAbsoluteFile (io/file (str p)))))

(defn- within?
  "Whether the canonical path `a` is `b` or lies inside it."
  [^String a ^String b]
  (or (= a b) (str/starts-with? a (str b File/separator))))

(defn- same-file?
  "Whether `a` and `b` exist and are one file, as a hard link makes two
   paths of one file."
  [a b]
  (try (Files/isSameFile (path-of a) (path-of b))
       (catch NoSuchFileException _ false)
       (catch java.io.IOException _ false)))

(defn owned-paths
  "The files and directories that belong to the notebook of `spec`, whose
   environment is `env`, as [what path]: its store, its usage counts
   beside a flat-file store, its checkpoints, its actors file, its
   token store and its principal map. A SPIFFE bundle is left out: it
   holds the public keys of a trust domain, which notebooks may share,
   while what an SVID may do is decided by each notebook's own audience
   and principal map."
  [spec env]
  (let [store {:dir (env "KAJERO_DIR") :path (env "KAJERO_DB")}
        ck (checkpoint/settings env store)]
    (cond-> []
      (:dir spec) (conj ["store" (:dir spec)] ["usage counts" (str (usage/beside (:dir spec)))])
      (:db spec) (conj ["store" (:db spec)])
      (:dir ck) (conj ["checkpoints" (:dir ck)])
      (:actors spec) (conj ["actors file" (:actors spec)])
      (:mcp-tokens spec) (conj ["token store" (:mcp-tokens spec)])
      (:spiffe-principals spec) (conj ["principal map" (:spiffe-principals spec)]))))

(defn check-apart!
  "Refuses `notebooks`, as [{:name :paths [[what path] ...]}], when a path
   of one notebook is a path of another, lies inside one, or is the same
   file under another name."
  [notebooks]
  (let [rows (for [{nb-name :name :keys [paths]} notebooks
                   [what p] paths]
               {:notebook nb-name :what what :path p :canonical (canonical p)})]
    (doseq [a rows
            b rows
            :when (not= (:notebook a) (:notebook b))
            :when (or (within? (:canonical a) (:canonical b)) (same-file? (:path a) (:path b)))]
      (refuse! (str "notebook " (:notebook a) " and notebook " (:notebook b) " must not share files: the "
                    (:what a) " " (:path a) " of " (:notebook a) " is or lies in the " (:what b) " " (:path b)
                    " of " (:notebook b))
               {:notebooks [(:notebook a) (:notebook b)]}))))

(defn check-process!
  "Refuses a process environment `process` that sets a variable of one
   notebook beside KAJERO_NOTEBOOKS."
  [process]
  (when-let [set-vars (seq (sort (filter process notebook-only)))]
    (refuse! (str "KAJERO_NOTEBOOKS configures every notebook; the process environment must not also set "
                  (str/join ", " set-vars) ", which belongs in a notebook's entry")
             {:variables (vec set-vars)})))

(defn read-config
  "The notebooks the file `path` names, for the process environment
   `process`, as [{:name :spec :env}], every check of this namespace
   passed: the file is trusted, fits the schema, the process sets no
   notebook's variable, and no two notebooks share a file."
  [path process]
  (check-process! process)
  (check-file! path)
  (let [specs (parse path (String. (Files/readAllBytes (path-of path)) "UTF-8"))
        notebooks (mapv (fn [spec] {:name (:name spec) :spec spec :env (env-of spec process)}) specs)]
    (check-apart! (map (fn [{nb-name :name :keys [spec env]}] {:name nb-name :paths (owned-paths spec env)}) notebooks))
    notebooks))

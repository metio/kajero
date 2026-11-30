;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.skills
  "The agent skills the MCP server serves through the MCP Skills extension
   (io.modelcontextprotocol/skills): a catalog read from the classpath,
   built and served by briko.skill-catalog, and the signature over each
   manifest.

   A catalog holds every file's bytes in memory, keyed by its exact
   skill:// URI. A read looks its URI up and never touches a file system,
   so a URI with .., an absolute or encoded path, or anything the build
   did not stage names nothing and is refused.

   The signature is the shared skill-manifest-v1 format of tik and kajero,
   signed and verified by briko.skill-manifest: an SSHSIG over the
   manifest's canonical bytes under the namespace kajero-skill-manifest,
   made with the key of the actor the server writes as, and carried in the
   entry's _meta under wtf.metio/skill-manifest. A server without a key
   says so there.

   The build stages skills/<name>/... onto the classpath as
   kajero-skills/<name>/... with an index naming every file
   (briko.skill-catalog.tree/stage!), because neither a jar nor a native
   image can list a directory of resources. The server reads only the
   files the index names, so what it serves is exactly what the build
   staged. A skill holding a symbolic link, anything but regular files and
   directories, or a path briko.skill-manifest/valid-relative-path?
   refuses fails the build."
  (:require [briko.skill-catalog :as sc]
            [briko.skill-catalog.tree :as tree]
            [briko.skill-manifest :as sm]
            [clojure.java.io :as io]
            [clojure.string :as str]))

(def meta-key
  "The _meta key of the manifest signature on a skill entry."
  sm/meta-key)

(def signature-namespace
  "The ssh-keygen -Y namespace of manifest signatures, so a manifest
   signature never passes as a record, checkpoint or tik signature."
  "kajero-skill-manifest")

(def resource-root
  "The classpath directory the build stages the skills in; build.clj
   names the same directory."
  "kajero-skills")

(def max-file-bytes
  "Claude Code loads a skill only while every text file is at most 100 KB."
  100000)

(def max-skill-bytes
  "Claude Code loads a skill only while its files add up to at most 400 KB."
  400000)

(def limits
  "The bounds a skill is built, signed and verified under: Claude Code's
   per-file and per-skill sizes, and at most 256 files."
  {:max-files 256 :max-file-bytes max-file-bytes :max-skill-bytes max-skill-bytes})

;; ------------------------------------------------------------ the catalog

(defn catalog
  "The briko.skill-catalog catalog of {skill {relative path bytes}} under
   `limits`: per skill its entry, and per URI the file to serve."
  [skills]
  (sc/catalog skills limits))

(def ^:private read-bounds
  "The bounds files are read under: no file larger than a skill may
   serve."
  {:max-file-bytes max-file-bytes})

(defn from-directory
  "The catalog of a skills/ directory of the repository."
  [skills-dir]
  (catalog (tree/read-tree skills-dir read-bounds)))

(defn from-classpath
  "The catalog the build staged onto the classpath of `loader` (the
   context class loader by default), or nil when the classpath holds
   none, as in a checkout run without the build. An index naming a file
   the classpath does not hold is refused."
  ([] (from-classpath (.getContextClassLoader (Thread/currentThread))))
  ([^ClassLoader loader]
   (let [read-resource (tree/classpath-reader loader read-bounds)]
     (when-let [index (tree/read-staged-index resource-root read-resource)]
       (catalog (tree/read-staged index resource-root read-resource))))))

(def served
  "The catalog of the classpath, read on first use: at run time, so the
   native binary reads the resources it registered."
  (delay (from-classpath)))

(defn sizes
  "Per skill, every file's size and the total, for the size gate."
  [{:keys [files skills]}]
  (into (sorted-map)
        (for [{:keys [skill resources]} skills]
          [skill {:files (into (sorted-map) (for [{:keys [uri size]} resources]
                                              [(subs uri (count (sm/skill-uri skill ""))) size]))
                  :total (reduce + (map :size resources))
                  :text? (every? #(some? (:text (get files (:uri %)))) resources)}])))

;; --------------------------------------------------------------- manifest

(defn canonical-bytes
  "The skill-manifest-v1 canonical bytes of a skill entry (see
   briko.skill-manifest/canonical-bytes). Refuses an entry the format
   cannot write unambiguously, or one beyond `limits`."
  ^bytes [entry]
  (sm/canonical-bytes entry limits))

(defn sign-entry
  "The _meta value of the signature over `entry` by `writer`
   {:actor :key}: signed when the writer has both, else marked unsigned
   with the reason."
  [entry {:keys [actor key]}]
  (update-keys
   (cond
     (not key) (sm/unsigned "the server has no signing key")
     (str/blank? actor) (sm/unsigned "the server has a signing key but no actor to sign as")
     :else (try
             (sm/sign entry {:key-file key :actor actor :namespace signature-namespace :limits limits})
             (catch Exception e
               (sm/unsigned (str "signing failed: " (ex-message e))))))
   keyword))

(defn signed-entries
  "Every skill entry of `catalog` carrying `writer`'s signature in _meta,
   as skills/list lists them."
  [catalog writer]
  (mapv (fn [skill]
          (let [entry (sc/entry skill)]
            (assoc entry :_meta {meta-key (sign-entry entry writer)})))
        (:skills catalog)))

(defn- reason
  "The reason kajero names for a verdict of briko.skill-manifest/verify
   that is not :verified."
  [{:keys [verdict] :as v} actors?]
  (case verdict
    :missing :no-signature
    :unsigned :unsigned
    :wrong-namespace :wrong-namespace
    :malformed (case (:code v)
                 :unknown-format :wrong-format
                 :no-actor-or-signature :bad-signature
                 :bad-manifest)
    (:bad-signature :unchecked) (if actors? verdict :no-actors)))

(defn verify-entry
  "Whether the skill entry `entry` carries a manifest signature that
   verifies under the allowed-signers file `actors`, as
   {:verified? :actor :reason}. :reason names why it does not verify:
   :no-signature, :unsigned, :wrong-format, :wrong-namespace,
   :bad-manifest (a manifest the format refuses: a path with . or .., a
   skill without its SKILL.md, a file of another skill, beyond `limits`),
   :no-actors, :bad-signature, or :unchecked when no reader could judge
   the key. Keys may be keywords or strings, as JSON reads them."
  [actors entry]
  (let [f (some-> actors str io/file)
        actors? (boolean (and f (.isFile f)))
        v (sm/verify (if actors? (slurp f :encoding "UTF-8") "") entry
                     {:namespaces #{signature-namespace} :limits limits})]
    (if (= :verified (:verdict v))
      {:verified? true :actor (:actor v)}
      {:verified? false :actor (:actor v) :reason (reason v actors?)})))

(defn verify-files
  "The manifest resources of `entry` whose bytes, as `read-bytes` returns
   them for a path relative to the skill's root, are missing or differ in
   digest or size; empty when every file matches."
  [entry read-bytes]
  (let [{:keys [uri resources]} entry
        root (subs uri 0 (inc (str/last-index-of uri "/")))]
    (vec (for [{r-uri :uri :keys [digest size]} resources
               :let [path (when (str/starts-with? r-uri root) (subs r-uri (count root)))
                     ^bytes b (when (sm/valid-relative-path? path) (read-bytes path))]
               :when (not (and b (= size (alength b)) (= digest (sm/digest b))))]
           {:uri r-uri :reason (if b :mismatch :missing)}))))

;; ------------------------------------------------------------ the protocol

(defn instructions
  "The server instructions naming each skill's SKILL.md URI, for clients
   that read resources but not the extension; nil without a skill."
  [{:keys [skills]}]
  (when (seq skills)
    (str "kajero serves its agent skill" (when (next skills) "s") " as MCP resources: "
         (str/join ", " (map (fn [{:keys [skill uri]}] (str skill " at " uri)) skills))
         ". Read the SKILL.md with resources/read before using the kajero tools; it describes"
         " the selector grammar and how to write, revise and observe entries.")))

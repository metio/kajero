;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.mcp
  "An MCP server over stdio and on /mcp: the notebook's reads and writes as
   tools.

   Over stdio, writes name the actor of KAJERO_ACTOR and, with KAJERO_KEY
   set, are signed with that key; on /mcp they name the actor the request's
   bearer token maps to (see kajero.tokens), so every write an agent makes
   through the server is its own record. A refusal answers as a tool error with its reason, also sent
   as a warning log message, and a line the server can not read answers as
   a JSON-RPC error, so the session survives whatever the client sends.

   The server also serves the kajero agent skill through the MCP Skills
   extension (see kajero.skills): skills/list and skills/get for clients
   that declare support for it, and resources/list and resources/read for
   every client, so one without the extension still finds SKILL.md as an
   ordinary resource, named in the server instructions.

   briko answers the protocol (briko.mcp and its features): two eras side
   by side, the initialize handshake of 2024-11-05 to 2025-11-25 and
   revision 2026-07-28, in which each request carries its revision and the
   client's capabilities in its own _meta; the check of every call against
   its tool's input schema; logging; cancellation over stdio; the legacy
   sessions, whose ids are the usage sessions of kajero.usage; and the
   skill catalog (briko.skill-catalog). It reads and writes every message,
   on stdio and on /mcp alike: a message must hold exactly one JSON value
   of RFC 8259 in valid UTF-8 within max-message-bytes, text it refuses
   answers -32700 naming the rule in data.rule, and every hidden code point
   in an answer is written as \\uXXXX."
  (:require [briko.digest :as digest]
            [briko.json :as bj]
            [briko.mcp :as rpc]
            [briko.loopback :as loopback]
            [briko.mcp.http :as http]
            [briko.mcp.inflight :as inflight]
            [briko.mcp.logging :as logging]
            [briko.mcp.session :as session]
            [briko.mcp.stdio :as stdio]
            [briko.skill-catalog :as sc]
            ;; briko.json resolves cheshire when first used; requiring it
            ;; here loads it when the native image is built
            [cheshire.core]
            [cheshire.factory]
            [clojure.string :as str]
            [kajero.anchor :as anchor]
            [kajero.checkpoint :as checkpoint]
            [kajero.core :as k]
            [kajero.data :as data]
            [kajero.limits :as limits]
            [kajero.log :as log]
            [kajero.metrics :as metrics]
            [kajero.print :as kp]
            [kajero.recheck :as recheck]
            [kajero.recheck.config :as recheck-config]
            [kajero.scans :as scans]
            [kajero.signature :as signature]
            [kajero.skills :as skills]
            [kajero.tokens :as tokens])
  (:import (java.nio.charset StandardCharsets)
           (java.util Base64)))

(def ^:private entry-arg {:entry {:type "string" :description "The entry id"}})

(def ^:private labels-arg
  {:labels {:type "object" :additionalProperties {:type "string"}
            :description "Labels as key/value pairs, for example {\"kind\": \"gotcha\", \"system\": \"calico\"}"}})

(def ^:private evidence-arg
  {:evidence {:type "array" :items {:type "string"}
              :description "What backs the record: a command and its output, a commit, a URL, or tik:<ticket id> for a tik ticket, which is checked against the tik store"}})

(def ^:private data-arg
  {:data_edn {:type "string"
              :description "Structured data as EDN, for example [{:host \"w-1\" :cpus 8}]. A list of maps shows as a table on the pages. An entry labelled kind=schema holds a malli schema here, such as [:vector [:map [:host :string] [:cpus :int]]]; label an entry schema=<that entry> to have its data checked against it."}})

(def page-limits
  "How many items one page of a paging tool holds - summaries of
   kajero_search, records of kajero_history, label pairs of kajero_labels,
   entries of a kajero_migrate dry run: :default when the call names no
   limit, and never more than :max. The bound keeps one answer within the
   server's heap however large the notebook or the entry grows; a reader
   of more items pages with the cursor."
  {:default 100 :max 500})

(def list-max
  "The most items an answer that does not page shows of one list that
   grows with an entry's records or with the notebook: the links,
   corrections, missed searches, tickets, evidence checks and schema users
   of kajero_get, and the similar entries of kajero_write. A longer list
   is cut, and the answer names under truncated how long it is and which
   paging call reads all of it."
  100)

(def ^:private paging-args
  {:limit {:type "integer"
           :description (str "How many items a page holds at most: 1 to " (:max page-limits)
                             ", " (:default page-limits) " if left out")}
   :cursor {:type "string"
            :description "The next_cursor of the previous page of the same call, to read the page after it"}})

(defn- paging-text
  "What a tool description says about paging the `items` it answers."
  [items]
  (str "An answer holds at most limit " items " (default " (:default page-limits) ", at most " (:max page-limits)
       "); next_cursor, present only when more follow, asks for the next page: send it back unchanged with the same arguments."))

(def tools
  [{:name "kajero_search"
    :description (str "Entries a selector picks, as summaries. With text terms the best match comes first: a match in the title counts most, then labels, body and data, and each summary carries its score and, per term, the field it matched in with the text around it, so you can judge a hit without reading the entry. Results are ordered by rank = score + min(citations, 3), where citations counts the entries whose current revision names the result as [[<id>]] in its body or links to it by see-also (supersedes and contradicts links, self-references and citers that are retired or superseded by an entry that is not retired do not count); cite the entries your write built on as [[<id>]]. Without text terms, most recently changed first. Selector terms, all of which must hold, each optionally prefixed `not`: label:key, label:key=value, data:field, data:field=value (a dotted field walks the entry's data through maps and into every map of a list, as in data:hosts.domain=x; terms about one list must hold in the same element, and each result carries the deepest matching elements as rows), actor=name, ticket=<tik ticket id>, path=<repository path> (the title, body or evidence names that file; one path ending with the other at a segment boundary counts, so path=helm-charts/x/templates/a.tpl finds an entry citing templates/a.tpl), link=<entry id> (linked to that entry in either direction), link:<type>=<entry id> (linked by supersedes, contradicts or see-also), schema-revision=<hash>, outdated-schema, disputed, stale, unsigned (the current revision carries no signature), bad-signature (it carries one that does not verify against the actors file), unverified (either), superseded (by an entry that is not retired), forked (several heads: revisions written on the same base by copies that were apart; a revision naming every head as bases resolves it), retired, missed (entries whose current revision a search missed: they need better titles or labels), missing-records (a record of the entry that the latest signed checkpoint held is gone from the store; see kajero_checkpoint), unanchored (a record of the entry verifies under a retired key but is not in the anchor made when the key was retired, so it may be dated back: a suspicion, not a bad signature; refused while the anchors can not tell, see backdating in kajero_checkpoint), coverage (kind=coverage entries: which questions were asked, over what population, how and when - search coverage with the subject's labels before concluding from an empty result that nothing is known), never-returned (no search has returned the entry since the counting began; never-returned=YYYY-MM-DD since that day: its title or labels do not match how it is searched for), returned-unopened (searches returned it at least 3 times and no session opened it with kajero_get after any of them; returned-unopened=N for at least N: its title or summary does not match what it holds), ~text. Join terms with | to accept any of them, as in calico|coredns or label:kind=gotcha|label:kind=fact: use it when the wording is a guess, because two separate words must both match; the entries holding more of the alternatives rank first, and a data: term cannot be an alternative. Retired entries are left out unless the selector names retired. An empty selector picks every entry that is not retired. The server counts, per entry and day, how often a search returned it; it keeps no selector or query text, and a search with an empty selector or a usage term counts nothing. The counts never change the rank. "
                      "An answer is {entries, next_cursor}. " (paging-text "summaries") " Only the entries of a page count as returned.")
    :inputSchema {:type "object"
                  :properties (merge {:selector {:type "string"}} paging-args)}}
   {:name "kajero_get"
    :description (str "One entry: its current revision, body, labels, data (also as data_edn), evidence, standing, links, the observations a later one corrected (corrections), the tik tickets its records cite with their current stages, and, where the server checks them, what it found about cited Git commits, digest-pinned URLs and GitHub pull requests and issues (evidence-checks: verified, failed, unverifiable or pending, with a reason). A schema entry also lists the entries using it (used_by). links, corrections, missed, tickets, evidence-checks and used_by show at most the first " list-max " items each; a longer list is named under truncated with its total and the paging call that reads all of it. The server counts the read, and whether a search of this session returned the entry before it.")
    :inputSchema {:type "object" :properties entry-arg :required ["entry"]}}
   {:name "kajero_history"
    :description (str "Every revision, observation and link of an entry, oldest first (equal times by hash), with hashes and authors. An answer is {records, next_cursor}. " (paging-text "records"))
    :inputSchema {:type "object" :properties (merge entry-arg paging-args) :required ["entry"]}}
   {:name "kajero_verify_citations"
    :description "Check citations an answer gave, later: each is <entry>@<revision>, the entry's full id (or a prefix of at least 8 characters that fits one entry) and the full revision hash (sha256-...) that kajero_get or kajero_search returned as revision. Per citation, in the order given: status current (still the entry's current revision), superseded (a later revision exists; superseded-by names the revisions built on it and current-revision the current one), unknown-revision, unknown-entry, ambiguous-entry (the prefix fits several entries) or malformed; for a known revision also its signature verdict, its standing derived now from the observations of that revision, who wrote it and when, whether the entry is retired, and the entries not retired that supersede it. intact? is true when every citation is current, verified, undisputed, not retired, not superseded and not forked (a head of a forked entry reads current, with forked? and heads). Answers metadata only, never a title, body, label or data. At most 100 citations; a longer list is refused."
    :inputSchema {:type "object"
                  :properties {:citations {:type "array" :items {:type "string"}
                                           :description "Citations <entry>@<revision>, at most 100"}}
                  :required ["citations"]}}
   {:name "kajero_rechecks"
    :description "The re-checks this server runs. An entry names one in its labels: recheck=<check id>, plus one label recheck.<parameter>=<value> per parameter; the server's own actor (actor here) then runs the operator's program for that check on a schedule and records held or failed on the revision it checked, with the digest of the program's output as evidence. Only checks listed here run, and only with values that pass each parameter's rule (re: the whole value must match; enum: one of the values; max_length; a value starting with - is refused unless allow_dash). enabled false means this server runs none. A write whose labels name a check that would not run comes back with a warning saying why."
    :inputSchema {:type "object" :properties {}}}
   {:name "kajero_labels"
    :description (str "Every label in use with its count, ordered by key and value. Read it before writing, to reuse the labels others chose. An answer is {labels, next_cursor}, labels being {key {value count}}. " (paging-text "label pairs (one key with one value)"))
    :inputSchema {:type "object" :properties paging-args}}
   {:name "kajero_write"
    :description (str "Write a new entry about one topic. Returns its id, warnings for labels nobody used before, and existing entries that look the same (similar, at most " list-max "; a longer list is named under truncated) - revise one of those instead of keeping a duplicate. After a survey, write a kind=coverage entry with the subject's labels whose data names :question, :population, :method and :asked (YYYY-MM-DD), even when it found nothing. A write carrying a credential (a private key, an access token, a password in a URL) in its title, body, labels, data or evidence is refused as secret, naming the field and rule but never the value; replace it with a placeholder.")
    :inputSchema {:type "object"
                  :properties (merge {:title {:type "string"} :body {:type "string" :description "Markdown"}}
                                     labels-arg evidence-arg data-arg)
                  :required ["title" "labels"]}}
   {:name "kajero_revise"
    :description "Write a new revision of an entry. base must be its current revision; a stale base is refused with the current one, so re-read and retry. What is left out stays as it was. A forked entry (kajero_get shows forked? and its heads: revisions written on the same base by writers who had not seen each other) takes a revision only with bases naming every head; read each head with kajero_history, write the content that reconciles them, and pass any head as base. A revision is refused as secret when what it changes carries a credential. An entry too large to resend takes a partial change: data_patch_edn changes the current data in place, and body_edits and body_append change the current body; whole data_edn or body may not come with them."
    :inputSchema {:type "object"
                  :properties (merge entry-arg
                                     {:base {:type "string"}
                                      :bases {:type "array" :items {:type "string"}
                                              :description "for a forked entry: every head it has, from kajero_get"}
                                      :title {:type "string"} :body {:type "string"}
                                      :data_patch_edn {:type "string"
                                                       :description "Operations on the current data as an EDN vector, applied in order: [:assoc path value] sets, [:dissoc path] removes a map key or vector element, [:append path value] adds to the vector at path. A path is a vector of keys and indexes, for example [[:assoc [:hosts 0 :cpus] 16] [:append [:hosts] {:name \"w-2\"}]]. Where the data holds a vector, a path element may be a map that names one row by its values, as in [:assoc [:hosts {:name \"w-1\"} :cpus] 16]; it must match exactly one row, with the types the data holds: a keyword, which kajero_search shows as a plain string, is written as a keyword. [:append [] row] adds to data that is itself a vector. Every element before the last must exist. An operation that does not fit the data is refused as bad-patch and nothing is written."}
                                      :body_edits {:type "array"
                                                   :description "Exact-string replacements in the current body, applied in order; each old_text must occur exactly once."
                                                   :items {:type "object"
                                                           :properties {:old_text {:type "string"} :new_text {:type "string"}}
                                                           :required ["old_text" "new_text"]}}
                                      :body_append {:type "string" :description "Text added at the end of the current body, after body_edits."}}
                                     labels-arg evidence-arg data-arg)
                  :required ["entry" "base"]}}
   {:name "kajero_observe"
    :description "Record that you checked an entry's revision (the current one by default) and found it held or failed. Base it on a fresh check, never on having read the entry. A failed observation needs evidence and disputes the revision until a new revision answers it. To correct an earlier observation whose evidence or reasoning turned out wrong, pass its hash (from kajero_history) as corrects, with evidence saying what was wrong: the new outcome replaces its verdict, or withdrawn takes it back without a new one. The earlier observation stays in the history, marked corrected, and kajero_get lists it under corrections. Record missed when the entry was right but a search that should have found it did not, and a later route reached it: pass the selector that was run. A missed observation leaves held, failed and disputed alone; kajero_get lists it under missed, and the selector term missed picks entries whose current revision has one."
    :inputSchema {:type "object"
                  :properties (merge entry-arg
                                     {:outcome {:type "string" :enum ["held" "failed" "missed" "withdrawn"]}
                                      :selector {:type "string" :description "for missed: the selector that did not find the entry"}
                                      :revision {:type "string"}
                                      :corrects {:type "string" :description "the hash of the earlier observation this one corrects"}}
                                     evidence-arg)
                  :required ["entry" "outcome"]}}
   {:name "kajero_observe_many"
    :description "Record several observations in one call, as kajero_observe does for one: each item names its entry (a short id is fine), its outcome and its evidence, and may name a revision or the observation it corrects. Use it to feed a book run or a survey back as standing: one call for every entry the run confirmed or contradicted. Each item is judged on its own, so a refused one leaves the others recorded; the result lists, in order, the observation and new standing of each recorded item and the reason for each refused one. At most 500 items."
    :inputSchema {:type "object"
                  :properties {:observations
                               {:type "array"
                                ;; entry and outcome are required and outcome takes one of four
                                ;; values, but observe-many judges that per item: a constraint the
                                ;; schema states would refuse the whole call for one bad item
                                :items {:type "object"
                                        :description "An observation: entry and outcome are required."
                                        :properties (merge entry-arg
                                                           {:outcome {:type "string" :description "held, failed, missed or withdrawn"}
                                                            :selector {:type "string"}
                                                            :revision {:type "string"}
                                                            :corrects {:type "string"}}
                                                           evidence-arg)}}}
                  :required ["observations"]}}
   {:name "kajero_retire"
    :description "Retire an entry written by mistake, as a test, or as a duplicate: a signed revision on top of base that keeps its content and history and records the reason. Search, labels and the similar-entry check leave it out unless the selector names `retired`; kajero_get still reads it. kajero_restore lifts it. When a better entry replaces it, link supersedes instead. A supersedes or contradicts link counts only while its source is not retired, so retiring the source lifts the link until it is restored, and the result carries warnings naming the targets; this is how a link set by mistake is undone: retire its source and write the entry again without the link."
    :inputSchema {:type "object"
                  :properties (merge entry-arg {:base {:type "string"} :reason {:type "string"}} evidence-arg)
                  :required ["entry" "base" "reason"]}}
   {:name "kajero_restore"
    :description "Restore a retired entry: a revision on top of base that lifts the retirement and leaves the content as it was."
    :inputSchema {:type "object"
                  :properties (merge entry-arg {:base {:type "string"}} evidence-arg)
                  :required ["entry" "base"]}}
   {:name "kajero_link"
    :description "Link two entries: source supersedes, contradicts or is see-also target. A link counts only while its source is not retired."
    :inputSchema {:type "object"
                  :properties {:source {:type "string"}
                               :type {:type "string" :enum ["supersedes" "contradicts" "see-also"]}
                               :target {:type "string"}}
                  :required ["source" "type" "target"]}}
   {:name "kajero_checkpoint"
    :description "Where the notebook's signed checkpoints stand: the root of its records now, the latest checkpoint's root, time and age, how many records it covers unchanged, and the records it held that are missing from the store now, with the entries they belonged to. A missing record means a record of a grow-only notebook was deleted or edited; the selector term missing-records finds the entries concerned. Right after the server starts, warm-up.state is warming and missing is pending: the checkpoint has not been compared with the records yet, and a missing-records search is refused until it has. Warnings name a checkpoint that was ignored, for example one whose signature does not verify under the pinned key. backdating is present once a signing key was retired with valid-before in the actors file: unanchored-records lists the verified records of such a key that the anchor made at its retirement does not hold. A listed record is a suspicion, since one written elsewhere before the key ended and synced later reads the same; state unknown, with the reason, means it could not be told, never that there are none. The selector term unanchored finds the entries concerned."
    :inputSchema {:type "object" :properties {}}}
   {:name "kajero_migrate"
    :description (str "Run a migration entry (labelled kind=migration, data {:from schema :to schema :steps [...]}): every entry using the :from schema gets a new revision with converted data on the :to schema. Nothing is written when any entry fails to convert or to fit the :to schema; an entry somebody revises meanwhile is reported as stale and keeps its schema. Use dry_run first to see the result. A dry run answers {migration, entries, total, failed, next_cursor}: entries are the entries it would convert in the order of their ids, each with its converted data or the error that stops it, total how many entries the migration covers and failed how many of them do not convert. " (paging-text "entries") " A migration that writes answers every entry it wrote or could not, and pages nothing.")
    :inputSchema {:type "object"
                  :properties (merge {:migration {:type "string" :description "the migration entry"}
                                      :dry_run {:type "boolean"}}
                                     paging-args)
                  :required ["migration"]}}])

(defn- refuse!
  "Throws the refusal `reason` with `message` and `data`."
  [reason message data]
  (throw (ex-info message (assoc data :reason reason))))

(defn- scope-tag
  "A short digest of the tool and the arguments a cursor belongs to, so a
   cursor is only taken back by the call that made it."
  [tool scope]
  (subs (digest/sha256-hex (str tool "\n" scope)) 0 16))

(def ^:private b64-encoder (.withoutPadding (Base64/getUrlEncoder)))

(defn- b64 ^String [^String s]
  (.encodeToString ^java.util.Base64$Encoder b64-encoder (.getBytes s StandardCharsets/UTF_8)))

(defn- unb64 ^String [^String s]
  (String. (.decode (Base64/getUrlDecoder) s) StandardCharsets/UTF_8))

(defn- cursor-of
  "The opaque cursor of the page of `tool` called with `scope` that starts
   after the key `fields`, a vector of strings: the version, the tag of
   tool and scope, and each field, every part base64url without padding
   and the parts joined by a dot, so that a field may hold any text."
  [tool scope fields]
  (b64 (str/join "." (map b64 (list* "1" (scope-tag tool scope) fields)))))

(defn- read-cursor
  "The key fields `text` names, as cursor-of made them for `tool` and
   `scope`: a vector of `n` strings. Refuses a cursor that tool did not
   make, or one made for other arguments, which `scope-name` names."
  [tool scope scope-name n ^String text]
  (let [bad #(refuse! :kajero/bad-cursor % {})
        unknown (str "the cursor is not one " tool " answered")
        parts (try (mapv unb64 (str/split (unb64 text) #"\." -1))
                   (catch IllegalArgumentException _ (bad unknown)))
        [version tag & fields] parts]
    (when-not (and (= "1" version) (= n (count fields)))
      (bad unknown))
    (when-not (= tag (scope-tag tool scope))
      (bad (str "the cursor belongs to another " scope-name "; send it with the " scope-name
                " of the page that answered it")))
    (vec fields)))

(defn- page-limit
  "The limit of a paging call, refusing one outside 1 to :max of
   page-limits."
  [limit]
  (let [{:keys [default] most :max} page-limits]
    (cond
      (nil? limit) default
      (and (integer? limit) (<= 1 limit most)) (long limit)
      :else (refuse! :kajero/bad-limit (str "limit is a whole number from 1 to " most) {}))))

(defn- search-page
  "The answer of kajero_search: a page of summaries, and the cursor of the
   next page when more results follow."
  [nb session selector limit text]
  (let [selector (or selector "")
        after (when (some? text)
                (let [[rank at entry] (read-cursor "kajero_search" selector "selector" 3 text)
                      rank (parse-long rank)]
                  (when-not (and rank (seq at) (seq entry))
                    (refuse! :kajero/bad-cursor "the cursor is not one kajero_search answered" {}))
                  {:rank rank :at at :entry entry}))
        {entries :entries following :next} (k/search-page! nb session selector {:limit (page-limit limit) :after after})]
    (cond-> {:entries entries}
      following (assoc :next_cursor (cursor-of "kajero_search" selector
                                               [(str (:rank following)) (:at following) (:entry following)])))))

(defn- history-page
  "The answer of kajero_history: a page of the entry's records, oldest
   first, and the cursor of the next page when more records follow."
  [nb entry limit text]
  (let [after (when (some? text) (read-cursor "kajero_history" entry "entry" 2 text))
        {:keys [records next]} (k/history-page nb entry {:limit (page-limit limit) :after after})]
    (cond-> {:records records}
      next (assoc :next_cursor (cursor-of "kajero_history" entry next)))))

(defn- labels-page
  "The answer of kajero_labels: a page of label pairs as {key {value
   count}}, and the cursor of the next page when more pairs follow."
  [nb limit text]
  (let [after (when (some? text) (read-cursor "kajero_labels" "" "call" 2 text))
        {:keys [labels next]} (k/labels-page nb {:limit (page-limit limit) :after after})]
    (cond-> {:labels labels}
      next (assoc :next_cursor (cursor-of "kajero_labels" "" next)))))

(defn- migrate
  "The answer of kajero_migrate. A dry run answers a page of the entries
   it would convert, with the cursor of the next page when more follow; a
   migration that writes answers every entry it wrote or could not."
  [nb writer migration dry-run? limit text]
  (if dry-run?
    (let [after (when (some? text) (first (read-cursor "kajero_migrate" migration "migration" 1 text)))
          answer (k/migrate! nb migration (assoc writer :dry-run? true :limit (page-limit limit) :after after))]
      (cond-> (dissoc answer :next)
        (:next answer) (assoc :next_cursor (cursor-of "kajero_migrate" migration [(:next answer)]))))
    (k/migrate! nb migration (assoc writer :dry-run? false))))

(defn- bounded
  "`answer` with each list under `ks` cut to the first list-max items.
   Each list cut is named under :truncated with how many items it holds
   and how many the answer shows, and `more` names, per key, where the
   rest is read."
  [answer ks more]
  (reduce (fn [a k]
            (let [xs (get a k)]
              (if (and (sequential? xs) (< list-max (count xs)))
                (-> a
                    (assoc k (vec (take list-max xs)))
                    (assoc-in [:truncated k] {:total (count xs) :shown list-max :more (more k)}))
                a)))
          answer
          ks))

(defn- get-answer
  "The answer of kajero_get: the entry, its data also as data_edn, and its
   lists that grow with its records or with the notebook bounded - see
   bounded - each pointing to the paging tool that reads the rest."
  [e]
  (let [id (:entry e)
        history (str "kajero_history {\"entry\": \"" id "\"} pages through every record of the entry")]
    (-> (cond-> e
          (contains? e :data) (assoc :data_edn (kp/edn-str (:data e)))
          (contains? e :used-by) (-> (assoc :used_by (:used-by e)) (dissoc :used-by)))
        (bounded [:links :corrections :missed :tickets :evidence-checks :used_by]
                 {:links history
                  :corrections history
                  :missed history
                  :tickets history
                  :evidence-checks history
                  :used_by (str "kajero_search {\"selector\": \"label:schema=" id "\"} pages through the entries using the schema")}))))

(defn- write-answer
  "The answer of kajero_write with the similar entries bounded - see
   bounded."
  [answer]
  (bounded answer [:similar]
           {:similar "kajero_search with the title's words or the labels pages through the entries that look the same"}))

(defn- resolve-ids
  "The arguments with every entry id resolved, so the eight-character form
   prose quotes names its entry - see kajero.core/resolve-id."
  [nb args]
  (reduce (fn [a k] (cond-> a (string? (get a k)) (update k #(k/resolve-id nb %))))
          args ["entry" "source" "target" "migration"]))

(def ^:private observation-keys #{"entry" "outcome" "revision" "evidence" "corrects" "selector"})

(defn- observe-many
  "Observes each item; an item naming a parameter an observation does not
   take is refused alone, as a misspelt outcome would otherwise be read as
   a missing one."
  [nb writer items]
  (when-not (sequential? items)
    (refuse! :kajero/no-observations "observations is a list of observations" {}))
  (let [bad (fn [item] (first (remove observation-keys (keys item))))
        checked (mapv (fn [item]
                        (if-let [k (and (map? item) (bad item))]
                          {::refused {:entry (get item "entry") :refused "unknown-parameter"
                                      :message (str "an observation has no parameter " k "; it takes "
                                                    (str/join ", " (sort observation-keys)))}}
                          (into {} (map (fn [[k v]] [(keyword k) v])) (when (map? item) item))))
                      items)
        recorded (when-let [ok (seq (remove ::refused checked))]
                   (k/observe-many! nb (assoc writer :observations (vec ok))))]
    (loop [[c & more] checked rs recorded acc []]
      (cond
        (nil? c) acc
        (::refused c) (recur more rs (conj acc (::refused c)))
        :else (recur more (rest rs) (conj acc (first rs)))))))

(defn- call-checked
  "The result of `tool` on the notebook, its ids resolved."
  [nb writer session tool {:strs [selector entry title body labels evidence base bases outcome revision corrects source type target data_edn migration dry_run reason observations citations limit cursor data_patch_edn body_edits body_append]}]
  (case tool
    "kajero_search" (search-page nb session selector limit cursor)
    "kajero_get" (get-answer (or (k/open! nb session entry) (throw (ex-info (str "no entry " entry) {:reason :kajero/no-entry}))))
    "kajero_history" (history-page nb entry limit cursor)
    "kajero_labels" (labels-page nb limit cursor)
    "kajero_verify_citations" (k/verify-citations nb citations)
    "kajero_checkpoint" (k/checkpoint-status nb)
    "kajero_rechecks" (recheck/listing (:rechecks nb) (true? (:rechecks-scheduled? nb)))
    "kajero_write" (write-answer (k/write! nb (merge writer {:title title :body body :labels labels :evidence evidence}
                                                     (when data_edn {:data (data/read-edn data_edn)}))))
    "kajero_revise" (k/revise! nb entry (merge writer {:base base :bases bases :title title :body body
                                                       :labels (not-empty labels) :evidence evidence}
                                               (when data_edn {:data (data/read-edn data_edn)})
                                               (when data_patch_edn {:data-patch (data/read-edn data_patch_edn)})
                                               (when (seq body_edits)
                                                 {:body-edits (mapv (fn [e] {:old (get e "old_text") :new (get e "new_text")}) body_edits)})
                                               (when body_append {:body-append body_append})))
    "kajero_observe" (k/observe! nb entry (merge writer {:outcome outcome :revision revision :evidence evidence
                                                         :corrects corrects :selector selector}))
    "kajero_observe_many" (observe-many nb writer observations)
    "kajero_retire" (k/retire! nb entry (merge writer {:base base :reason reason :evidence evidence}))
    "kajero_restore" (k/restore! nb entry (merge writer {:base base :evidence evidence}))
    "kajero_link" (k/link! nb (merge writer {:source source :type type :target target}))
    "kajero_migrate" (migrate nb writer migration (true? dry_run) limit cursor)
    (throw (ex-info (str "unknown tool " tool) {:reason :kajero/unknown-tool}))))

(defn call-tool
  "Runs one tool with `args` as briko checked them against its input
   schema; returns the result, or throws ex-info for a refusal. Searches
   and reads count for `session` - see kajero.core/search!."
  ([nb writer tool args] (call-tool nb writer nil tool args))
  ([nb writer session tool args]
   (call-checked nb writer session tool (resolve-ids nb args))))

(defn- refusal
  "A refusal as a tool error carries it: its reason, its message, for a
   stale base the current revision, and for a secret the field, rule and
   findings that name where it sits without its text, and for a forked
   entry its heads. briko's refusals of
   arguments carry their reason too, such as unknown-parameter."
  [e]
  (let [{:keys [reason current heads retry-after-seconds]} (ex-data e)]
    (cond-> {:refused (some-> reason name) :message (ex-message e)}
      current (assoc :current current)
      heads (assoc :heads heads)
      retry-after-seconds (assoc :retry_after_seconds retry-after-seconds)
      (= :kajero/secret reason) (merge (select-keys (ex-data e) [:field :rule :findings])))))

(defn- refusal-text
  "The JSON text of `refusal`."
  [e]
  (bj/write-string (refusal e)))

(defn- result-text
  "A tool's result as JSON text. A result briko.json refuses to write, such
   as data whose map keys print to the same JSON name, is a refusal of
   the call."
  [result]
  (try
    (bj/write-string result)
    (catch clojure.lang.ExceptionInfo e
      (if (bj/refusal? e)
        (throw (ex-info (str "the result cannot be written as JSON: " (ex-message e))
                        {:reason :kajero/unwritable-result}))
        (throw e)))))

;; ------------------------------------------------------------ the server

(def ^:private server-info {:name "kajero" :version "1"})

(def ^:private cache-hints
  "How long a client may cache a listing or a file: the tools and the
   skill files change only with a new build."
  {:ttlMs 300000 :cacheScope "public"})

(def read-only-tools
  "The tools that only read; every other tool writes a record."
  #{"kajero_search" "kajero_get" "kajero_history" "kajero_labels" "kajero_checkpoint"
    "kajero_verify_citations" "kajero_rechecks"})

(def ^:private tool-names (set (map :name tools)))

(defn- outcome
  "The outcome of a refused call as the metrics name it: its reason."
  [e]
  (or (some-> (:reason (ex-data e)) name) "refused"))

(defn- rate-limited!
  "Throws the refusal of a write over its actor's budget, `denied` as
   kajero.limits/take! returned it."
  [denied]
  (let [secs (limits/retry-after-seconds denied)]
    (refuse! :kajero/rate-limited
             (str "this actor wrote faster than its write budget allows; wait " secs
                  " s (retry_after_seconds) and send the call again")
             {:retry-after-seconds secs})))

(defn- annotations
  "The annotations of the tool `tool-name`. A writer is not destructive:
   every write is a new signed revision, observation or link, and the
   history keeps what came before."
  [tool-name]
  (if (read-only-tools tool-name)
    {:readOnlyHint true}
    {:readOnlyHint false :destructiveHint false}))

(defn- tool-call
  "The briko.mcp :call of `tool-name` for `writer`: the result as JSON
   text, a refusal as a tool error carrying its reason, so the client can
   correct the call, also logged at warning. Searches and reads count for
   the request's session while kajero.usage keeps it live: the stdio
   connection, or the legacy HTTP session; a modern request over HTTP
   belongs to none.

   `admit`, when given, is asked before a tool that writes runs: nil lets
   it run, {:retry-after-ms n} refuses it as rate-limited with
   retry_after_seconds, and nothing is written. Every call is counted in
   the registry `reg` by tool and outcome and timed."
  [nb writer tool-name admit reg]
  (fn [args request]
    (metrics/time!
     reg "kajero_mcp_tool_call_duration_seconds" {:tool tool-name}
     (fn []
       (try
         (when-let [denied (and admit (not (read-only-tools tool-name)) (admit tool-name))]
           (metrics/inc! reg "kajero_rate_limited_total" {:limit :mcp-writes :actor (:actor writer)})
           (rate-limited! denied))
         (let [text (result-text (call-tool nb writer (k/live-session nb (:session request)) tool-name args))]
           (metrics/inc! reg "kajero_mcp_tool_calls_total" {:tool tool-name :outcome "ok"})
           {:text text})
         (catch clojure.lang.ExceptionInfo e
           (metrics/inc! reg "kajero_mcp_tool_calls_total" {:tool tool-name :outcome (outcome e)})
           (logging/log! request "warning" {:tool tool-name :refused (refusal e)} {:logger "kajero"})
           {:text (refusal-text e) :error? true}))))))

(defn- argument-refusal
  "briko's :refusal of arguments that do not fit a tool's input schema:
   the refusal's JSON text, counted in `reg` under the tool and the
   reason."
  [reg]
  (fn [e]
    (let [{:keys [tool reason]} (ex-data e)]
      (metrics/inc! reg "kajero_mcp_tool_calls_total"
                    {:tool (if (tool-names tool) tool "unknown")
                     :outcome (or (some-> reason name) "refused")}))
    (refusal-text e)))

(defn manifest-signer
  "The skill catalog's :sign for `writer`: a manifest entry to the _meta
   value of its signature, or of its unsigned marker."
  [writer]
  (fn [entry] (skills/sign-entry entry writer)))

(defn options
  "The options of `server` and the transports for the notebook `nb`,
   writing as `writer` {:actor :key}, each the real implementation: the
   skill catalog the build put on the classpath, the writer's manifest
   signer, a session registry whose ids are kajero.usage sessions, an
   in-flight registry and a log limiter. Over HTTP, kajero.mcp/http-endpoint
   adds :admit, the write budget of the writer, and :metrics, the
   registry calls are counted in."
  [nb writer]
  {:nb nb
   :writer writer
   :catalog @skills/served
   :sign (manifest-signer writer)
   :sessions (session/registry {:new-id #(k/start-session! nb)})
   :inflight (inflight/registry)
   :limiter (logging/limiter)})

(defn server
  "The briko.mcp server of the notebook: its tools as `writer`, the
   skills of `catalog` signed by `sign`, logging and cancellation. The
   skill methods exist only when the catalog holds a skill, so without
   one they answer -32601 like any unknown method. `opts` as `options`
   returns them; :catalog, :sessions, :inflight, :limiter, :admit and
   :metrics are optional."
  [{:keys [nb writer catalog sign sessions inflight limiter admit metrics]}]
  (rpc/server
   {:server-info server-info
    :cache cache-hints
    :instructions (some-> catalog skills/instructions)
    :features (cond-> [(rpc/tools (mapv (fn [{tool-name :name :as t}]
                                          (assoc t
                                                 :annotations (annotations tool-name)
                                                 :call (tool-call nb writer tool-name admit metrics)))
                                        tools)
                                  {:refusal (argument-refusal metrics)})
                       (logging/feature (cond-> {} sessions (assoc :sessions sessions) limiter (assoc :limiter limiter)))]
                catalog (conj (sc/feature catalog {:sign sign}))
                inflight (conj (inflight/feature inflight)))}))

(def max-message-bytes
  "The longest JSON-RPC message read, in UTF-8 bytes: the largest request
   body kajero.web reads, so a kajero_write can carry data_edn as long as
   kajero.data reads."
  data/max-edn-bytes)

(defn handle
  "The response to one request line, or nil for a notification, from
   the server of `nb` writing as `writer`, its searches and reads
   counting for `session`. `opts`: :skills, the skill catalog to serve
   (the one the build put on the classpath unless given), and :sign, the
   manifest signer."
  ([nb writer line] (handle nb writer nil line))
  ([nb writer session line] (handle nb writer session line {}))
  ([nb writer session line opts]
   (let [srv (server {:nb nb :writer writer
                      :catalog (if (contains? opts :skills) (:skills opts) @skills/served)
                      :sign (or (:sign opts) (manifest-signer writer))})]
     (:response (rpc/handle-line srv line {:session session :max-message-bytes max-message-bytes})))))

(defn serve-stdio
  "Answers one JSON-RPC message per line of the port's input until it
   ends (see briko.mcp.stdio/serve): requests run side by side, and the
   connection is one session, so its searches and reads count together.
   With :inflight it returns once the answer of every request it started
   is written, so `-main` closes the notebook only after the last answer
   went out. A request still running when the input ends keeps running
   for up to :shutdown-ms, by default the in-flight registry's own
   deadline, so a client that closes stdin after its last request gets
   every answer a request within that deadline produces; one still
   running then is cancelled and answered nothing.
   `opts` as `options` returns them, plus :port, the stdio port (the
   process's stdin and stdout unless given), and :shutdown-ms."
  [{:keys [inflight sessions port shutdown-ms] :as opts}]
  (stdio/serve (server opts)
               (cond-> {:max-message-bytes max-message-bytes :inflight inflight :sessions sessions}
                 port (assoc :port port)
                 (or shutdown-ms inflight) (assoc :shutdown-ms (or shutdown-ms (:deadline-ms inflight))))))

;; ------------------------------------------------------------ over HTTP

(defn- log-event!
  "An event of the server's log - see kajero.log."
  [event]
  (log/emit! event))

(defn- too-many-requests
  "The 429 answer of a request over its actor's request budget, `denied`
   as kajero.limits/take! returned it: Retry-After in seconds, and a
   JSON-RPC error without an id, since the request was not read, whose
   data names the reason and the seconds to wait."
  [denied]
  (let [secs (limits/retry-after-seconds denied)]
    {:status 429
     :headers {"Content-Type" "application/json" "Retry-After" (str secs)}
     :body (bj/write-string {:jsonrpc "2.0" :id nil
                             :error {:code -32029
                                     :message (str "rate limited: this actor sent requests faster than its budget allows; retry after "
                                                   secs " s")
                                     :data {:reason "rate-limited" :limit "mcp-requests"
                                            :retry_after_seconds secs}}})}))

(defn http-endpoint
  "The handler of /mcp, MCP's Streamable HTTP transport through
   briko.mcp.http/handler: a function from `{:method :headers :body}`,
   headers lower-cased, to the response map, answered whole on the thread
   that calls it. A response to an authenticated request carries the
   actor it wrote as under :kajero/actor, for the request log.

   Who a request writes as comes from its bearer token, never from
   anything else the client sends, and never the writer of the pages:
   - `authenticate`, a function from the Authorization header value to
     {:writer {:actor :key}} or {:refused reason} (see
     kajero.tokens/authenticator), decides when given;
   - otherwise `token` is the one bearer token, refused unless it is an
     RFC 6750 token of at least 32 characters, and writes as `writer`.
   A refused token is answered 401 with `WWW-Authenticate: Bearer` and the
   same fixed body whatever the reason, so a client learns nothing about
   which tokens exist; the reason, and the token's id and actor when it
   named a record, go to `log` as an event of kajero.log (the server's
   log unless given), never the token, and are counted in `metrics` by
   reason.

   `limiter` (kajero.limits) rate limits per actor: an authenticated
   request over the actor's :mcp-requests budget is answered 429 with
   Retry-After before MCP reads it, and a tool that writes over the
   actor's :mcp-writes budget is refused as a tool error with reason
   rate-limited and retry_after_seconds. Without a limiter nothing is
   limited. Unauthenticated requests are not limited: they carry no
   principal to key a bucket on, and a shared bucket would let one client
   lock every other out; each costs a digest and a scan, and the
   in-flight registry bounds how many run at once.

   Every writer gets its own MCP server and its own session registry, so
   a session one agent opened answers 404 to every other agent. The skill
   manifest is signed as `sign-as` (default `writer`), the server's actor,
   whichever agent asks. `port` is the port served; `origin`, a
   briko.loopback guard configuration, names the origins a request may
   come from when the server is reached at a public URL (kajero.web/site-guard)
   rather than at 127.0.0.1:`port`. A legacy initialize
   opens a session, whose id later requests must name in Mcp-Session-Id;
   `overrides` replaces any of `options`, for tests; a :sessions override
   is shared by every writer.

   Anything on this machine can reach 127.0.0.1, so a request carrying an
   Origin other than this server's own is refused first (403), which keeps
   a web page from driving it through DNS rebinding and tells it nothing
   about tokens. The Host is the page server's to check
   (kajero.web/request-guard).

   Requests run under the in-flight registry of `options`, shared by every
   writer: at most its :max-requests at once (503 beyond), each answered
   with an error past its deadline. A request of a legacy session is
   cancelled by `notifications/cancelled` on that session; a request
   without a session runs in a scope of its own, so two clients sending
   the same id neither collide nor cancel each other."
  ([nb cfg] (http-endpoint nb cfg nil))
  ([nb {:keys [token writer port origin authenticate sign-as log limiter metrics] :or {log log-event!}} overrides]
   (let [authenticate (or authenticate
                          (tokens/authenticator {:legacy {:token (loopback/token token) :writer writer}
                                                 :verifier (:verifier nb)}))
         {:keys [inflight] :as base} (merge (options nb (or sign-as writer)) {:metrics metrics} overrides)
         origin (or origin (loopback/config {:host "127.0.0.1" :port port}))
         build (fn [w]
                 (let [sessions (if (contains? overrides :sessions)
                                  (:sessions overrides)
                                  (session/registry {:new-id #(k/start-session! nb)}))]
                   (http/handler (server (assoc base :writer w :sessions sessions
                                                :admit (fn [_] (limits/take! limiter :mcp-writes (:actor w)))))
                                 (cond-> {:guard (constantly nil)
                                          :max-message-bytes max-message-bytes
                                          :sessions sessions}
                                   inflight (assoc :inflight inflight)))))
         handlers (atom {})
         handler-for (fn [w]
                       (or (get @handlers w)
                           (get (swap! handlers #(if (contains? % w) % (assoc % w (build w)))) w)))]
     (fn [request]
       (if-let [refused (loopback/origin-refusal origin request)]
         (do (metrics/inc! metrics "kajero_auth_refusals_total" {:reason "origin"})
             refused)
         (let [who (authenticate (get-in request [:headers "authorization"]))]
           (if-let [{:keys [actor] :as w} (:writer who)]
             (do (metrics/inc! metrics "kajero_mcp_requests_total" {:actor actor})
                 (assoc (if-let [denied (limits/take! limiter :mcp-requests actor)]
                          (do (metrics/inc! metrics "kajero_rate_limited_total" {:limit :mcp-requests :actor actor})
                              (too-many-requests denied))
                          ((handler-for w) request))
                        :kajero/actor actor))
             (do (metrics/inc! metrics "kajero_auth_refusals_total" {:reason (:refused who)})
                 (log (tokens/refusal-event who))
                 (:bearer loopback/refusals)))))))))

(defn- open-notebook
  "The notebook of the environment `env`, a function of a variable's name,
   which the server warms up in the background while it answers."
  [env]
  (let [store {:dir (env "KAJERO_DIR") :path (or (env "KAJERO_DB") "notes.db")}]
    (k/notebook (assoc store
                       :signing (keyword (or (env "KAJERO_SIGNING") "optional"))
                       :actors (env "KAJERO_ACTORS")
                       :tik-root (env "KAJERO_TIK_ROOT")
                       :evidence-config (env "KAJERO_EVIDENCE")
                       :rechecks (recheck-config/from-env env)
                       :checkpoint (checkpoint/settings env store)
                       :anchors (anchor/settings env store)
                       ;; read here, at start: a top-level def would read
                       ;; the heap of the JVM that built the native image
                       :scans (scans/budget (scans/from-env env (.maxMemory (Runtime/getRuntime))))
                       ;; the checkpoint is read and the tree built
                       ;; by verify-in-background!, while we answer
                       :warm-up :background))))

(defn -main
  "kajero mcp: the MCP server over stdio for the notebook KAJERO_DIR or
   KAJERO_DB names."
  [& _]
  (let [env #(not-empty (System/getenv %))
        _ (signature/refuse-server-keys! env)
        nb (open-notebook env)
        writer {:actor (env "KAJERO_ACTOR") :key (env "KAJERO_KEY")}]
    ;; A staged skill the server cannot serve is a broken build: fail the
    ;; start instead of the first request.
    @skills/served
    ;; The index answers the current revisions from memory, so the
    ;; checkpoint warm-up and the verdicts run on a second thread.
    (k/verify-in-background! nb)
    (k/keep-flushing! nb)
    (k/keep-checkpointing! nb)
    (serve-stdio (options nb writer))
    (k/close! nb)))

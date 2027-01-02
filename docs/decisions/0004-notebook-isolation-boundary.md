---
type: decision
status: accepted
date: 2026-12-06
title: The notebook is the isolation boundary; a principal reads a whole notebook or none of it, with roles per notebook from tik or OIDC groups and no per-entry access control
supersedes: null
---

# ADR 0004: The isolation boundary is the notebook

## Decision

**A notebook is the only unit of access in kajero. An organisation gets a
notebook of its own, and so does every space inside an organisation that
must be hidden from the rest of it. A principal either may read a
notebook, and then reads all of it, or may not, and then learns nothing
about it, not even whether it exists. kajero has no access control per
entry, per label or per field.** Roles grant what a principal may do
inside a notebook it can read; they never narrow what it can see.

1. **One notebook per organisation or per space.** A notebook is one
   record set (ADR 0002) with its own actors file, checkpoint key and
   checkpoints, usage file (ADR 0003), tik root, in-memory index and
   caches. Knowledge that only some readers of a notebook may see belongs
   in another notebook. Spaces inside an organisation are separate
   notebooks that share the organisation's login; a search across the
   spaces a person may read fans out to each notebook and merges the
   results, and keeps no index that spans notebooks.
2. **Read access is all or nothing.** A principal that may read a
   notebook sees every entry, revision, observation, link, page,
   checkpoint status and label count in it. A principal that may not gets
   the same answer for that notebook as for one that does not exist:
   HTTP 404 on the pages, and on `/mcp` the refusal an unknown token gets.
3. **Three roles per notebook, granted from outside the notebook.**
   - `reader`: `kajero_search`, `kajero_get`, `kajero_history`,
     `kajero_labels`, `kajero_checkpoint`, the pages and the EDN reads.
   - `writer`: everything a reader may, plus `kajero_write`,
     `kajero_revise`, `kajero_observe`, `kajero_observe_many`,
     `kajero_link`, `kajero_retire`, `kajero_restore` and saving pages.
   - `maintainer`: everything a writer may, plus `kajero_migrate`,
     erasure (ADR 0005), and the operations on the notebook's
     configuration that kajero exposes. Only people hold it; the policy
     refuses a `maintainer` binding for a principal registered as an
     agent.

   A role is resolved from one of two sources, chosen per notebook in a
   policy file beside the notebook:
   - a tik store's role register, which tik's guard already reads as
     `:members` per role (`src/tik/guard.cljc` at tik 07f9888d), so a
     notebook role names a tik role and a hire or departure recorded in
     tik applies without touching kajero;
   - the groups claim of the person's OIDC ID token, for an organisation
     that runs no tik store.

   A role never comes from a prompt, a tool argument, a request header the
   client chooses, an entry's content or a record in the notebook. The
   policy file sits outside the record set and outside `kajero sync`,
   like the checkpoint key's configuration, so no writer can grant itself
   a role by writing, and no copy carries its policy to another host. It
   is re-read when its status changes, as `kajero.verify` re-reads the
   actors file. A role taken away applies to the next request of an
   agent's token; for a person it applies at the latest when the OIDC
   session is refreshed.
4. **Every agent is its own actor, with its own token and its own key.**
   An agent is registered in the notebook's actors file as an actor of
   its own, with a key restricted to `namespaces="kajero"`. Its bearer
   token maps to exactly one actor in exactly one notebook; the map is a
   server-side file, readable only by the service user, that stores only
   a digest of each token. Revoking an agent removes
   its token and its actors line and touches no other agent. The writer
   of an MCP request is the actor its token maps to, which replaces the
   single `KAJERO_MCP_ACTOR` and `KAJERO_MCP_KEY` of today
   (`src/kajero/web.clj`, `mcp-config`). The server keeps the agents'
   signing keys, as it keeps the one MCP key today; a client that signs
   its own records is a later option.
5. **People write from the pages under the server's actor, naming
   themselves.** A person logs in with OIDC; the pages map the ID token's
   subject to an actor through the policy. The server cannot hold every
   person's private key without being able to sign as any of them, so a
   page write is signed by the server's own pages actor and carries the
   authenticated person's actor in the record as `:for`. Readers see that
   the attribution is attested by the server, which is weaker than an
   agent's own signature, and the pages show it that way.
6. **The notebook is chosen by the endpoint, never by an argument.**
   - MCP over HTTP serves each notebook on its own path,
     `/n/<notebook>/mcp`. A token is bound to one notebook, and a token
     presented on another notebook's path gets the answer an unknown
     token gets. No tool takes a notebook argument, so a prompt that
     injects a tool call cannot move an agent into another notebook.
   - The pages live under `/n/<notebook>/`. After login, the index lists
     only the notebooks the person may read.
   - The CLI and MCP over stdio open the one notebook `KAJERO_DIR` or
     `KAJERO_DB` names, as today; the file system's permissions are the
     access control there.
7. **Notebooks share no index, cache or file.** Organisations run in
   separate server processes, and in the hosted offering in separate
   containers, each with its own keys. Spaces of one organisation may
   share a process, with every index, cache and verdict per notebook.
   This changes code that is process-wide today: the caches of
   `src/kajero/derived.clj` (`hashes`, `by-revision`) are `defonce`s
   shared by every notebook of the process, keyed by content hash. A
   cache keyed by content cannot hand one notebook's text to another, but
   its hit or miss tells one notebook whether another holds the same
   revision, so these caches move into the notebook.
8. **References across notebooks are refused or opaque.**
   - `kajero_link` already refuses a target its notebook does not hold
     (`kajero.core/link!`), and keeps refusing; no link names another
     notebook.
   - A `[[<id>]]` reference resolves only within its own notebook
     (`kajero.cite`); an id the notebook does not hold stays plain text
     and counts nothing.
   - A reference written as `kajero:<notebook>/<entry>`, in a body or as
     evidence, is opaque text. The server never resolves it for the
     reader, never shows the target's title, and never checks that it
     exists; a reader who may read both notebooks follows it there.
9. **A notebook is the replication unit.** `kajero sync` (ADR 0002)
   copies whole notebooks and refuses to merge two notebooks that are not
   copies of each other: each notebook gets a random id at creation, kept
   beside the records, and sync refuses copies whose ids differ. Every
   copy of a notebook may hold every record, because every copy belongs
   to the same readers. Publishing part of a notebook (the ActivityPub
   sketch) is a filtered sync into a new notebook with its own id and
   readers, never a partial copy of the old one.

## Context

kajero serves one notebook per process to anybody who can reach it. At
origin/main 6b5fe5eb the page server binds 127.0.0.1 and needs no login,
and MCP over HTTP authenticates one bearer token that writes as one actor
(`src/kajero/web.clj`). One central notebook for all metio employees, and
any notebook another organisation runs, needs a boundary first.

Per-entry or per-label access control is what buyers ask for first. In
kajero it would leak, because almost every read and many writes are
computed over the whole notebook. Each of the following channels exists in
the code at 6b5fe5eb and would need its own filter, and one filter
forgotten anywhere would expose what the access control promised to hide:

- **Search summaries.** Every result carries the title, labels, the first
  line of the body and, per term, a snippet of 60 characters on either
  side of the match (`kajero.core/summary`, `kajero.rank/snippet`); a
  `data:` term adds the matching data elements as `:rows`
  (`kajero.data-query/matching`).
- **Citations.** The rank of a result adds the number of entries that cite
  it by `[[<id>]]` or by a `see-also` link, counted over every entry of
  the notebook (`kajero.cite/incoming`, `kajero.core/citations`), and each
  summary shows that count. A hidden entry citing a visible one changes
  the visible one's rank and count.
- **Id resolution.** A short id that fits several entries is refused with
  every candidate id listed (`kajero.core/resolve-among`), so a reader
  probing prefixes learns that hidden entries exist and what their ids
  are.
- **Links.** `kajero_get` returns an entry's links with both ids, and the
  selector terms `link=` and `link:<type>=` find entries by what they link
  to (`kajero.select`). The pages already render the other end as
  "another entry" (`src/kajero/web.clj`), but the ids and the existence of
  the link remain.
- **The similar-entry check on write.** `kajero_write` returns every live
  entry with the same title or the same labels, with its title
  (`kajero.core/similar`), so a writer can probe for hidden titles by
  writing.
- **Label counts.** `kajero_labels` counts every label of every live entry
  (`kajero.core/labels`), and a write with a new label is answered with a
  warning listing the values in use and their counts
  (`kajero.core/label-warnings`).
- **Usage counters.** Retrieval and open counts are kept per entry
  (`src/kajero/usage.clj`), and `never-returned` and `returned-unopened`
  select by them.
- **Coverage records.** A `kind=coverage` entry names the question, the
  population and the method of a survey, and the `coverage` term finds
  them. Hiding the answers while showing the coverage record, or the
  reverse, would tell a reader what was asked about something hidden.
- **Schema users and migrations.** A schema entry lists the titles of the
  entries that use it (`kajero.core/schema-users`, shown on the pages),
  and `kajero_migrate` converts every entry on a schema, hidden or not;
  its dry run lists them.
- **Checkpoints.** A signed checkpoint is a Merkle tree over every record
  of the notebook, and each leaf names its record's hash, signature
  digest, verdict, kind and entries (`kajero.checkpoint/leaf`).
  `kajero_checkpoint` reports how many records the checkpoint covers and
  which entries the missing ones belong to. A reader who may see only part
  of the notebook cannot check the signed root without learning the size
  and shape of the rest.
- **Refusals.** A stale base is refused with the current revision's hash
  (`kajero.core/revise!`), and the cited tik tickets of an entry come back
  with their titles from the notebook's tik root (`src/kajero/tik.clj`).
  The tik root of a notebook must therefore be one whose tickets every
  reader of the notebook may see.

A notebook boundary needs none of these filters, because the records a
principal may not see are not in the set any of these computations read.

## Options considered

Ranked most secure first, then most extensible, then fastest.

1. **Notebook per organisation or space, separate processes per
   organisation.** No shared state between tenants; every computation over
   a notebook is safe to show its readers. Costs one process per
   organisation, and buyers who want finer access must split notebooks.
   Accepted, as the decision above.
2. **Notebooks as the boundary, all tenants in one process with
   per-notebook state.** Isolation then rests on every cache and index
   being keyed by notebook, which the process-wide caches of
   `kajero.derived` show is easy to miss. Accepted only for the spaces of
   one organisation, which share a trust domain.
3. **Per-entry or per-label access control over one notebook.** Every
   channel listed in the context needs a filter, the checkpoint root
   cannot be checked by a partial reader, and union replication (ADR 0002)
   would copy hidden records to every copy anyway. Rejected. Revisit only
   with a design that names a filter for every channel above and a test
   that fails when a new read path skips it.
4. **Per-entry encryption to reader groups.** Search, ranking and labels
   need plaintext on the server, and metadata (ids, links, counts, actors)
   still leaks. Rejected.
5. **Grants as signed records in the notebook.** A grant would replicate
   with the records, a writer's stolen key could grant, and a revocation
   in a grow-only set competes with grants on copies that were apart.
   Rejected: access is decided where identities are managed, outside the
   notebook.
6. **Choosing the notebook by a tool argument.** One token could then
   reach several notebooks, and an injected tool call could switch
   between them. Rejected for the endpoint per notebook.

## Changes to ADR 0002

- ADR 0002's last consequence left access control per organisation to a
  separate decision and assumed every copy may hold every record. This
  decision keeps that assumption true by making a notebook the unit of
  both access and replication.
- `kajero sync` gains the notebook id check of point 9 and refuses a sync
  between notebooks that are not copies of each other.
- The S3 store keeps one bucket prefix per notebook, with credentials
  scoped to that prefix, so one notebook's credentials cannot list
  another's keys.

## Consequences

- The server learns notebooks, endpoints per notebook, a policy file per
  notebook, per-agent tokens and OIDC login for the pages. The CLI and
  stdio MCP stay as they are.
- What `kajero.derived` computes is held in each notebook's index, and
  every other process-wide state (verdict caches, the tik caches of `kajero.tik`, the
  usage scheduler of `kajero.usage`) is checked for the same.
- Page writes by people carry `:for` and are signed by the server's pages
  actor. Standing and the pages show such records as server-attested.
- An organisation that wants a team's knowledge hidden from the rest
  creates a space. Moving an entry between spaces is a new entry in the
  target notebook that cites the old one opaquely; the old one is retired
  or erased (ADR 0005).
- Native processes measured 85-95 MB RSS on a 1358-entry notebook on
  2026-11-26, so a process per organisation is affordable at the numbers
  of organisations a self-hosted or early hosted offering serves.
- Out of scope: the OIDC flows and session handling in detail, SAML,
  SCIM provisioning, TLS termination, the per-actor audit log, and
  publication of a filtered notebook.

## Open questions for the maintainer

- Are three roles enough, or should `observer` (records observations
  only, for a re-check scheduler) and `publisher` (signs publication
  records) exist from the start?
- Is a server-attested `:for` acceptable for people writing from the
  pages, or should people sign their own writes (a browser-side or
  ssh-agent signer) before the pages accept writes from more than one
  person?
- How stale may a role be for a person: the ID token's lifetime, or a
  shorter re-check against the tik role register?

## Implementation

Points 1, 6, 7 and 8 are implemented for the notebooks of one process
(feature F03 of the product plan). `kajero.notebooks` reads the file
`KAJERO_NOTEBOOKS` names, gives each notebook the variables of a server of
one notebook from its own map only, and refuses a file in which two
notebooks share a store, usage file, checkpoint directory, actors file or
token store, or one lies inside another's. `kajero.web/notebooks-route`
serves each notebook under `/n/<notebook>/`, with its MCP endpoint on
`/n/<notebook>/mcp`; a token is looked up only in the token store of the
notebook its path names, and a notebook that does not exist answers as a
known notebook answers an unknown token. The values
`kajero.derived` computes from a revision are held in the index of each
notebook, and every notebook has its own rate limiter,
metrics registry, form token and MCP session registries. A `[[<id>]]`
reference on the pages links within its notebook or reads
`(unavailable)`, computed from that notebook alone.

Not implemented yet: the roles of point 3 (F04; with an OIDC login a
notebook's own users file names who may read it, and every reader may
write), the notebook id and the sync refusal of point 9, and the S3
prefix per notebook of the changes to ADR 0002.

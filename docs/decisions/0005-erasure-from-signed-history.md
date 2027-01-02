---
type: decision
status: accepted
date: 2026-12-06
title: Each record is a signed envelope committing to a salted payload stored apart; erasure deletes the payload and appends a signed erasure record that verification, checkpoints and sync accept
supersedes: null
---

# ADR 0005: Erasure from the signed append-only history

## Decision

**Every new record is split into a signed envelope and a payload. The
envelope holds what the history needs to stay verifiable: ids, actor,
time, the record it builds on and the hash of its payload. The payload
holds everything a writer typed, and is stored apart under its own content
address. Erasure deletes payloads and appends a signed erasure record that
names who erased which payload hashes, when, and why by class, and never
what was erased. Verification, checkpoints and `kajero sync` accept a
missing payload that a verified erasure record names, and still report any
other missing payload or record as tampering.** The history keeps its
shape and every author's signature, shows that something was erased, by
whom and why, and no longer holds the content.

1. **What the envelope holds.**
   - A revision: `:format 2`, `:entry`, `:seq`, `:base` (and `:bases`
     from ADR 0002), `:schema` (the ids and revision hash of its schema
     entry), `:actor`, `:for` (ADR 0004), `:at`, and `:payload`, the hash
     of its payload.
   - An observation: `:format 2`, `:entry`, `:revision`, `:outcome`,
     `:corrects`, `:actor`, `:at` and `:payload`.
   - A page version: `:format 2`, `:name`, `:actor`, `:at` and `:payload`.
   - A link holds no text a writer chose beyond its two entry ids and its
     type, so a link stays one record without a payload and cannot be
     erased.

   The record's hash and signature cover the envelope's canonical bytes
   (`kajero.record`), so an erased payload leaves the envelope's signature
   as valid as before. Every reference between records (`:base`,
   `:bases`, an observation's `:revision`, `:corrects`) names an envelope
   hash.
2. **What the payload holds.**
   - A revision: `:title`, `:body`, `:labels`, `:data`, `:evidence` and
     `:retired`.
   - An observation: `:evidence` and `:selector`.
   - A page version: `:title`, `:intro`, `:selector` and `:group-by`.
   - Every payload also holds `:salt`, 32 random bytes as hex, drawn when
     the payload is written.

   **Titles and labels are payload.** Both hold personal data in
   practice: a title names a person or a host, and label values such as
   `to=`, `host=` or an owner's name are free text. Keeping only some
   label keys (`kind`, `schema`) in the envelope would need an allow-list
   that writers would soon misuse for data, so all labels are payload. An
   entry whose current payload is erased has no title, kind or labels:
   standing still counts its observations, but no staleness window per
   kind applies and no label count includes it.

   **The salt keeps the remaining hash from confirming a guess.** The
   envelope keeps the payload's hash after erasure. Without a salt, anyone
   holding the envelope could confirm a guessed title or short body by
   hashing it; the salt is erased with the payload, so the hash that
   remains commits to nothing anybody can recompute.
3. **Where payloads live.** The flat-file layout gains
   `payloads/<hash>.edn` beside `entries/`, `links/` and `pages/`, and the
   SQLite store a `payloads` table keyed by hash. A payload carries no
   signature of its own; the envelope's signature covers its hash. A
   payload whose bytes do not hash to the envelope's `:payload` is
   tampering, reported like a bad signature.
4. **The erasure record.** A new record kind, stored as
   `erasures/<hash>.edn` with its `.sig`, holding `:format 2`,
   `:payloads` (the hashes erased) or, for records older than this
   decision, `:records` (point 11), `:entries` (the entries they belong
   to, for display and for checkpoint leaves), `:reason` (one of
   `personal-data`, `secret`, `legal-order`, `other`), an optional
   `:request` (an opaque reference such as a tik ticket id, which must not
   name the person the data is about), `:actor` and `:at`. It never holds
   any erased field, nor a free-text reason. It is signed in an SSHSIG
   namespace of its own, `kajero-erasure`, and the actors file grants that
   namespace only to the keys of people who hold the `maintainer` role
   (ADR 0004); a record key restricted to `namespaces="kajero"`, which
   every agent key is, cannot sign one.
5. **Who may erase.** A person with the `maintainer` role of the notebook
   (ADR 0004), through the CLI or the pages, never an agent. Agents and
   people without the role ask for an erasure outside the notebook, for
   example on a tik ticket, whose id the erasure record may carry as
   `:request`. One erasure may cover several payloads: erasing an entry's
   content erases the payload of every revision that carries it, because
   each revision repeats the title, body, labels and data it did not
   change (`kajero.core/revise!`, `retirement!`).
6. **What verification accepts.** For each envelope:
   - the payload is present and hashes to `:payload`: the record reads as
     today;
   - the payload is absent and a verified erasure record names its hash:
     the record reads as **erased**, with the erasure's actor, time and
     reason class;
   - the payload is absent and no verified erasure record names it: a
     **missing payload**, reported with the missing records of
     `kajero_checkpoint` and selected by `missing-records`;
   - the payload is present although a verified erasure record names it:
     an **unfinished erasure**; the server deletes the payload at the next
     warm-up and reports that it did.

   A missing envelope, observation, link, page version or erasure record
   stays tampering whatever erasure records say; only payloads can be
   erased.
7. **Checkpoints.** Checkpoint format 2 adds erasure records as leaves of
   kind `erasure`, whose entries are their `:entries`. Payloads are not
   leaves: their presence follows from the envelopes and the erasure
   records, and the warm-up checks it for every envelope. A format-1
   record that an erasure record names (point 11) counts as present for
   the missing set. The verdict cache keeps its key; a covered envelope is
   not judged again, and its payload is hashed when it is read.
8. **Replication by union.** Envelopes, observations, links, page
   versions and erasure records replicate by union, as ADR 0002 says.
   Payloads replicate by union minus erasure: `kajero sync` copies erasure
   records first, never copies a payload that an erasure record of either
   copy names, and a copy that receives an erasure record deletes the
   payloads it names. The result does not depend on the order of syncs,
   and two syncs in opposite directions still leave both copies equal. A
   copy that never syncs again keeps the payload; the erasure procedure
   lists every copy an operator must sync, and `kajero sync` reports the
   erasures it applied.
9. **What indexes and caches drop.** On erasure, and when an erasure
   arrives by sync, the server drops the payload from the in-memory index
   (`kajero.index`), and the values derived from a head (`kajero.derived`:
   its hash, the search text and the cited paths) leave with it, as the
   index holds them beside the head. The server also drops the erased
   evidence, which the index keeps of superseded revisions too, recounts
   citations (`kajero.cite`, through the store generation), and evicts
   cached tik verdicts of tickets only the erased evidence cited
   (`kajero.tik`). The SQLite store deletes the payload row with
   `PRAGMA secure_delete` on and vacuums, because SQLite otherwise keeps
   deleted bytes in free pages. Usage counts (ADR 0003) and checkpoint
   files hold entry ids and hashes only and stay. A later embedding index
   or audit log must drop or never hold payload text.
10. **Backups and S3.**
    - The S3 store (ADR 0002) keeps payloads under their own prefix. On
      erasure it deletes every version of the payload's key, and the
      bucket carries a lifecycle rule that expires noncurrent versions as
      a backstop. Object Lock must not apply to the payload prefix, since
      it would make erasure impossible for the retention period; it may
      apply to every other prefix, whose objects are never deleted.
    - A backup made by `kajero sync` to a bucket is a copy and receives
      erasures by the next sync.
    - A restore is a sync from the backup into a copy that holds the
      erasure records, so an erased payload is not restored. When no copy
      with the erasure records survives, the restore first syncs the
      erasure records of every reachable copy and backup; erasure records
      are small, so their backups are kept at least as long as the
      longest-lived payload backup.
    - Backups outside kajero's reach (disk snapshots, tapes) keep an
      erased payload until they expire. Their retention bounds how long
      erased content survives, and the erasure procedure states it.
    - A flat-file notebook replicated through git keeps every payload in
      git's history. Erasing from git needs a history rewrite on every
      clone, which kajero cannot perform, so a notebook that may hold
      personal data replicates through `kajero sync`.
11. **Today's records stay as they are.** Records written before this
    decision are whole records signed as a whole (format 1) and are not
    rewritten. Erasing a format-1 revision or observation deletes its
    record file and signature, and the erasure record names the record's
    hash in `:records` instead of `:payloads`, with the structural fields
    the history needs (`:entry`, `:seq`, `:base`, `:actor`, `:at` and the
    digest of the deleted signature) attested by the erasing maintainer.
    The revision then reads as erased with authorship attested by the
    maintainer, since the author's signature is gone with the record; bases, heads and the
    observations that name it stay intact, and a checkpoint that held its
    leaf finds the same hash and signature digest in the erasure record.
    New writes are format 2 from the release that ships this decision.

## Context

A notebook only grows. ADR 0002 makes it a grow-only set of immutable,
content-addressed records that replicates by union, signed checkpoints
report a record that disappears as a missing record, and every revision
repeats the whole content of its entry. At origin/main 6b5fe5eb a revision
is signed over all its fields at once (`kajero.record/->bytes`), so
removing any field of it, or the record, leaves a record that no longer
verifies or a gap that reads as tampering.

Organisations in the EU must be able to erase personal data on request,
and any organisation must be able to remove a credential an agent pasted
into a body or evidence. Both need the content gone from every copy while
the history stays checkable. kajero's guarantees are worth keeping because
they are what the notebook sells: who wrote a claim, what it rests on, and
whether anything was removed.

## Options considered

Ranked most secure first, then most extensible, then fastest.

1. **Signed envelope with a salted payload stored apart, signed erasure
   records.** The history stays verifiable, erasure is visible and
   attributed, and content is gone wherever kajero reaches. Costs a record
   format change, a second object per record, and an erasure path through
   sync, checkpoints and backups. Accepted, as the decision above.
2. **Per-entry encryption with key destruction (crypto-shredding).** Each
   payload is encrypted under a key of its own, and erasure destroys the
   key, so copies and backups out of reach become unreadable without
   being touched. Rejected for now, for four reasons:
   - it needs a key store whose keys are backed up and replicated, and
     those backups are then the thing that must be erased, which moves the
     problem without solving it until keys live in a customer-managed key
     service;
   - search, ranking and the index need plaintext, so the index must be
     purged exactly as in option 1 anyway;
   - a two-person vendor carrying key management for every notebook adds
     an operational risk that losing a key loses knowledge;
   - customer-managed keys are a later feature of their own.

   Option 1 leaves room for it: the envelope commits to the plaintext's
   salted hash, so a payload store can encrypt underneath without changing
   the envelope, and erasure then deletes the payload and destroys its key.
3. **Rewriting history without the content and re-signing.** A migration
   key would sign the rewritten records, which replaces every author's
   attribution with the key's and needs every copy to accept the rewrite.
   Rejected.
4. **Unsigned tombstones that hide an entry.** Retirement already hides an
   entry from searches (`kajero.core/retire!`) and keeps its content, so a
   tombstone hides without erasing. Rejected as an erasure; retirement
   stays for entries that carry no knowledge.
5. **Splitting labels between envelope and payload by key.** Keeping
   `kind` and `schema` in the envelope would keep staleness windows and
   label counts for erased entries. Rejected, because the allow-list would
   be the first place personal data lands in an envelope.

## Changes to ADR 0002

- "Every record is immutable" holds for envelopes, observations, links,
  page versions and erasure records. A payload is immutable while it
  exists and is deleted only together with a verified erasure record.
- The notebook is a grow-only set of envelopes and erasure records, plus a
  set of payloads that shrinks only by erasure.
- `kajero sync` copies erasure records before payloads and never copies an
  erased payload.
- The blob interface (list, read, write when absent) gains a delete, used
  only for payload keys.
- A flat-file notebook in git is suitable only for notebooks that will
  never need an erasure.
- The migration that renames revision files to their hash renames
  format-1 records to the hash of the whole record and stores format-2
  envelopes under the hash of the envelope; both live in
  `entries/<entry>/revisions/`.

## Consequences

- `kajero.record`, `kajero.store`, `kajero.index`, `kajero.verify` and
  `kajero.checkpoint` learn envelopes, payloads and erasure records;
  `kajero.core` reads an entry from two objects, and every write produces
  two.
- Standing, the pages, `kajero_get` and `kajero_history` show an erased
  record with the erasure's actor, time and reason class, and a selector
  term `erased` finds entries with erased payloads. A writer may revise an
  entry whose current payload is erased, building on its envelope.
- `[[<id>]]` references and links to an erased entry still resolve to its
  id; an erased body cites nothing.
- An observation keeps counting toward standing after its evidence is
  erased, because its outcome is in the envelope.
- Erasing a pasted credential does not make it secret again: the
  procedure rotates the credential first and then erases it.
- Out of scope: legal hold and retention policies (a later decision may
  let a hold refuse erasure records for a label or notebook), the request
  workflow, and customer-managed keys.

## Open questions for the maintainer

- **Whether this suffices under GDPR Article 17 is a legal question this
  ADR cannot answer.** In particular: whether the envelope's actor, time,
  entry id and salted payload hash may stay; whether erased content in
  backups that expire later is acceptable; and how a writer who is a
  person can have their own actor name erased, which this decision does
  not do. The decision assumes actor names are pseudonymous handles
  mapped to people outside the notebook, so erasing a person removes the
  mapping and leaves the records.
- Is a fixed list of reason classes right, and which classes?
- Should an author still registered in the actors file be able to erase
  their own payloads, or only a maintainer?

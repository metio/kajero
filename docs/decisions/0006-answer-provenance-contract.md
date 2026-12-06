---
type: decision
status: proposed
date: 2026-12-06
title: An answer cites entry@revision, and a citation list is verified later by a read-only check that answers metadata only
supersedes: null
---

# ADR 0006: The answer provenance contract

## Decision

**An answer that rests on the notebook cites each entry it used as
`<entry>@<revision>`, with the revision's standing and signature verdict
as the read returned them. `kajero_verify_citations`, `GET
/citations.edn?cite=…` and `kajero verify-citations` check such a list
later and answer, per citation, whether the revision exists, whether it is
still current or which revisions replaced it, its signature verdict now,
its standing derived at the moment asked, and whether the entry was
retired or superseded by another entry. The check answers metadata only:
never a title, body, label, data or evidence, of the cited entries or of
any other.**

1. **Citation grammar.** `<entry>@<revision>`: the entry's full id, or a
   prefix of at least eight characters, then `@`, then the full revision
   hash, `sha256-` and 64 hex digits. Surrounding whitespace is ignored and
   case does not matter. A prefix that fits several entries is answered
   `ambiguous-entry` and is never guessed, and the candidates are not
   listed. The revision is never abbreviated: it is the part that makes a
   citation name one record.
2. **Statuses.** `current` (the revision is the entry's current one),
   `superseded` (a later revision exists; `:superseded-by` lists the
   revisions that name it as their base, `:current-revision` the current
   one), `unknown-revision` (the entry exists and has no revision with that
   hash, including the hash of another entry's revision), `unknown-entry`,
   `ambiguous-entry` and `malformed`. A known revision also carries
   `:signature` and `:signed?`, `:standing` (derived from the observations
   of that revision, not of the current one), `:actor` and `:at` of the
   revision, `:retired?` (and `:retired`, the reason, when it is), and
   `:superseded-by-entries`, the entries linked as superseding it.
3. **A list is judged per citation.** A malformed or unknown citation
   leaves the others answered, in the order given; a list holding the same
   citation twice is answered twice. The answer carries `:checked-at`, the
   instant every standing was derived for, `:counts` per status, and
   `:intact?`: every citation is current, verified, undisputed, not retired
   and not superseded by another entry. The command line exits 1 unless the
   list is intact, so a pipeline can gate on it.
4. **Bounds.** At most 100 citations per check; a longer, empty or
   non-string list is refused whole (`too-many-citations`, `no-citations`,
   `bad-citations`). A citation longer than 128 characters is answered
   `malformed` and not echoed. The HTTP endpoint inherits the query bound
   of the pages (65536 characters).
5. **Output.** The MCP tool answers JSON as every tool does, with the same
   key spelling as `kajero_get` (`intact?`, `superseded-by`); the HTTP
   endpoint and the command line answer EDN. There is one implementation,
   `kajero.core/verify-citations`, over the pure grammar and summary of
   `kajero.provenance`.
6. **Not counted.** A check opens no entry for its caller, so it counts
   nothing in the retrieval records of ADR 0003.

## Context

A reviewer of an agent's answer needs to know what it rested on, whether
that had been checked, and whether it still holds. Every read already
returns the revision hash, the standing and the signature verdict; what was
missing was a stable way to name them in an answer and a way to check the
names later without re-reading the entries.

## Consequences

- **ADR 0002.** The revision hash covers the revision's canonical bytes,
  which name the entry, so a citation names one record in every copy of a
  notebook and keeps doing so when revisions are stored under their hash.
  `:superseded-by` already lists every revision built on the cited one,
  from `:base` and from `:bases`, so a fork shows as two successors without
  a change to the contract. Once heads are derived, `current` means the
  cited revision is the current head.
- **ADR 0004.** One notebook per server today, so a citation carries no
  notebook name and is checked against the notebook the endpoint serves.
  Under notebook isolation, the check is a reader operation, and a
  citation into a notebook the principal may not read answers
  `unknown-entry`, the same as an entry that does not exist.
- **ADR 0005.** The record hash covers the envelope, so a citation of an
  erased revision still names it; the check can then report the erasure
  without returning anything erased.
- A citation reveals nothing new to somebody who can already read the
  notebook; the check returns no content, so a list cannot be used to read
  entries the caller did not name.

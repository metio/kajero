---
type: decision
status: accepted
date: 2026-12-31
title: A record carries one typed signature in the slot it always had, an SSHSIG or an ML-DSA-87 and P-384 composite behind a type line, made under a context string of its kind
supersedes: null
---

# ADR 0009: Composite record signatures

## Decision

**A record has one signature. Its slot holds an SSHSIG, or a type line and
a raw RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` composite made under the
context string of the record's kind.** A record signed today must still be
attributable once a quantum computer can forge Ed25519, so a writer who
holds a composite key signs with it. Neither the slot nor the contexts can
change once a record carries such a signature.

1. **The slot.** The `.sig` file, the SQLite `sig` column and the
   `<key>.sig` object hold either an SSHSIG armor, or

   ```
   mldsa87-p384 <64 lowercase hex digits>\n<raw composite signature>
   ```

   The digits are the SHA-256 of the raw public key. They say which key to
   look for and grant nothing: the key comes from the actors file. The line
   has one text, 78 bytes with its newline. An SSHSIG has nothing before
   its armor and only whitespace after it. Any other bytes are a bad
   signature, so two signatures can not be joined in one slot. The table of
   types is closed, in code, with one row.

2. **The contexts.** `kajero-revision`, `kajero-observation`,
   `kajero-link` and `kajero-page`. A line of the actors file lists the
   ones it grants, so it can admit an actor to observations alone, and a
   signature moved to a record of another kind does not verify.
   `kajero-checkpoint`, `kajero-anchor`, `kajero-binding` and
   `kajero-request` name other objects of kajero and are never granted by
   an actors line. SSHSIG keeps its one namespace, `kajero`.

3. **The verdict.** A composite is judged over the canonical bytes only.
   It reads as `verified` like any other signature and names its type as
   the verdict's scheme. The leaf of a checkpoint states it as
   `verified:mldsa87-p384` in the field that held `verified:canonical`, so
   the tree, the root and the grammar are those of format 1, and a notebook
   without a composite keeps its checkpoint bytes.

4. **Taking over verdicts.** A start takes over from a checkpoint only
   verdicts that say `verified`. An older kajero on the same store states
   `bad-signature` for a composite it can not read, and taking that over
   would keep it until the actors file changed.

5. **A check without an answer.** The ML-DSA backend can fail, which says
   nothing about the signature. The record then reads as `bad-signature`,
   nothing is remembered, no write or sync takes the record, and no
   checkpoint is signed until every record could be judged.

6. **One hash under two kinds.** The tree keys a leaf by the record's hash.
   When a store holds the same bytes under two kinds, a composite verifies
   under one of them at most, so the tree keeps the signed leaf before the
   unsigned one, then the verified one, then the first of revision,
   observation, link and page. The root then does not depend on the order
   the records were read in.

7. **Who signs.** The command line, with the key of the person who runs
   it. A server that held composite keys of its agents would sign for
   whoever took over the server, so every other signer refuses a composite
   key file by name.

## Alternatives

- **A second slot, `<record>.csig.<fingerprint>`**, as tik events and
  kajero's anchors have. An older kajero does not look at it, sees an
  unsigned record, and its `sync --allow-unsigned` copies the record
  without the signature. The typed slot reads as a bad signature there and
  stops the sync. A second slot also needs a schema change of every SQLite
  notebook, a second write order in three stores, and a rule for every mix
  of one good and one bad signature.
- **Both signatures on every record.** It would keep older readers
  verifying, at the price of that rule: a reader that accepts either one is
  only as strong as the weaker, and one that demands both rejects every
  record written before.
- **One context for all records.** A line could then not admit an actor to
  one kind, and only the record's own keys would tell kinds apart.
- **Checkpoint format 2.** An older kajero refuses an unknown format and an
  unknown verdict word alike, so a new number changes nothing for it and
  would make every reader hold two formats.

## Consequences

- Every copy of a notebook is upgraded before its first composite record.
- A composite line takes no `valid-before`. Removing it turns the key's
  records bad, and one bad record refuses a whole sync, so keys are rotated
  by adding a line. After a compromise the good records are kept by a
  retained anchor made before the line goes.
- While an actor also has an OpenSSH line, replacing a composite by a valid
  SSHSIG of that actor goes unnoticed. The type a verdict names is what a
  stricter rule can build on.
- ECDSA accepts `s` and `n-s`, so a second valid slot can be made from a
  known one without the key. Copies may differ in it and in their root.
- A composite record is about 4.7 KB larger than an unsigned one, and one
  check takes several milliseconds of CPU time; a valid checkpoint spares a
  start from repeating them.

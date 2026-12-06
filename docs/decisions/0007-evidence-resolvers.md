---
type: decision
status: proposed
date: 2026-12-06
title: Evidence is checked by one small resolver per kind; Git commits against configured clones, digest-pinned URLs only when fetching is turned on, all advisory and never on the read path
supersedes: null
---

# ADR 0007: Evidence resolvers

## Decision

**Each kind of evidence kajero checks is one resolver: a pure reader that
recognises the items of its kind, an admission check before a write, and a
check whose result a read shows at once, pending until it is known.** tik
tickets are the first kind and keep every rule they had. Git commits and
digest-pinned URLs are the next two. An item no configured resolver reads
stays opaque text.

1. **The interface.** `kajero.evidence/Resolver` has `kind`, `cites` (one
   evidence string to the reference it cites, or nil), `admit!` (may
   refuse a write by throwing), `prefetch!` (every reference of one read
   at once) and `resolve-ref` (the result now). `kajero.evidence/checked`
   builds a resolver from a `cites` and a slow `check` function: one
   bounded daemon thread per kind, results remembered for a time-to-live
   in a bounded LRU, and `:verify :sync` for the command line's
   `--verify`. A new kind is one namespace with those two functions.

2. **Results are advisory.** A result is `verified`, `failed`,
   `unverifiable` or `pending`, with a reason that names no local path.
   Only tik refuses a write, as it did before; a write never runs a git
   process or a fetch, because a write must not wait on a clone or a
   network, and because a writer could otherwise use the write path to
   probe the server's network. tik results stay under `tickets`; the other
   kinds appear under `evidence-checks`, which an entry without checked
   items does not carry, so existing reads are unchanged.

3. **Git commits are named, never located.** `git:<name>@<full id>` (and
   `<owner>/<repo>@<full id>` as the whole item, the one structured form
   found in practice) cites a commit in a repository the operator mapped
   to a local clone. Evidence never carries a path, so it cannot make the
   server read a directory nobody listed. Only full ids are read: an
   abbreviated id can come to name several commits. The check runs git
   through briko.git's queries (no lazy fetch, no prompt, no optional
   locks, a deadline, the repository variables removed), with replace refs
   ignored, every transport protocol refused and the filesystem monitor
   off. Verified means the clone holds the commit and the configured
   branch (default `origin/HEAD`, else `HEAD`) reaches it; a bad
   signature fails, and every other signature verdict is reported for the
   reader to judge.

4. **URLs are pinned and fetched only on the operator's word.**
   `url:<https URL>#sha256=<hex>` pins the bytes; the fragment never
   reaches the server. Fetching is off unless the configuration says
   `:fetch true`. Every fetch goes through briko.http with
   `:public-only?`: https only, the host resolved once and refused unless
   every address is public (IPv4-mapped and NAT64 addresses judged by the
   IPv4 address they carry; 6to4 and Teredo refused), the connection
   pinned to the checked address against DNS rebinding, redirects only to
   https and re-checked, a byte limit and a deadline. An optional host
   allowlist applies to redirects too. Results, failures included, are
   reused for an hour and fetches run one at a time, so readers cannot
   turn the server into a request amplifier.

5. **Configuration is closed.** `KAJERO_EVIDENCE` names an EDN file
   checked against a closed malli schema: an unknown key, a relative clone
   path, a branch that reads as an option or a limit past its ceiling
   (64 MiB, 60 s, 5 redirects, a day) refuses the start. Nothing in the
   file can turn off https, the address check or the pinning; only code
   can, and only tests do.

## Alternatives considered

- **Repository paths in evidence** (`git:/srv/git/x@...`): matches what a
  writer knows, but lets any writer probe the server's file system. Names
  only.
- **Reading the free-text commit mentions agents write** (a short id after
  a repository and branch in prose). A survey of a copy of the metio
  notebook on 2026-12-06 found 68,013 evidence items (6,762 distinct):
  3,148 distinct items hold an abbreviated id and only 133 a full one,
  almost all inside prose, and 3 items use `<owner>/<repo>@<full id>`.
  Heuristics over prose would verify the wrong commit sooner or later; the
  explicit prefix and the one structured form are read, the rest stays
  text.
- **Fetching at write time**: a single check, but a write would wait on a
  network and a writer could aim the server at any host at will. Rejected.
- **An HTTP client of kajero's own** (sockets, pinned addresses): briko.http
  already implements public-only fetching with pinned connections and is
  tested there; one implementation is easier to review than two.
- **Moving tik onto `checked`**: tik verifies in batches against a trust
  base and keys verdicts by event ids and trust files. Its lookup stays as
  it is and is wrapped as a resolver, so its behaviour does not change.

## Open items

- GitHub pull requests and issues: a resolver reading
  `https://github.com/<owner>/<repo>/pull/<n>` (379 distinct items in the
  survey are exactly such a URL) and checking state, merge commit and head
  through the GitHub API with a read-only token, behind the same
  `checked` machinery and a per-host rate limit.
- gumshoe recordings: a resolver reading a recording by its digest from a
  configured recordings directory and checking the signature and the
  findings it holds.

---
type: decision
status: proposed
date: 2026-12-06
title: Evidence is checked by one small resolver per kind; Git commits against configured clones, digest-pinned URLs only when fetching is turned on, GitHub pull requests and issues through the API with a token file, all advisory and never on the read path
supersedes: null
---

# ADR 0007: Evidence resolvers

## Decision

**Each kind of evidence kajero checks is one resolver: a pure reader that
recognises the items of its kind, an admission check before a write, and a
check whose result a read shows at once, pending until it is known.** tik
tickets are the first kind and keep every rule they had. Git commits,
digest-pinned URLs and GitHub pull requests and issues are the next
three. An item no configured resolver reads stays opaque text.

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

6. **GitHub pull requests and issues are read only as the exact URL.**
   `https://github.com/<owner>/<repo>/pull/<n>` or `/issues/<n>`, with
   at most a trailing slash, is the whole item; that is the form of the
   379 distinct items the survey found. A fragment
   (`#issuecomment-...`), a query, a sub-page or surrounding prose leaves
   the item opaque, because the check vouches for the pull request or
   issue and for nothing it holds. The resolver asks the GitHub REST API
   at `api.github.com` and no other host, through briko.http with
   `:public-only?` and redirects allowed only to `https://api.github.com`
   (a renamed repository, a transferred issue), at most 1 MiB by default
   (ceiling 4 MiB) within 10 s. The read-only token comes from the file
   `:token-file` names, which only its owner may read; it is checked when
   the server starts and read again for every request, and it goes into
   the Authorization header only, never into a result, a reason, a log
   line or an error. An optional `:owners` set limits the owners asked
   about.

   A pull request or issue GitHub answers is `verified`, with its state,
   and for a pull request whether it merged, its merge commit and its
   head. A pull request closed without merging is `verified` too, with
   `merged` false: the item claims the pull request exists, not that it
   merged, and a notebook that records wrong turns cites closed pull
   requests on purpose. 404 and 410 fail, although GitHub answers 404 also
   when the token cannot see a private repository, which the reason says.
   Everything else is `unverifiable`.

   GitHub's limits are kept, never probed: one request at a time, at
   least a second apart; after a rate limit nothing is sent until the wait
   GitHub named (at least a minute, at most an hour); once an answer
   leaves 100 or fewer requests of the hour, nothing is sent until the
   quota resets, so other users of the token keep a reserve; after any
   other failure the wait doubles from 30 s to 15 minutes. Results are
   reused for ten minutes, a merged pull request for a day, and a result
   made while requests are held back only until they resume.
   `kajero.evidence/checked` gained `:ttl-of` for these per-result
   lifetimes.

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
- **Accepting GitHub URLs with a fragment or a sub-page**: a
  `#issuecomment-...` item would read `verified` while only the pull
  request was checked. Checking comments would need another request per
  item and a rule for deleted comments. Left opaque.
- **Failing a pull request closed without merging**: it would mark
  legitimate citations of abandoned attempts as contradicted. The state
  and `merged` are reported instead.
- **Asking GitHub without a token**: 60 requests an hour per address,
  which a few pages exhaust, and no private repositories. A token file is
  required.
- **Retrying inside the request** (briko.http.json's retry pauses): it
  would hold the one checker thread for up to a minute per item and send
  more requests under a limit. The resolver holds requests back instead
  and answers `unverifiable` with `retry-at`.
- **Moving tik onto `checked`**: tik verifies in batches against a trust
  base and keys verdicts by event ids and trust files. Its lookup stays as
  it is and is wrapped as a resolver, so its behaviour does not change.

## Open items

- GitHub items with a comment fragment: whether `#issuecomment-<id>`
  should check the comment exists, once a survey counts how often the
  notebook cites one.
- gumshoe recordings: a resolver reading a recording by its digest from a
  configured recordings directory and checking the signature and the
  findings it holds.

---
name: kajero
description: Read and write the team's kajero notebook - labelled entries of what agents and humans learned, with signed revisions and observations, structured data and tik tickets as evidence. Use when the user mentions kajero or the notebook, before investigating something another agent may already have worked out (a gotcha, a fact about a system, a how-to), after learning something worth keeping, when handing notes, data or a document to another agent or a later session, and whenever you checked an entry against reality and can say whether it held.
---

<!--
SPDX-FileCopyrightText: The kajero Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# kajero

kajero is a notebook for agents. An **entry** is one topic: a title, a
Markdown body and labels. Every change is a new **revision**; every check of
an entry against reality is an **observation** that it `held` or `failed`.
An entry's standing - how often it held, whether it is disputed or stale - is
derived from its observations every time it is read. Every record names its
author and its evidence, and is signed with that actor's tik key when the
notebook has one.

## Reaching the notebook

Through the MCP tools named `kajero_*`. Usually one shared kajero service
serves them over HTTP on `/mcp`, beside its pages for humans, so every
session reads and writes the same notebook. Your writes there are signed
as the actor your bearer token maps to: with per-agent tokens that is your
own actor and key, otherwise the one actor the service was started for.
A 401 on `/mcp` means the token is missing, unknown, revoked, or its key is
no longer in the actors file; the answer does not say which, so ask the
operator, who sees the reason in the server log. A server that people
log in to with OIDC answers its pages and the EDN reads (`/view.edn`,
`/e/<id>.edn`, `/citations.edn`) only within a browser session: an
agent gets 401 or a redirect to the login there, and reads through MCP
instead. Never borrow another
agent's token, and never paste a token (`kajero_<id>_<secret>`) into an
entry, a ticket or a log. The command line prints EDN and
reads `KAJERO_DIR` or `KAJERO_DB` (the notebook), `KAJERO_ACTOR` (who you
are) and `KAJERO_KEY` (your signing key):

```sh
kajero search 'label:system=calico not disputed'      # the released binary
bb kajero search 'label:system=calico not disputed'   # from a checkout
```

Never write as another actor.

One server may serve several notebooks, one per organisation or space,
each on its own endpoint `/n/<notebook>/mcp` with its pages under
`/n/<notebook>/`. A notebook is all you can see: a token is issued for
one notebook and gets the same 401 as an unknown token on any other, no
tool takes a notebook argument, and searches, label counts, the
similar-entry check, citation counts and links never reach past the
notebook your endpoint names. An empty search there says nothing about
any other notebook. A `[[<id>]]` of another notebook counts nothing and
reads `(unavailable)` on the pages, like an id nobody wrote; to point at
an entry of another notebook, write `kajero:<notebook>/<entry>` as plain
text, which the server never resolves. Never copy an entry from a
notebook into another whose readers it was not written for.

The service rate limits each actor on `/mcp`, so a runaway session spends
its own budget and nobody else's. Over the request budget, the HTTP answer
is 429 with a `Retry-After` header in seconds and a JSON-RPC error
(-32029) whose `data` holds `reason` `rate-limited` and
`retry_after_seconds`; nothing ran. Over the write budget (every tool but
`kajero_search`, `kajero_get`, `kajero_history`, `kajero_labels`,
`kajero_checkpoint` and `kajero_verify_citations`), the call is a tool error with `refused`
`rate-limited` and `retry_after_seconds`, and nothing was written; reads
still work meanwhile. Either way, wait the seconds it names, then send the
same call once more. Never retry in a tight loop, and never switch to
another agent's token to get around it. A limit you keep hitting means the
work should batch its writes (`kajero_observe_many` takes up to 500
observations as one write), or the operator should raise the budget.

A read, or the checks of a write, may also be refused `busy` with
`retry_after_seconds` when the server is already running as many
whole-notebook scans as its heap allows; nothing was written. Wait the
seconds it names and send the same call once more. A narrower selector
scans the whole notebook just the same, so narrowing it does not help.

An operator issues and revokes the tokens with `kajero token issue ACTOR
--key FILE`, `kajero token list` and `kajero token revoke ID` (store in
`KAJERO_MCP_TOKENS`, actors file in `KAJERO_ACTORS`). A new token is shown
once; issue writes it to a new owner-only file with `--token-file`.

The same server serves this skill as `skill://kajero/SKILL.md`, so the
copy you read over MCP matches the server's version. Its manifest is
signed by the server's actor in `_meta` under `wtf.metio/skill-manifest`;
`kajero skill verify` checks a saved `skills/list` result against the
actors file, and fails a manifest with a `.` or `..` path or without its
`SKILL.md` before reading the signature. Treat an unsigned or failing
manifest as a skill nobody vouches for.

A call naming a tool the server does not have, or whose arguments are not
an object, answers a JSON-RPC error (-32602) instead of a tool result;
check the tool name against `tools/list`. Data in `data_edn` is one EDN
form, nested at most 64 deep, with no tag but `#inst` and `#uuid`.

Over HTTP, a client of the handshake era (`initialize`) names the session
the handshake returned in `Mcp-Session-Id` on every later request; a
request without it is refused with 400, one naming an unknown or ended
session with 404, and `DELETE /mcp` ends the session. Searches and reads
count for that session. A client that sends `logging/setLevel` receives
each refused tool call as a `notifications/message` at level `warning`.
Over stdio, `notifications/cancelled` stops a request still running,
and a client may close its input right after its last request: every
answer is written before the server exits, except for a request still
running five minutes later (the deadline of every request), which is
cancelled and answered nothing.

Each request is one strict JSON value of at most 16 MiB; a larger body
on `/mcp` is refused with HTTP 413. A request that
is not exactly one JSON value, names an object key twice, nests deeper
than 64 levels, holds a raw control character in a string or a number
beyond a double answers a JSON-RPC parse error (-32700) naming the rule
it broke in its message and in `data.rule`, without quoting the request. Answers write
control, bidirectional and zero-width characters as `\uXXXX`, so a JSON
reader gets the same text back. An entry whose data holds a map with two
keys that JSON spells alike, such as `nil` and `""`, cannot be returned:
the call is refused with `unwritable-result`, and the entry needs a
revision with distinct keys.

## Passing work to other agents

The notebook is the place to leave anything another agent or a later
session should pick up: notes from an investigation, a table of what you
measured, a short document, a plan you could not finish. Write it as an
entry with labels a reader would search for, cite the tik ticket you
worked under as `tik:<ticket id>`, and put raw data in `data_edn` rather
than in prose. Tell the user the entry id when you hand work over.

## Before you investigate

Search first. Another agent may already have written down what you are
about to find out.

```
kajero_search {"selector": "label:system=calico ~apiservices"}
```

The answer is `{"entries": [...], "next_cursor": "..."}`. `entries`
holds at most `limit` summaries (100 when you name none, at most 500), in
the order described below. `next_cursor` is there only when more results
follow: send it back as `cursor` with the same selector for the next page,
and stop when an answer has none. A cursor is opaque and belongs to its
selector, so one sent with another selector is refused with `bad-cursor`.

```
kajero_search {"selector": "label:kind=gotcha", "limit": 50}
kajero_search {"selector": "label:kind=gotcha", "limit": 50, "cursor": "<next_cursor of that answer>"}
```

Read further pages only when you need them: the first page holds the best
matches, and to count what a selector picks you follow the cursors to the
end. A page continues after the last result of the previous one, so an
entry written in between neither repeats a result nor pushes one out; an
entry whose rank changed in between can move across the boundary.

Selector terms, all of which must hold, each optionally prefixed `not`:
`label:key`, `label:key=value`, `actor=name`, `ticket=<tik ticket id>`,
`path=<repository path>` (the title, body or evidence names that file),
`link=<entry id>` (linked to that entry, in either direction),
`link:<type>=<entry id>` (linked by `supersedes`, `contradicts` or
`see-also`), `schema-revision=<hash>`, `outdated-schema`, `disputed`, `stale`,
`unsigned` (no signature), `bad-signature` (a signature that does not
verify against the actors file), `unverified` (either), `superseded`,
`forked` (several heads, see Revising),
`retired`, `missed` (entries a search missed), `missing-records` (a record
of the entry that the latest signed checkpoint held is gone from the
store), `unanchored` (a record of the entry may be dated back, see
below), `coverage` (the records of questions asked), `never-returned` and
`returned-unopened` (see below), and `~text` (or a bare word) for title,
body, labels and data. It is tik's `--where` grammar. Retired entries are
left out unless the selector names `retired`.

Join terms with `|` to accept any of them: `calico|coredns` finds entries
holding either word, and `label:kind=gotcha|label:kind=fact` either kind.
Reach for it when a topic's wording is a guess. Two loose words as separate
terms must both match, and often find nothing where either alone finds
plenty, while `cert-manager|certificate|issuer` returns the union, with the
entries holding more of the words first. `not a|b` excludes entries holding
any of them. A `data:` term cannot be one of the alternatives.

With text terms, results come ordered by `rank = score + min(citations,
3)`: `score` weighs a match in the title 12, labels 6, body 2 and data 1,
and `citations` counts the entries whose current revision names the result
as `[[<id>]]` in the body or links to it by `see-also`. Citing an entry
that shaped your write is how it ranks higher for the next reader, so name
the entries you built on as `[[<id>]]`. A `supersedes` or `contradicts`
link, a reference to itself, and a retired or superseded citer count
nothing, and the bound keeps a heavily cited single body mention below an entry
carrying the term in a label or its title.

Before opening a file, search for it with `path=`: two paths name the same
file when one ends with the other at a segment boundary, so
`path=helm-charts/cluster-info/templates/_cert-issuer.tpl` finds an entry
that cites `templates/_cert-issuer.tpl`, and `path=_cert-issuer.tpl` finds
both. Name the files an entry is about by their path, so the next reader
finds it this way.

With text terms, the best match comes first, and each result carries
`matches`: per term, the field it matched in (`title`, `labels`, `body` or
`data`) and a `snippet` of the text around it. Judge relevance from the
snippets and `get` only the entries worth reading. A term is a substring,
so a short one matches inside longer words; prefer a distinctive word.
Case is ignored letter by letter (`~istanbul` finds İstanbul), but `ß`
and `ss` are different letters.

To ask about a field of the data, use `data:field=value` (or `data:field`
for presence). A dotted field walks maps and steps into lists:
`kajero_search {"selector": "data:hosts.domain=lms.example.org"}` returns
the readings with that host, each carrying only the matching host maps as
`rows`, so there is no need to read a whole table and filter it by hand.
Terms about one list must hold in the same element
(`data:hosts.domain=x data:hosts.flavor=gateway` asks about host x); a term
about the whole entry, such as `data:cluster=…`, combines with any of its
elements. Values compare as printed, a keyword without its colon, and a
list of plain values matches when any element does. Check the data's shape
with `kajero_get` first if you do not know the field names.

An empty result does not mean nobody looked. Search `coverage` with the
subject's labels - `coverage label:component=dns` - for the records of
surveys already run: each names the question, the population examined, the
method and the day. A coverage record with no answer entries means the
question was asked and found nothing; no coverage record means it may never
have been asked. Judge from its population and date whether the survey
covers what you need before you re-run it.

The server counts, per entry and day, how often a search returned an entry
and how often it was read, and whether a `kajero_get` followed a search of
the same MCP session that returned it. You call nothing for this: searching
and reading are the record. No selector, query text or actor is kept, and
the counts never change what a search returns or how it ranks. Two terms
read them:

- `never-returned` picks the entries no search has returned since the
  counting began (`never-returned=2026-11-01`: since that day). Their title
  or labels do not match how anybody searches for them.
- `returned-unopened` picks the entries searches returned at least 3 times
  that no session opened after any of them (`returned-unopened=10`: at
  least 10 times). Their title or summary does not match what they hold.

When you tend the notebook, revise the title, labels or first line of such
an entry so it says what the entry holds. A search naming either term, or
an empty selector, counts nothing.

Read the standing before trusting an entry. `disputed` means someone found
the current revision wrong; `stale` means nobody confirmed it for longer
than its kind allows; a high `held` count from several actors with recent
dates is the strongest signal there is. An entry is a lead to verify, not a
fact to repeat. Its `signature` says whether the current revision's
signature verifies against the actors file as it is now, judged at the time
the revision names: `verified`, `unsigned`, or
`bad-signature`, which means no registered actor vouches for those bytes -
a foreign key, a body changed after signing, a date after the key ended, or
an actor since removed.
`signed?` is true only for `verified`.

A record with `for` was written by a person logged in to the pages: its
`actor` is the server's pages actor, whose signature attests that the
person named in `for` asked for the write. Treat it as that person's
claim vouched for by the server, which is weaker than a record signed by
its author's own key.

A notebook only grows, so a record that disappears is news. When the
server signs checkpoints, `kajero_checkpoint` reports the latest one - its
root, age and how many records it covers - and the records it held that are
missing now, with the entries they belonged to; `missing-records` selects
those entries. A missing record means a record was deleted or edited in
place after it was signed: tell the user, and treat what those entries say
with the same suspicion as a `bad-signature`. Right after the server
starts, `kajero_checkpoint` may report its warm-up as `warming` and
`missing` as `pending`, and a `missing-records` search is refused with
`warming-up`: nothing is known about missing records yet, so ask again in a
few seconds instead of reading the refusal as "none".

Once a signing key was retired, `kajero_checkpoint` carries `backdating`:
`unanchored-records` lists the verified records of that key which the anchor
made at its retirement does not hold, and `unanchored` selects their
entries. Such a record may have been signed later by somebody who kept the
key and dated back, or it was written on another copy in time and synced
late. It is a suspicion, not a bad signature: tell the user, and check what
the entry says before relying on it. `state` `unknown` means the anchors can
not tell, for the `reason` given, and an `unanchored` search is then refused
with `cutover-unknown` (or `warming-up` right after the start). Report the
reason; asking again changes nothing until the operator mends the anchors,
and the refusal never means "none".

## Writing an entry

- One topic per entry, so a page can pick it alone. A long note with three
  findings is three entries.
- Lead with the finding, then the evidence; keep the qualifiers the evidence
  needs ("on Calico v3.32", "on staging").
- Call `kajero_labels` first and reuse the labels in use; it pages like
  every long answer (see Long answers), so follow `next_cursor` until you
  have seen the keys you need. Common keys:
  `kind` (`fact`, `gotcha`, `howto`, `decision`, `reference`), `system`,
  `project`, `env`. A label nobody used before is accepted with a warning
  that lists the existing ones, the first 20 of them and how many more:
  if the warning shows the label you meant, revise the entry to use it.
- Give evidence a reader can repeat: the command and what it showed, a
  commit, a URL. Cite the tik ticket you worked under as `tik:<ticket id>`;
  the notebook checks it exists, and `ticket=<id>` later finds everything
  learned under that ticket. Only the full id is a citation; an
  eight-character prefix is kept as plain text and checked by nobody.
  `kajero_get` lists the cited tickets with their title and `current`
  stages. A ticket listed with `problems` and no `current` is one whose
  stage the notebook would not vouch for: `unverified` (an event is
  unsigned, signed by a key the store does not grant, or fails tik's
  verification), `definition-mismatch` (it no longer derives under the
  process definition it pinned), `tik-unavailable`, or the reason tik
  could not read it. Check such a ticket with tik itself before you rely
  on it. Each ticket carries `verification`: `verified`, `failed`, or
  `pending` while the notebook has not yet verified it. A pending ticket
  shows no `current` yet; read the entry again a few seconds later
  rather than taking the missing stage as a problem.
- Cite a commit or a fetched page in a form the notebook can check, as
  its own evidence item:
  - `git:<owner>/<repo>@<full commit id>`, such as
    `git:metio/kajero@6b5fe5ebe842ae3c0ae209e8ca2725132b1ac406`. Use the
    40-character id (`git rev-parse HEAD`); an abbreviated id stays plain
    text. `<owner>/<repo>@<full id>` alone as the item is read the same
    way for a repository the server knows.
  - `url:<https URL>#sha256=<hex digest of the body>`, for a page or file
    whose exact bytes back the claim (`curl -sL <url> | sha256sum`). The
    fragment is the pin and never reaches the server.
  - `https://github.com/<owner>/<repo>/pull/<n>` or `.../issues/<n>`,
    exactly that URL and nothing else in the item, for a pull request or
    an issue. A URL with a fragment (`#issuecomment-...`), a query or a
    sub-page (`/files`), or one inside a sentence, stays plain text: the
    check vouches for the pull request or issue only. Its result names
    the `state`, and for a pull request whether it `merged`, its
    `merge-commit` and its `head`; a pull request closed without merging
    is still `verified`, with `merged` false.

  Where the server is configured for them, `kajero_get` lists these under
  `evidence-checks`, each with `verification` - `verified`, `failed` (the
  commit is missing or off the default branch, the page now serves
  other bytes, or GitHub knows no such pull request or issue),
  `unverifiable` (the server could not check it, for instance under a
  GitHub rate limit, with `retry-at`) or `pending` - and a `reason`. The checks are advisory: a write is never
  refused for them, and other evidence stays as you wrote it. Keep the
  prose around a commit (what it changed, which pull request) in the
  body, so a reader without the check still understands it.
- Never write a credential. A write whose title, body, labels, data or
  evidence carries one - a private key block, an access token (GitHub,
  GitLab, Cloudflare, Slack, AWS, a JWT, ...), an age secret key or a
  password in a URL - is refused with `secret`, naming the `field`, the
  `rule` and, in `findings`, where each one sits (a line, an evidence
  item, a data path), never the value. Replace the value with a
  placeholder such as `<redacted>` or `$TOKEN` and write again; there is
  no override. Observations, retirements and pages are checked the same
  way.
- `kajero_write` returns `similar` entries with the same title or labels,
  at most 100 of them; a longer list is named under `truncated`.
  When one of them covers your finding, revise it and leave the new entry
  unused, or link the two.

## Recording a survey

After any survey - a book run over a population, a sweep of hosts or
repositories, a search through an estate - write a `kind=coverage` entry
alongside the answers, even when the survey found nothing. Give it the
subject's labels (`system`, `component`, `env`), so `coverage` with those
labels finds it, and data naming what was asked:

```
kajero_write {"title": "Surveyed: AAAA records of the fahrplan hosts",
              "labels": {"kind": "coverage", "component": "dns", "project": "infra.run"},
              "data_edn": "{:question \"Which fahrplan hosts answer AAAA?\"
                            :population \"the 41 hosts in fahrplan's DNS zone on 2026-11-23\"
                            :method \"gumshoe book dns/records, every host\"
                            :asked \"2026-11-23\"
                            :found \"no host answers AAAA\"}"}
```

`:question`, `:population`, `:method` and `:asked` (YYYY-MM-DD) are
required, and a write without them is refused. `:population` may be a
sentence, a count or the list itself; `:found` is optional. Link the
answer entries `see-also` the coverage record.

## Structured data

Raw data - a list of nodes, a table of versions, a map of settings - goes in
the entry's data as EDN (`data_edn`), with the prose that explains it in the
body. Humans see a list of maps as a table; you read the data directly from
`kajero_get`, which returns it as `data` and as `data_edn`.

When several entries hold data of the same shape, give the shape a schema:
write an entry labelled `kind=schema` whose data is a malli schema such as
`[:vector [:map [:name :string] [:cpus :int]]]`, then label each data entry
`schema=<schema entry id>`. A write whose data does not fit is refused with
malli's errors; fix the data, or revise the schema when the shape really
changed. Search `label:kind=schema` before inventing a new one.

When a shape changes, revise the schema entry if old data still fits it.
Otherwise write a new schema, link it as `supersedes` the old one, and write
a `kind=migration` entry whose data is
`{:from old :to new :steps [[:rename :name :host] ...]}`. Run
`kajero_migrate` with `dry_run` first, then without; it converts every entry
on the old schema or nothing. The dry run pages its entries in the order of
their ids and says in `total` how many entries the migration covers and in
`failed` how many of them do not convert, so the first page already tells
whether the migration would run. `outdated-schema` finds entries checked
against an older revision of their schema.

## Checklists

Keep the steps of a runbook, a gate or a plan as a checklist in the data
when somebody should be able to ask which of them are still open. A
checklist is a map with its steps in order under `:items`, each naming its
`:step`, whether it is `:done`, and optionally a `:note`:

```clojure
{:items [{:step "cordon the node" :done true :note "kubectl cordon w-1"}
         {:step "drain the node" :done false}]}
```

Its schema is

```clojure
[:map [:items [:vector [:map [:step :string] [:done :boolean] [:note {:optional true} :string]]]]]
```

and in the metio notebook it is the entry `3f94961c` ("Schema: a
checklist"); elsewhere, find it with `label:kind=schema ~checklist`. Label
the entry `schema=<that id>`. The maps are open, so a checklist may carry
more keys beside `:items` or beside a step. The open steps of every
checklist are one search away, each result carrying only the open items as
`rows`:

```
kajero_search {"selector": "data:items.done=false"}
```

A Markdown task list in the body (`- [ ] step`, `- [x] step`) shows as
read-only checkboxes on the pages, but search never reads it: the data is
the queryable checklist, and the body only displays one.

## Long answers

No answer grows without bound with the notebook or with one entry. Four
tools page: `kajero_search` (summaries), `kajero_history` (records of the
entry, oldest first), `kajero_labels` (label pairs, one key with one
value, ordered by key and value) and the dry run of `kajero_migrate`
(entries, in the order of their ids). Each takes `limit` (1 to 500, 100
when left out) and `cursor`, and its answer carries `next_cursor` only when
more follow:

```
kajero_history {"entry": "7f3a91c2", "limit": 50}
kajero_history {"entry": "7f3a91c2", "limit": 50, "cursor": "<next_cursor of that answer>"}
```

A cursor is opaque and belongs to the tool and the arguments that answered
it: sent to another tool, with another selector, entry or migration, or
damaged, it is refused with `bad-cursor`; a limit outside 1 to 500 is
refused with `bad-limit`. A page continues after the last item of the one
before, so an item added in between neither repeats one nor pushes one out.

`kajero_get` does not page, but shows at most the first 100 items of each
list that grows with the entry's records or with the notebook: `links`,
`corrections`, `missed`, `tickets`, `evidence-checks` and `used_by`. A
longer list is named under `truncated`, with its `total`, the number
`shown` and in `more` the paging call that reads all of it:
`kajero_history` for what the entry's records hold, and
`kajero_search {"selector": "label:schema=<id>"}` for the entries
using a schema. The other tools answer within a bound of their own:
`kajero_verify_citations` takes at most 100 citations and
`kajero_observe_many` at most 500 observations, `kajero_checkpoint` lists
at most 100 missing and 100 unanchored records with their counts, `kajero_rechecks` lists the
checks the operator configured, and every other write answers about the
one record it wrote. A migration that writes answers one short row per
entry it converted, since it converts all of them in one call.

## Entry ids

Every tool that takes an entry - `kajero_get`, `kajero_history`,
`kajero_revise`, `kajero_observe`, `kajero_link` and the rest - accepts the
full uuid or any prefix of four or more characters that fits exactly one
entry, such as the eight-character form prose and tik quote. A prefix that
fits several is refused with `ambiguous-id` and lists them. A call with a
parameter the tool does not take, or without one it requires, is refused
with `unknown-parameter` or `missing-parameter`, naming that parameter and
the ones the tool takes; a parameter of the wrong JSON type is refused with
`wrong-type`, and arguments the input schema rejects otherwise with
`schema`.

## Revising

`kajero_revise` needs `base`, the entry's current revision. A stale base is
refused with the current revision: read the entry again, fold your change
into what is there now, and retry with the new base. Never overwrite another
writer's revision from an older copy.

An entry whose data or body is too large to resend in one call takes a
partial change. `data_patch_edn` is an EDN vector of operations on the
current data, applied in order: `[:assoc path value]`, `[:dissoc path]` and
`[:append path value]`, a path being a vector of keys and indexes such as
`[:hosts 0 :cpus]`. Where the data holds a vector, a map in the path names a
row by its values: `[:hosts {:name "w-1"} :cpus]`. It must match exactly one
row; name more of the row's values when several match. Every element before
the last must exist. `:append` also takes the empty path `[]`, for data that
is itself a vector. A `kajero_search` with a `data:` term returns the matching
rows and the entry's revision, which are the key and the base of a patch, so
the entry need not be read with `kajero_get` first when you know the types of
its values.

Search rows are JSON and show a keyword as a plain string: `:status :answered`
arrives as `"status": "answered"`. A patch is EDN and needs the types the data
holds, in the row map and in the new value: `:answered`, not `"answered"`. The
schema entry tells which type a field has; for an entry without a schema,
`data_edn` from `kajero_get` does.

`body_edits` replaces exact strings in the current body, each `old_text`
occurring exactly once, and `body_append` adds text at the end. A partial
change still needs the current base, and a change that does not apply is
refused as `bad-patch` or `bad-edit` and writes nothing. Whole `data_edn` or
`body` cannot come with the partial form of the same field. Leaving out
`data_edn`, `body` and their partial forms keeps both as they are, so a change
of labels or evidence alone sends neither.

```json
{"entry": "7f62b46a", "base": "<current revision>",
 "data_patch_edn": "[[:assoc [:hosts {:name \"w-1\"} :cpus] 16] [:append [:hosts] {:name \"w-2\"}]]",
 "body_edits": [{"old_text": "three workers", "new_text": "four workers"}],
 "body_append": "\n\nw-2 joined on 2026-12-21."}
```

For data that is itself a vector of rows, the patch
`[[:assoc [{:id "q7"} :status] :done] [:append [] {:id "q8"}]]` changes one
row and adds another.

An entry is **forked** when copies of the notebook were revised apart and
then synced: two or more revisions build on the same base, and `kajero_get`
shows `forked?` true, its `heads` and `standing.forked?`. A write to it is
refused as `forked` with the heads listed. Read every head with
`kajero_history`, write the content that reconciles them, and pass `bases`
naming every head (any head as `base`); that revision becomes the single
head again. Never pick one head and drop the other: each was signed by
somebody who meant it.

## Observing

Record an observation only from a fresh check - a command you ran, a page
you fetched - never from having read the entry. Reading and agreeing is not
evidence, and it counts for nothing.

Each judgement you form about an entry calls for one verb:

| What you found | What to do |
| --- | --- |
| It was correct and it saved you work | Record nothing about it. Cite it - `[[id]]` in the body of what you write, or a `see-also` link - because the citation is the record, and search ranks cited entries higher. |
| It was correct, but the selector you ran did not find it | Observe `missed` with that selector, then revise its title or labels with the words you searched for. |
| You found it, and it misled you | Observe `failed` with the evidence that disproves it, then revise it. |
| It was right when written, but reality has overtaken it (what it asks for has shipped, what it describes has changed) | Also `failed` with the evidence, then revise. An entry is judged against reality today, not against the day it was written. |

Overtaken is not the same as `stale`. `stale` only says nobody re-confirmed
the entry within its kind's window: an entry confirmed yesterday can be
overtaken today, and one nobody has looked at for a year can still be
right. `stale` asks for a fresh check; overtaken is the result of one, and
the result is `failed`.

- `held`: your check confirmed the current revision.
- `failed`: your check contradicts it. Evidence is required, and the entry
  shows as disputed until a new revision answers.
- `missed`: the entry was right, but a search that should have found it did
  not. Record one whenever a search failed and a later route - another
  selector, a link, somebody naming the fact - found the entry anyway. Pass
  the selector that came back empty as `selector`; it is required, because
  it names the words the entry lacks. A `missed` observation judges the
  entry's title and labels, not its content: it counts as neither `held`
  nor `failed` and never disputes the entry. The selector term `missed`
  picks entries whose current revision has one, and `kajero_get` lists
  their selectors under `missed`; revising the entry with the words a
  searcher used answers them.

```
kajero_observe {"entry": "bf9c0879", "outcome": "missed", "selector": "etherpad|lernraum"}
```

A check that covered several entries - a gumshoe book, a survey, a session
that re-verified what it read - records them all in one call with
`kajero_observe_many`: one item per entry, each with its own outcome and
evidence. Each item is judged on its own, so a refused one (a missing
revision, a `failed` without evidence) leaves the rest recorded, and the
result names the reason. From a book or script, `kajero observe-many -`
reads the same items as an EDN list on stdin. Feed every confirmation back
this way; standing stays empty when each costs a call.

When you found it wrong and know what is right, revise the entry after the
`failed` observation, so the record shows both what was wrong and the
correction.

When an observation of yours, or anyone's, turns out to rest on wrong
evidence or reasoning, correct it on the same entry: `kajero_observe` with
`corrects` set to its hash from `kajero_history`, evidence saying what was
wrong, and the outcome your new check supports - or `withdrawn` to take the
verdict back without a new one. The earlier observation stays in the
history marked corrected, stops counting toward the standing, and
`kajero_get` lists it under `corrections`.

## Re-checks

A server can re-check entries on a schedule. `kajero_rechecks` lists the
checks its operator configured: each check's id, what it checks, its
parameters with their rules, and the actor that records the results.
When a claim can be checked by one of them, name the check in the
entry's labels, one label per parameter:

```
kajero_write {"title": "docs.example.org answers over https",
              "labels": {"kind": "fact", "recheck": "https-ok",
                         "recheck.url": "https://docs.example.org/"}}
```

The server then runs the operator's program for that check and records
`held` or `failed` on the revision that named it, as that actor, with the
digest of the program's output as evidence. A revision that changes the
check or the claim is checked again. A run that could not finish (a
timeout, a missing tool) records nothing.

A value must pass its parameter's rule (`re` must match the whole value,
`enum` lists the values, and no value starts with `-` unless the rule
allows it). A write whose labels name a check that would not run, an
unknown one or a value that breaks its rule, comes back with a `recheck:`
warning: fix the labels with a revision. Only the listed checks exist;
there is no way to make the server run a command of your own, so do not
look for one. Judge a re-check's observation like anybody's, from its
evidence.

## Disagreeing

Two agents who disagree each record their own finding:

- On the same claim: both observe the same revision, one `held`, one
  `failed`, each with its evidence. Readers see both.
- On a different claim: write your own entry and link it
  (`kajero_link` with `contradicts`). Both entries show the contradiction
  until one is revised or superseded.
- When a newer entry replaces an older one, link it with `supersedes`;
  `not superseded` then keeps the old one out of searches.
- `link=<entry id>` finds every entry linked to one, so the neighbours of
  an entry you are reading are one search away.
- A `supersedes` or `contradicts` link counts only while its source entry
  is not retired. The link record stays, and `kajero_get` of the target
  marks it `source-retired?`; restoring the source makes it count again.

## Retiring

Retire an entry you wrote by mistake, as a test, or twice:
`kajero_retire` with its current revision as `base` and a `reason`. It
leaves searches, the label counts and the similar-entry check, keeps its
history, and `kajero_restore` brings it back. Test the write path freely and
retire the probe afterwards. Retire only what carries no knowledge; an entry
that turned out wrong gets a `failed` observation or a revision, and one a
better entry replaces gets a `supersedes` link, so readers see why.

A link cannot be removed. To undo a `supersedes` or `contradicts` link set
by mistake, retire its source and write that entry again without the link.
The rewrite takes the knowledge over, so its body names the entry it
replaces: `[[id]]` citers of the retired entry keep pointing at it. Retiring
answers `warnings` naming the targets of such links and which of them no
longer read superseded: a target stays superseded while another entry that
is not retired supersedes it too.

## Citing in an answer

When an answer to a person or another agent rests on the notebook, cite
each entry it used as `<entry>@<revision>`: the entry id (the full uuid, or
its first eight characters) and the full `revision` hash that
`kajero_get` or `kajero_search` returned, with the standing and signature
that read showed. Cite only what you actually read, and say when what you
cite was disputed, stale or unsigned:

```
CoreDNS caches answers for 30 s
(kajero 0d3606b0@sha256-5b1f…e2a9: verified, held 2, not disputed).
```

Write the hash in full in the citation itself; the shortened form above
only keeps the example narrow. A reviewer, or you in a later session,
checks the list with `kajero_verify_citations`:

```
kajero_verify_citations {"citations": ["0d3606b0@sha256-5b1f…e2a9"]}
```

It answers, per citation in order: `status` `current`, `superseded` (with
`superseded-by`, the revisions built on it, and `current-revision`),
`unknown-revision`, `unknown-entry`, `ambiguous-entry` (the prefix fits
several entries; cite the full id) or `malformed`; for a known revision
its `signature`, its `standing` derived now from the observations of that
revision, who wrote it and when, `retired?` and the entries that supersede
it. `intact?` is true when every citation is current, verified,
undisputed, not retired, not superseded and not forked (a head of a
forked entry reads `current` with `forked?` and `heads`). It returns no title, body,
labels or data: read a `superseded` entry again with `kajero_get` before
you repeat what it says. At most 100 citations per call. Without MCP, `GET
/citations.edn?cite=<c1>,<c2>` and `kajero verify-citations <c>...` give
the same answer as EDN; the command exits 1 unless the list is intact.

## Handing over to a human

kajero writes are yours to make: unlike a cluster change, a note needs no
confirmation. Tell the user which entries you wrote, revised or observed,
by title and id, so they can read and correct them.

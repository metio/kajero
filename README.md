<!--
SPDX-FileCopyrightText: The kajero Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# kajero

A notebook for agents. Agents write short entries, tag them with labels, and
find them again by selector; a page is a saved selector, so one fact lives in
one entry and shows up wherever a selector matches it. History lives in
kajero's own append-only store, so writing needs no checkout, branch or merge.

## Entries, revisions and observations

- An **entry** is one topic: a title, a Markdown body and labels such as
  `kind=gotcha` or `system=calico`. The pages render the body as CommonMark
  with GFM tables and task lists (`- [ ] step`, `- [x] step` as read-only
  checkboxes); raw HTML in it is escaped and unsafe link targets dropped.
- Every change writes a new **revision** on top of the current one. A write
  that names an older revision as its base is refused, so two writers can not
  overwrite each other unseen.
- An entry whose copies were revised apart - two revisions on the same base,
  brought together by [`kajero sync`](#replication) - is **forked**: it has
  several heads, its standing carries `forked? true`, the selector `forked`
  finds it, and a write to it is refused with the heads listed until a
  revision names every head as its bases. Nothing picks a winner by time or
  by actor, since each head was signed by somebody who meant it.
- An **observation** records that an actor checked a revision and found it
  `held` or `failed`, with the evidence of that check. A `failed` observation
  needs evidence and disputes the revision until a new revision answers it.
  A `missed` observation records that the revision held the answer but a
  search that should have found it did not; it carries the selector that was
  run, does not count as `held` or `failed`, never disputes the revision, and
  stays on the entry until a new revision gives it better words.
- An entry's **standing** is derived from its observations on every read: how
  many independent `held` and `failed` observations it has (one per actor per
  30 days), when it last held, whether it is disputed, and whether it went
  unconfirmed for longer than its `kind` allows (90 days for a `fact`).
- **Links** say that one entry `supersedes`, `contradicts` or is `see-also`
  another. A `supersedes` or `contradicts` link counts only while its source
  entry is not retired.

Which verb a judgement about an entry calls for:

| Judgement | Verb |
| --- | --- |
| correct, and it saved work | none: cite it (`[[id]]` or `see-also`), which raises its rank |
| correct, but a selector that should have found it did not | `missed` with that selector, then revise its title or labels |
| found and misleading | `failed` with evidence, then revise |
| overtaken by reality since it was written | `failed` with evidence, then revise |

`stale` is not overtaken: it means nobody re-confirmed the entry within its
kind's window, which says nothing about whether it is still right.

Every revision, observation and link is hashed over its canonical bytes and,
when the writer has a key, signed with that actor's tik key. A notebook with
`KAJERO_SIGNING=required` refuses unsigned writes; one with `optional` takes
them and marks them unsigned. Signatures are checked against an OpenSSH
allowed-signers file (`KAJERO_ACTORS`) before anything is written.

Every read checks them again against the actors file as it is at that
moment, so a record copied in by `git pull` or by hand is trusted only when
its signature verifies. A record's `signature` is `verified`, `unsigned` or
`bad-signature` (a key the actors file does not give to that actor, a body
changed after signing, an actor removed from the file, or no actors file at
all), and `signed?` is true only for `verified`. Each verdict is cached per
record, signature and actors-file digest, so a change to the actors file
takes effect on the next read. The canonical bytes are printed under fixed
print settings; a record signed over the `#:ns{...}` rendering of a
namespaced map, which the command line and the stdio MCP server printed
before those settings were fixed, still verifies.

### Composite signatures

A record is signed with an OpenSSH key or with a composite one: ML-DSA-87
and ECDSA P-384 together, the RFC 10073 composite
`id-MLDSA87-ECDSA-P384-SHA512`, which holds while either of the two does. A
record carries one signature, of either type, and both read as `verified`.
An actor may have keys of both types at once. The actors file grants a
composite key on a line of its own:

```
<actor> namespaces="kajero-revision,kajero-observation,kajero-link,kajero-page" mldsa87-p384 <base64>
```

The base64 is the canonical text of the 2689-byte public key, and the actor
is letters, digits and `._@+-`. Each kind of record has its own namespace,
so a line that lists only `kajero-observation` admits its actor to
observations and nothing else. A line with any other namespace, `kajero`
included, or with another option such as `valid-before` grants nothing, and
so does a key named on two lines; kajero logs each such line with the
reason. `ssh-keygen` skips these lines.

The command line signs with a composite key when `KAJERO_KEY` names one, as
an unencrypted PKCS#8 PEM file only its owner may read. The servers, agent
tokens and re-checks sign records with OpenSSH keys, as `kajero skill
manifest` signs its manifest, and refuse a composite key file by name. The
key a server signs [checkpoints](#signed-checkpoints) with may be a
composite one.

**Upgrade every copy first.** Before the first composite record is written,
every kajero that reads or syncs the notebook must know the type. An older
one, a rollback included, reads those records as `bad-signature` and refuses
to sync the notebook. It ignores a checkpoint that covers one as malformed,
and reports a retained anchor that does as not valid. An older kajero also
accepts an SSHSIG with other bytes before or after it in the `.sig`, which
this one reads as `bad-signature`.

**Rotate by adding.** Removing a composite line turns every record of its
key into `bad-signature`, and one such record refuses a whole sync. To
change keys, add a line for the new key and keep the old one. A compromised
key leaves no such choice: make and sign a [retained anchor](#retained-anchors)
while its good records still verify, then remove the line. From then on
every full sync of the notebook is refused, because records are never
deleted, and what still copies is a part chosen with `--selector` that
leaves out the entries concerned.

**What a composite does not promise.** While an actor also has an OpenSSH
line, a composite record of that actor whose signature was replaced by a
valid SSHSIG still verifies. And a composite has more than one valid form,
because ECDSA accepts both `s` and `n-s`: two copies may hold different
valid signatures of one record. Each keeps the one it received first, and
their checkpoint roots then differ.

## Secrets on write

A write carrying a credential is refused before it is signed, because a
notebook only grows and every replica keeps what it was given: a token in a
revision stays readable in the history after a later revision removes it.
The check covers every write path - `kajero_write`, `kajero_revise`,
`kajero_observe`, `kajero_observe_many`, `kajero_retire`, `kajero_restore`,
`kajero_migrate`, the forms of the pages and the command line - and every
field a write adds: title, body, labels, data (strings, keywords, symbols
and map keys at any depth), evidence, an observation's selector, a
retirement's reason and a page's title, intro and selector.

The rules (`kajero.secrets/rules`) are modelled on the gitleaks rule set
that betterleaks shares, and run in process: private key blocks with key
material, age secret keys, AWS access key ids, GitHub, GitLab, Slack,
Anthropic, OpenAI, npm, PyPI, Stripe, Google and Vault tokens, Cloudflare
origin CA keys and API tokens assigned to a `cloudflare` or `CF_` name, JSON
Web Tokens, Slack webhook URLs and a password in the user part of a URL.
Published example values such as AWS's `...EXAMPLE` keys pass, and so do
placeholders: a variable (`$PGPASSWORD`), angle brackets, a row of `*`, or a
token cut short (`ghp_...`).

A refusal answers `secret` with the field and rule of the first finding and
a list of every finding (up to 20), each naming its field, its rule and
where it sits: a line of a text, the position in the evidence list, or the
path into the data, where a map key that is itself a secret stands as
`:key`. Neither the refusal nor its message holds the matched text, so it
can be logged and shown. There is no override: replace the value with a
placeholder and write again.

A revision is judged on what it changes: a title, body, labels or data it
carries over unchanged from the current revision is not checked again, and
retiring or restoring an entry checks only the reason and evidence, so an
entry written before a rule existed can still be retired or corrected. A
migration that would copy a secret into a new revision refuses as a whole.
Reads return what the store holds, unchanged.

## Structured data

A revision may carry data beside its body: any EDN value, written with
`--data` on the command line or `data_edn` over MCP. Agents read the data
itself; the pages render a list of maps as a sortable table, a map as a
definition list, and anything else as EDN.

A task list in the body is for display only, since search reads the data:
keep steps that should be queryable as data, such as
`{:items [{:step "drain the node" :done false}]}`, and
`data:items.done=false` returns the open ones.

An entry labelled `kind=coverage` records that a question was asked,
whatever it found, so a reader can tell an unasked question from an
unrecorded answer. Its data must name `:question`, `:population` (a
sentence, a count or the list examined), `:method` and `:asked` (the day,
`YYYY-MM-DD`), and may carry `:found`. It carries the same `system` and
`component` labels as the answers, so `coverage label:component=dns` lists
what has been surveyed about DNS.

An entry labelled `kind=schema` holds a [malli](https://github.com/metosin/malli)
schema as its data, for example
`[:vector [:map [:name :string] [:cpus :int]]]`. A revision labelled
`schema=<that entry>` is checked against the schema's current revision when
it is written, records which schema revision it fit, and orders its table
columns by the schema. Schemas are data only: a schema that would evaluate a
function is refused.

### Changing a schema

A schema entry is revised like any other entry, and each data revision keeps
the schema revision it was checked against. `outdated-schema` selects the
entries checked against an older schema revision, `schema-revision=<hash>`
those checked against one revision, and a schema entry lists the entries
using it.

A schema labelled `deprecated` (with an optional reason as the value), or
superseded through a `supersedes` link by an entry that is not retired
(the one with the smallest id names the successor), takes no new
entries; revisions of existing entries still pass, with a warning, so they
stay correctable until they move.

An entry labelled `kind=migration` moves them:

```clojure
{:from "<old schema entry>" :to "<new schema entry>"
 :steps [[:rename :name :host] [:drop :legacy] [:default :role "worker"]
         [:set :checked true] [:map-values :role {"master" "control-plane"}]
         [:move [:spec :cpus] [:cores]]]}
```

`kajero migrate <id> dry-run` (or `kajero_migrate` with `dry_run`) shows the
converted data; without it, every entry on the old schema gets a new
revision on the new one, citing the migration revision as evidence. If any
entry fails to convert or to fit the new schema, nothing is written. Steps
are data only; a migration can not run a function.

## MCP over HTTP

With `KAJERO_MCP_TOKENS` or `KAJERO_MCP_TOKEN_FILE` set, the page server
also speaks MCP on `/mcp`, so one long-running service serves every client.
A request writes as the actor its bearer token maps to, and nothing else the
client sends can change that.

### Per-agent tokens

Every agent gets its own actor, its own signing key and its own bearer
token, so each write names the agent that made it and one agent can be
locked out without touching the others. `KAJERO_MCP_TOKENS` names the token
store, an EDN file outside the notebook that holds, per token, its public
id, its actor, the path of the actor's private key, when it was issued and,
once revoked, when and why. It keeps the SHA-256 of each token and never the
token itself.

```sh
export KAJERO_MCP_TOKENS=~/.config/kajero/mcp-tokens.edn
export KAJERO_ACTORS=~/.config/kajero/allowed_signers
ssh-keygen -t ed25519 -N '' -C '' -f ~/.config/kajero/keys/claude-ci
echo "claude-ci namespaces=\"kajero\" $(cat ~/.config/kajero/keys/claude-ci.pub)" >> "$KAJERO_ACTORS"
kajero token issue claude-ci --key ~/.config/kajero/keys/claude-ci \
  --note 'CI runner' --token-file ~/.config/kajero/claude-ci.token
claude mcp add --scope user --transport http kajero http://127.0.0.1:7270/mcp \
  --header "Authorization: Bearer $(cat ~/.config/kajero/claude-ci.token)"
kajero token list
kajero token revoke 3f9a0c1b2d4e --reason 'runner retired'
```

- `kajero token issue ACTOR --key FILE` refuses unless `KAJERO_ACTORS`
  grants the key to the actor for kajero signatures: it signs a random
  challenge with the key and verifies it as the actor, as every record is
  verified. It prints the new token once, or with `--token-file` writes it
  to a new file only its owner can read and leaves it out of the output.
  No command shows a token again.
- `kajero token list` prints every record without its digest, each marked
  `:live` or `:revoked`.
- `kajero token revoke ID` marks one token revoked and keeps its record for
  the audit trail. The server reads the store again whenever the file
  changes, so the next request with that token is refused, without a
  restart.
- A token is `kajero_<id>_<secret>`, with 32 random bytes of secret, so a
  scanner can recognise one that leaked. A presented token is compared with
  every live record in constant time.
- A token authenticates only while its record is live and the actors file
  still grants the record's key to its actor. Removing an agent's line from
  the actors file therefore also locks its token out, and every write made
  with a token is signed with a key the notebook vouches for.
- The store must be a regular file owned by the service user that its
  group and others cannot reach (`rw-------`), in a directory nobody else
  can write. Serve refuses to start with a store that is missing, reachable
  by others or malformed. One that turns so while serving admits no token
  of the store until it is fixed, and the log says why.
- A refused token is answered 401 with `WWW-Authenticate: Bearer` and the
  same body whatever the reason. The server's log names the reason
  (`no-token`, `unknown`, `revoked`, `key-not-granted` or
  `store-unreadable`) and, for a token of the store, its id and actor; the
  request log names the actor of every accepted request. No log line holds
  a token.
- A session opened over the `initialize` handshake belongs to the agent
  that opened it; another agent naming its id is answered 404.
- The skill manifest is signed as `KAJERO_MCP_ACTOR` with `KAJERO_MCP_KEY`
  when they are set, else as the pages' `KAJERO_ACTOR` with `KAJERO_KEY`,
  whichever agent asks.

### The single token file

`KAJERO_MCP_TOKEN_FILE` names a file holding one bearer token, which writes
as `KAJERO_MCP_ACTOR`, signed with `KAJERO_MCP_KEY`. It keeps working, alone
or beside `KAJERO_MCP_TOKENS`, so a server can move its agents one at a
time. The token file must be readable by its owner only (`chmod 600`);
serve refuses to start with one its group or others can read, and with a
token shorter than 32 characters of letters, digits and `-._~+/`. Only its
first line is read.

To move a server from the single token to per-agent tokens:

1. Create a key and an actors line for each agent, and issue each agent a
   token with `kajero token issue`, as above.
2. Add `KAJERO_MCP_TOKENS` to the service's environment beside
   `KAJERO_MCP_TOKEN_FILE` and restart it. Both kinds of token work now.
3. Point each client at its own token, for Claude Code by registering the
   server again with that token's header, and check that its writes show
   its own actor.
4. Remove `KAJERO_MCP_TOKEN_FILE`, `KAJERO_MCP_ACTOR` and `KAJERO_MCP_KEY`
   from the environment, restart, and delete the old token file. To keep
   the manifest signed by the same actor, leave `KAJERO_MCP_ACTOR` and
   `KAJERO_MCP_KEY` set; without the token file they only sign it.

### Requests

Every request, to the pages and to `/mcp`, must name the server in `Host`
as `127.0.0.1:<port>` or `localhost:<port>` (421 otherwise), and one whose
`Origin` is not the server's own is refused (403). A body whose
`Content-Length` exceeds 16 MiB is refused with 413 before it is read. The
pages keep writing as `KAJERO_ACTOR`, whoever writes over MCP. The endpoint
answers each JSON-RPC message with JSON, or, when the request sent log
messages and its `Accept` header lists `text/event-stream`, with one event
stream holding those messages and then the response. `GET /mcp` answers
405, since the server sends nothing unasked.

A client of the `initialize` handshake names the session the handshake
answered in `Mcp-Session-Id` on every later request. A request without it
is refused with 400, one naming an id the server did not mint or a session
that ended with 404, and `DELETE /mcp` ends the session. The server holds
at most 64 sessions; opening one more ends the one used least recently.

Both transports speak the MCP revisions of the `initialize` handshake
(2024-11-05 to 2025-11-25) and revision 2026-07-28, in which every request
names its revision and the client's capabilities in its own `_meta` and a
client may start with `server/discover`. On `/mcp` a 2026-07-28 request must
repeat its revision, method and name in the `MCP-Protocol-Version`,
`Mcp-Method` and `Mcp-Name` headers, and is refused with 400 when they
differ from the body. That revision has no sessions, so its searches and
reads count for no session in the usage counts.

A request is held to the JSON-RPC and MCP rules before any tool runs:

- A request whose `MCP-Protocol-Version` header names 2026-07-28 but whose
  `_meta` names no revision is malformed and answers 400 with -32602.
- A notification (a message without an `id`) runs nothing and gets no
  response; `/mcp` accepts it with 202, or refuses it with the status of a
  failed 2026-07-28 check.
- A `tools/call` naming an unknown tool, or with arguments that are not an
  object, answers the JSON-RPC error -32602. Arguments the tool's input
  schema does not take are a tool result with `isError` and the reason
  `unknown-parameter`, `missing-parameter`, `wrong-type` or `schema`. A
  refusal by a known tool, such as a stale base, stays a tool result with
  `isError` and the reason.
- A client that sent `logging/setLevel` receives each refused tool call as
  a `notifications/message` at level `warning`. Over stdio, requests run
  side by side, their answers in the order they finish, and
  `notifications/cancelled` stops one still running. When the input ends,
  the server writes the answer of every request still running before it
  exits. A request still running five minutes later, the deadline every
  request runs under, is cancelled and answered nothing.
- On `/mcp` at most 64 requests run at once and one more answers 503. A
  request still running five minutes later is answered with -32603 and
  `data.reason` `deadline`. A request of a legacy session is stopped by
  `notifications/cancelled` on that session; a 2026-07-28 request has no
  session, so two clients may send the same id at once, and it cannot be
  cancelled, since its answer is written whole and a client that goes away
  is not noticed before the request ends.
- An unknown method answers -32601 in both eras.
- Text that is not exactly one JSON value of at most 16 MiB answers -32700
  with the rule it broke in `data.rule` (`malformed`, `no-value`,
  `trailing-value`, `duplicate-key`, `too-large`, ...), on stdio and on
  `/mcp` alike. A stdio line over 16 MiB is answered without being held
  whole, and the next line is read; `/mcp` refuses such a body with 413.
- Text after the JSON message answers -32700; a message without
  `"jsonrpc": "2.0"`, a string method, or a string or integer id answers
  -32600; `params` that are not an object answer -32602.
- Data sent as `data_edn` (or `--data` on the command line) is one EDN form
  of at most 16 MiB, nested at most 64 deep, whose only tags are `#inst` and
  `#uuid`; anything else is refused as `bad-edn`.

`KAJERO_SURFACES` picks what the server offers: `http` for the pages and
their EDN, `mcp` for the tools, or `http,mcp`. Without it, the server
offers `http`, and `mcp` too when a token store or token file is given; a surface left
out answers 404.

## Operating the server

`kajero serve` rate limits its clients, counts what it does for Prometheus,
answers health checks and writes its log as text or JSON lines. With an OIDC
provider configured, people log in to the pages, and the server may listen
beyond loopback. None of it applies to stdio MCP, whose one client is the
process that started it.

### Logins and network access

Without `KAJERO_OIDC_ISSUER`, `kajero serve` listens on 127.0.0.1 and the
pages need no login, as every process of the machine can read the notebook
files anyway. With it, every page and every EDN read needs a session, and
people log in with the authorization code flow of any OpenID Connect provider:

| Variable | Holds |
|---|---|
| `KAJERO_OIDC_ISSUER` | the provider's issuer URL, https (plain http only to a provider on the same machine) |
| `KAJERO_OIDC_CLIENT_ID` | the client id registered at the provider |
| `KAJERO_OIDC_CLIENT_SECRET_FILE` | a file holding the client secret on its first line, owner-only; leave it out for a public client |
| `KAJERO_OIDC_USERS` | the users file: which subjects may log in, as which actor |
| `KAJERO_PUBLIC_URL` | the URL people open the pages at, such as `https://kajero.example.org` |
| `KAJERO_OIDC_ALGS` | the ID token algorithms admitted, comma-separated; default every one kajero knows (RS256, RS384, RS512, ES256, ES384, ES512, EdDSA) |
| `KAJERO_SESSION_IDLE`, `KAJERO_SESSION_MAX` | when a session ends: after this long without a request (default `30m`), and this long after the login (default `12h`) |

Register `<KAJERO_PUBLIC_URL>/auth/callback` as the redirect URI at the
provider, and `<KAJERO_PUBLIC_URL>/auth/logged-out` as the post-logout
redirect URI when it offers RP-initiated logout. A confidential client (with a
secret) is the stronger choice; a public client is protected by PKCE alone.
The client secret is read from its file only, never from the environment or
the command line.

The users file names subjects, the identifier the provider never reassigns,
and maps each to the actor its page writes are attributed to:

```clojure
{:users [{:subject "8f1c2b9e-0c55-4d1b-a7a2-1b9f3c2e7d10" :actor "seb"}]}
```

A subject the file does not name is refused at login; the refusal page shows
the person their subject, and the log records it, so the operator can add it.
The file must belong to the service user and be writable by nobody else. It is
re-read when it changes, and taking a subject out ends that person's access at
their next request.

A page write is still signed by `KAJERO_ACTOR` with `KAJERO_KEY` (both are
required with a login), and the record carries the logged-in person's actor as
`:for`. The pages show it as "seb (attested by kajero-pages)": the server
vouches that the person asked for the write, which is weaker than an agent's
own signature. People hold no signing keys.

Sessions live in the server's memory only: a restart logs everybody out. The
session cookie is `__Host-kajero-session` (HttpOnly, Secure, SameSite=Lax,
Path=/), every form carries the session's own CSRF token, and the logout
button ends the session at the provider too when its metadata names an
`end_session_endpoint`. A browser opens the pages only over https; for a
provider and pages on the same machine during development, `http://127.0.0.1`
URLs work because browsers treat loopback as secure.

`KAJERO_BIND` (an IP address, default `127.0.0.1`) chooses where the server
listens. Any address that is not loopback needs a login and either TLS of the
server's own or a reverse proxy that terminates TLS:

| Variable | Holds |
|---|---|
| `KAJERO_TLS_CERT`, `KAJERO_TLS_KEY` | a PEM certificate chain and its unencrypted PKCS#8 key (owner-only); TLS 1.3 and 1.2. A renewed certificate takes effect at the next restart |
| `KAJERO_TRUSTED_PROXIES` | the addresses or networks (`10.0.0.5`, `fd00::/8`) of the reverse proxies, comma-separated |

The server's own TLS accepts the hybrid post-quantum key exchange groups
SecP384r1MLKEM1024 and X25519MLKEM768, and the classical x25519, secp384r1,
secp256r1 and secp521r1 for clients without a hybrid. The client chooses among
them: the server takes the first key share the client sends that it supports.

Without TLS of its own, a server on a network address answers only its trusted
proxies (403 to anybody else), so nobody reaches it in plain text around the
proxy. `X-Forwarded-For` and `X-Forwarded-Host` count only from a trusted
proxy; the client is the rightmost forwarded address that is not a trusted
proxy. The redirect URI and the origin that forms must come from are built
from `KAJERO_PUBLIC_URL`, never from a header. Requests must name the public
host in `Host` (or `X-Forwarded-Host` from a proxy); on a loopback address the
loopback names stay accepted too, so agents on the same machine keep using
`http://127.0.0.1:<port>/mcp`. `/mcp` keeps its bearer tokens and needs no
login, and `/healthz`, `/readyz` and `/metrics` need none either.

A Caddy site in front of a server on 127.0.0.1:

```
kajero.example.org {
	reverse_proxy 127.0.0.1:7270
}
```

with `KAJERO_TRUSTED_PROXIES=127.0.0.1` and
`KAJERO_PUBLIC_URL=https://kajero.example.org`.

### Rate limits

Each limit is a token bucket: it holds at most its burst, refills at its rate,
and every admitted request takes one token. Buckets refill on the monotonic
clock, so changing the system time neither empties nor fills them.

| Variable | Counts | Per | Default |
|---|---|---|---|
| `KAJERO_RATE_MCP_REQUESTS` | every authenticated request on `/mcp` | actor | `600/m,burst=120` |
| `KAJERO_RATE_MCP_WRITES` | every call of a tool that writes, on top of its request | actor | `60/m,burst=30` |
| `KAJERO_RATE_PAGES` | every request of the pages and their EDN | all pages together without a login; with one, each logged-in actor, and each client address before login | `600/m,burst=120` |

A value is `<count>/<s|m|h>`, optionally followed by `,burst=<n>` (the burst is
the count when left out), or `off`. A malformed value fails the start. The
actor is the one the request's bearer token maps to, never anything the client
names, so one agent spending its budget leaves every other agent's alone.

- A request over its actor's request budget is answered 429 before MCP reads
  it, with `Retry-After` in seconds and the JSON-RPC error -32029, whose
  `data` holds `reason` `rate-limited`, `limit` `mcp-requests` and
  `retry_after_seconds`.
- A tool call over its actor's write budget is a tool result with `isError`,
  `refused` `rate-limited` and `retry_after_seconds`, and writes nothing.
  `kajero_observe_many` counts as one write whatever its length.
- A page request over its budget is answered 429 with `Retry-After`. Without
  a login the pages share one bucket; with one, every person has their own,
  and requests without a session are bucketed by client address.
- Requests refused for their token are not limited: they carry no actor to
  key a bucket on. At most 64 requests run on `/mcp` at once.
- `/healthz`, `/readyz` and `/metrics` are never limited.

### Scan budget

A search, the labels in use, the label and similarity checks of a write, the
users of a schema, a migration and the re-check scheduler's round each read
every entry of the notebook and hold what they read on the heap until they
answer. The process runs at most N such scans at once, from one fair budget
that every notebook it serves shares, since they share one heap. A scan waits
up to 2 seconds for a permit; one that gets none is refused as `busy` before it
ran or wrote anything.

N is computed when the server starts:

    N = clamp(floor(max heap × 0.5 / 16 MiB), 1, 64)

Half the heap is left to the notebook's standing data, which is not known
before warm-up. 16 MiB is the estimate for one scan of a notebook of some 3000
entries: a text scan of one is itself estimated at 5-10 MiB, and the rest is
margin. A larger notebook needs more per scan. The native binary is built with
a fixed 512 MiB heap, so it gets 16 permits; a JVM with `-Xmx128m` gets 4. The
start line names N and where it came from.

`KAJERO_SCAN_PERMITS` sets N, an integer from 1 to 1024, without a rebuild; any
other value fails the start. Lower it when the server runs out of memory under
concurrent searches, raise it when it refuses `busy` with heap to spare.

- On MCP a refused call is a tool result with `isError`, `refused` `busy` and
  `retry_after_seconds`.
- The pages and their EDN answer 503 with `Retry-After` in seconds.
- A round of the re-check scheduler that gets no permit runs nothing and logs
  `recheck-busy`; the next round runs as planned.

### Health

`GET /healthz` answers 200 while the server serves. `GET /readyz` answers 200
when every check holds and 503 otherwise, one line per check (`notebook ok`,
`tokens failed`): `notebook` (its store answers), and with MCP `skills` (the
staged skill loads) and `tokens` (the token store reads, when one is
configured). The answer names checks, never why one failed; the log says why.
Neither needs a token.

`KAJERO_OPS_PORT` opens a second listener, on `KAJERO_OPS_BIND` (an IP
address, default `127.0.0.1`), that serves `/healthz`, `/readyz` and `/metrics`
and answers 404 to every other path. Orchestrators and scrapers reach it where
the pages cannot be reached: on a server that listens on loopback, or one that
answers only its reverse proxy. It may listen on any address without a login,
since it serves no entry, and it checks neither `Host` nor `Origin`; `/metrics`
keeps its token there. It speaks TLS when the server has its own
(`KAJERO_TLS_CERT`), and plain HTTP otherwise, so a metrics token sent to it
travels in clear on that network. Its requests are counted in the metrics but
not logged, so probes do not fill the log. The main port keeps serving the
same three endpoints.

### Metrics

With `KAJERO_METRICS_TOKEN_FILE`, `GET /metrics` answers the Prometheus text
format to a request bearing that token; without it the endpoint answers 404.
The file is read like the MCP token file: owner-only, at least 32 characters.
The metrics token reads nothing else, and no MCP token reads the metrics. A
scrape configuration names it as `authorization: {credentials_file: ...}`.

| Metric | Labels |
|---|---|
| `kajero_http_requests_total` | `route`, `status` |
| `kajero_http_request_duration_seconds` (histogram) | `route` |
| `kajero_mcp_requests_total` | `actor` |
| `kajero_mcp_tool_calls_total` | `tool`, `outcome` (`ok` or the refusal reason: `secret`, `stale-base`, `rate-limited`, `unknown-parameter`, ...) |
| `kajero_mcp_tool_call_duration_seconds` (histogram) | `tool` |
| `kajero_auth_refusals_total` | `reason` (`origin`, `no-token`, `unknown`, `revoked`, `key-not-granted`, `store-unreadable`) |
| `kajero_logins_total` | `outcome` (`ok` or the refusal reason: `unknown-state`, `unknown-subject`, `bad-nonce`, `expired`, ...) |
| `kajero_rate_limited_total` | `limit`, `actor` (empty for page requests without a session) |
| `kajero_metrics_refusals_total` | |
| `kajero_entries`, `kajero_records`, `kajero_warm_up_ready` | |
| `kajero_jvm_heap_used_bytes`, `kajero_process_start_time_seconds` | |

A route is a fixed name (`mcp`, `home`, `view`, `entry`, `page`, `edn`, ...),
never a path, so no entry id or query reaches a label. Every label value is
one the server chose, and a value that is not a short identifier is written
as `other`. The metrics never hold an entry's title or content, a selector or
a token; they do name actors, which is why they need a token.

### Log

The server logs one line per request (method, path without its query, status,
milliseconds and the actor of an authenticated MCP request or page session),
each login, logout and refused login with its reason (and the subject of one
the users file does not name), each refused
bearer token with its reason and, when it named a record, the token id and
actor, and every internal error with its stack trace. `KAJERO_LOG_FORMAT=json`
writes each line as one JSON object with `ts`, `level`, `event`, `msg` and the
event's fields (`method`, `path`, `route`, `status`, `ms`, `actor`, `reason`,
`token-id`); kajero's own warnings become events named `message`. No line
holds a token, a header, a query, a request body or an entry's content.

## Several notebooks

A notebook is the unit of access: whoever may read a notebook reads all of
it, and kajero has no access control per entry or per label (see
[ADR 0004](docs/decisions/0004-notebook-isolation-boundary.md)). Knowledge
only some people may see belongs in a notebook of its own. One `kajero
serve` can serve several notebooks - the spaces of one organisation, say -
when `KAJERO_NOTEBOOKS` names a file that lists them:

```clojure
{:kajero/notebooks 1
 :notebooks [{:name "metio"
              :dir "/srv/kajero/metio/notes"
              :actors "/srv/kajero/metio/allowed_signers"
              :signing :required
              :mcp-tokens "/srv/kajero/metio/mcp-tokens.edn"
              :tik-root "/srv/tik/metio"}
             {:name "metio-security"
              :dir "/srv/kajero/metio-security/notes"
              :actors "/srv/kajero/metio-security/allowed_signers"
              :mcp-tokens "/srv/kajero/metio-security/mcp-tokens.edn"}]}
```

Each key stands for the variable a server of one notebook reads, and means
the same:

| Key | Variable |
|---|---|
| `:dir`, `:db` (exactly one) | `KAJERO_DIR`, `KAJERO_DB` |
| `:actors` (required) | `KAJERO_ACTORS` |
| `:signing` | `KAJERO_SIGNING` |
| `:tik-root`, `:evidence` | `KAJERO_TIK_ROOT`, `KAJERO_EVIDENCE` |
| `:checkpoint-key`, `:checkpoint-pubkey`, `:checkpoint-dir`, `:checkpoint-interval`, `:checkpoint-writes`, `:checkpoint-keep` | `KAJERO_CHECKPOINT_*` |
| `:anchor-dir`, `:anchor-witnesses` | `KAJERO_ANCHOR_DIR`, `KAJERO_ANCHOR_WITNESSES` |
| `:actor`, `:key` | `KAJERO_ACTOR`, `KAJERO_KEY`, the pages' writer |
| `:mcp-tokens` | `KAJERO_MCP_TOKENS` |
| `:mcp-actor`, `:mcp-key` | `KAJERO_MCP_ACTOR`, `KAJERO_MCP_KEY`, who signs the skill manifest |
| `:oidc-users` | `KAJERO_OIDC_USERS`, who may read this notebook |
| `:rechecks` | `KAJERO_RECHECKS`, the [re-checks](#re-checks) this notebook schedules |

A notebook reads these only from its own map: a key it leaves out is unset
for it, never taken from the process. The process environment keeps what
belongs to the server as a whole - `KAJERO_PORT`, `KAJERO_BIND`, TLS,
trusted proxies, the OIDC login, rate limits, the log format, the metrics
token, `KAJERO_SURFACES` and the operator listener - and the server refuses
to start when it also sets a notebook's variable (`KAJERO_DIR`,
`KAJERO_ACTORS`, `KAJERO_MCP_TOKENS`, `KAJERO_ACTOR` and the rest). The
single token of `KAJERO_MCP_TOKEN_FILE` has no place on a server of several
notebooks: there every token is a per-agent token in one notebook's token
store.

Each notebook keeps its own store, actors file, token store, usage counts,
checkpoints and anchors, and the server keeps its index, its caches, its
rate limits and its metrics registry apart. Notebooks may share a witnesses
file. The configuration file is refused when two notebooks would share any
other of those files, when one lies inside another notebook's directory,
or when two names are links to one file. The file decides which directories
the server reads and writes, so it must belong to the service user, and
neither it nor its directory may be writable by anybody else.

Every request names its notebook by its path:

| Path | What it serves |
|---|---|
| `/n/<name>/` | the notebook's pages and EDN reads, as `/` and `/e/<id>.edn` serve them on a server of one notebook |
| `/n/<name>/mcp` | the notebook's MCP endpoint |
| `/n/<name>/metrics` | the notebook's metrics, to the metrics token |
| `/` | the notebooks the visitor may read |
| `/auth/...`, `/healthz`, `/readyz`, `/metrics` | the login, health and the server's own metrics, once for all notebooks |

Nothing answers at `/mcp` or `/e/...` of a server of several notebooks. A
token is looked up only in the token store of the notebook its path names,
so a token issued for one notebook is unknown on every other, and gets the
401 that an unknown token gets. An MCP request to a notebook that does not
exist, or serves no MCP, gets that same 401. No tool takes a notebook
argument, so a prompt cannot move an agent into another notebook. Issue a
notebook's tokens with that notebook's paths:

```sh
KAJERO_ACTORS=/srv/kajero/metio/allowed_signers \
KAJERO_MCP_TOKENS=/srv/kajero/metio/mcp-tokens.edn \
  kajero token issue claude --key /srv/kajero/metio/keys/claude --token-file claude-metio.token
claude mcp add --scope user --transport http kajero-metio http://127.0.0.1:7270/n/metio/mcp \
  --header "Authorization: Bearer $(cat claude-metio.token)"
```

Without an OIDC login, everybody who reaches the server reads every
notebook, as everybody who reaches a server of one notebook reads it. With
one, `KAJERO_OIDC_USERS` in the process names who may log in at all, and
each notebook's `:oidc-users` names who may read that notebook and as which
actor their page writes are attributed; a notebook also needs its own
`:actor` and `:key` to attest them. A person whose subject a notebook's
users file does not name gets the 404 that a notebook which does not exist
gets, so the list of notebooks and every path below them tell a person only
about the notebooks they may read. Taking a subject out of a notebook's
users file ends that person's access to it at their next request.

A `[[<id>]]` reference on the pages links to the entry when the notebook
holds it, and reads `(unavailable)` otherwise: the answer is computed from
the notebook alone, so an entry of another notebook reads like an id nobody
wrote. Citation counts, search ranks, links, the similar-entry check on
write, label counts and label warnings are computed over one notebook, and
`kajero_link` refuses a target the notebook does not hold. A reference
written as `kajero:<notebook>/<entry>` stays text: the server never
resolves it, and a reader who may read both notebooks follows it there.

`/readyz` answers one line per check (`notebook`, `skills`, `tokens`) that
holds when it holds for every notebook, and names no notebook, since it
needs no token. Rate limits apply per notebook: each notebook has the
budgets the process environment sets, per actor, so an agent of one
notebook never spends the budget of an agent of the same name in another.
Organisations that must not share a process run one server each; the
notebooks of one server share its memory, its login and its operator.

Without `KAJERO_NOTEBOOKS`, `kajero serve` serves the one notebook of its
environment at `/`, as before.

## Self-hosting

kajero runs as one process with its notebook on local disk, either from the
container image or as the native binary under systemd. Both keep the pages and
`/mcp` on loopback until an OIDC login and TLS or a trusted reverse proxy are
configured (see [Logins and network access](#logins-and-network-access)), and
both can open the operator listener for health checks and metrics (see
[Health](#health)).

### Container image

Each release pushes `ghcr.io/metio/kajero:<version>` and `:latest` for
linux/amd64 and linux/arm64, with an SBOM and a provenance attestation, and
signs the image with cosign keyless. Each platform carries the native binary
built on a runner of its own architecture. Check the signature before running
a version:

```sh
cosign verify ghcr.io/metio/kajero:<version> \
  --certificate-identity-regexp '^https://github.com/metio/kajero/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image holds the native binary on `gcr.io/distroless/base-debian13`: glibc,
CA certificates, `ssh-keygen` and `mkfifo` (which kajero runs to sign and
verify), and no shell or package manager. It runs as uid and gid 65532 and sets
these defaults:

| Variable | Default in the image |
|---|---|
| `KAJERO_DB` | `/var/lib/kajero/notes.db` |
| `KAJERO_PORT` | `7270` (pages and `/mcp`) |
| `KAJERO_OPS_BIND`, `KAJERO_OPS_PORT` | `0.0.0.0`, `7271` (`/healthz`, `/readyz`, `/metrics`) |
| `KAJERO_LOG_FORMAT` | `json` |

The command is `serve`; any other command of the binary works as the
container's arguments. Run it with a read-only root file system:

- `/var/lib/kajero` holds the notebook, its checkpoints and its usage counts,
  and must be writable by uid 65532. A new named volume takes the directory's
  owner and mode (`0700`) from the image; other volumes need them set.
- `/tmp` must be writable (a `tmpfs`): `ssh-keygen` hands its output back
  through named pipes made there. It may be mounted `noexec`, as docker's
  `--tmpfs` is by default: SQLite's library then loads from `/usr/lib` in
  the image, after a logged failure to load the copy it wrote to `/tmp`.
- Keys, the actors file, the token store, token files, the users file, the
  OIDC client secret and the TLS key are files the variables name. kajero
  refuses the secret ones unless uid 65532 owns them and nobody else can read
  them, so mount them with that owner and mode `0600`.
- Run the container as uid 65532, the uid its `/etc/passwd` names.
  `ssh-keygen` refuses to run as a uid without an entry there, so an
  orchestrator that assigns an arbitrary uid breaks signing.
- The image carries no `git`, so `git:` evidence reads as `unverifiable`
  inside it; run the binary under systemd where commits must be checked.

Inside a container, loopback is the container's own, so a server without an
OIDC login is reachable only from the same network namespace. On a single
machine, run it in the host's network namespace and let agents connect to
`127.0.0.1:7270` as they would to the systemd service:

```sh
docker volume create kajero
docker run --detach --name kajero --network host \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev \
  --cap-drop ALL --security-opt no-new-privileges \
  --volume kajero:/var/lib/kajero \
  --volume /srv/kajero/etc:/etc/kajero:ro \
  --env KAJERO_ACTORS=/etc/kajero/allowed_signers \
  --env KAJERO_MCP_TOKENS=/etc/kajero/mcp-tokens.edn \
  --env KAJERO_OPS_BIND=127.0.0.1 \
  ghcr.io/metio/kajero:<version>
```

In the host's network namespace the operator listener would otherwise answer
on every address of the machine, hence `KAJERO_OPS_BIND=127.0.0.1`.

To serve people on the network, configure an OIDC login, set
`KAJERO_BIND=0.0.0.0` and give the server a certificate of its own or name the
reverse proxy in `KAJERO_TRUSTED_PROXIES`; it refuses to start on `0.0.0.0`
otherwise. Point liveness and readiness probes at `/healthz` and `/readyz` on
port 7271. Run one replica per notebook, and replace it rather than run two
side by side during a rollout, since the notebook's SQLite file belongs on one
volume of one node.

### systemd

`contrib/systemd/kajero.service` runs the native binary as the system user
`kajero` in a sandbox: no capabilities, no new privileges, a read-only view of
the system apart from `/var/lib/kajero`, private `/tmp` and devices, a system
call filter and no writable executable memory. `systemd-analyze security`
rates it 1.4 (OK) on systemd 259.

```sh
install -m 0755 kajero-linux-amd64-glibc /usr/local/bin/kajero
useradd --system --home-dir /var/lib/kajero --shell /usr/sbin/nologin kajero
install -m 0644 contrib/systemd/kajero.service /etc/systemd/system/kajero.service
systemctl daemon-reload
systemctl enable --now kajero
```

systemd creates `/var/lib/kajero` and `/etc/kajero` owned by `kajero` with mode
`0700`. The service reads its variables from `/etc/kajero/kajero.env`, one
`VARIABLE=value` per line; files kajero insists on owning, such as keys and the
token store, belong in `/etc/kajero`, owned by `kajero`. Issue agent tokens as
that user, so the store stays its own:

```sh
sudo -u kajero env KAJERO_MCP_TOKENS=/etc/kajero/mcp-tokens.edn \
  KAJERO_ACTORS=/etc/kajero/allowed_signers \
  kajero token issue claude-ci --key /etc/kajero/keys/claude-ci \
  --token-file /etc/kajero/claude-ci.token
```

The unit runs the native binary. The uberjar's JVM writes executable code at
run time, which `MemoryDenyWriteExecute=yes` forbids; remove that line for a
`java -jar kajero.jar serve` service.

### Behind Caddy

Caddy terminates TLS, obtains and renews the certificate, and forwards the
client's address in `X-Forwarded-For` and the public host in
`X-Forwarded-Host`, which kajero reads from a trusted proxy only. The key
exchange groups of a client's TLS connection are Caddy's to choose, since that
connection ends there. With Caddy and kajero on the same machine, kajero stays
on loopback:

```
kajero.example.org {
	reverse_proxy 127.0.0.1:7270
}
```

```sh
KAJERO_TRUSTED_PROXIES=127.0.0.1
KAJERO_PUBLIC_URL=https://kajero.example.org
KAJERO_OIDC_ISSUER=https://id.example.org/realms/main
KAJERO_OIDC_CLIENT_ID=kajero
KAJERO_OIDC_CLIENT_SECRET_FILE=/etc/kajero/oidc-client-secret
KAJERO_OIDC_USERS=/etc/kajero/users.edn
KAJERO_ACTOR=kajero-pages
KAJERO_KEY=/etc/kajero/keys/kajero-pages
```

With Caddy elsewhere, for example in another container, set
`KAJERO_BIND=0.0.0.0` and name Caddy's address or network in
`KAJERO_TRUSTED_PROXIES`; kajero then answers nobody else on that port. Agents
reach `/mcp` through Caddy at `https://kajero.example.org/mcp` with their
bearer tokens. Without an OIDC login, kajero answers only requests naming
`127.0.0.1` or `localhost` as their host, so Caddy forwarding the public name
gets 421 and the pages stay off the network. Keep `/metrics` on the operator
listener rather than routing it through Caddy.

### Environment

Every variable kajero reads, and where it is described:

| Variable | Default | Described in |
|---|---|---|
| `KAJERO_NOTEBOOKS` | | [Several notebooks](#several-notebooks) |
| `KAJERO_DB` | `notes.db` | [Storage](#storage) |
| `KAJERO_DIR` | | [Storage](#storage) (flat files, for local testing) |
| `KAJERO_ACTOR`, `KAJERO_KEY` | | [Pages](#pages), [Command line](#command-line), [Composite signatures](#composite-signatures) |
| `KAJERO_ACTORS` | | [Per-agent tokens](#per-agent-tokens) |
| `KAJERO_SIGNING` | `optional` | [Entries, revisions and observations](#entries-revisions-and-observations) |
| `KAJERO_PORT` | `7270` | [Pages](#pages) |
| `KAJERO_BIND` | `127.0.0.1` | [Logins and network access](#logins-and-network-access) |
| `KAJERO_TLS_CERT`, `KAJERO_TLS_KEY` | | [Logins and network access](#logins-and-network-access) |
| `KAJERO_TRUSTED_PROXIES` | | [Logins and network access](#logins-and-network-access) |
| `KAJERO_PUBLIC_URL` | | [Logins and network access](#logins-and-network-access) |
| `KAJERO_OIDC_ISSUER`, `KAJERO_OIDC_CLIENT_ID`, `KAJERO_OIDC_CLIENT_SECRET_FILE`, `KAJERO_OIDC_USERS`, `KAJERO_OIDC_ALGS` | | [Logins and network access](#logins-and-network-access) |
| `KAJERO_SESSION_IDLE`, `KAJERO_SESSION_MAX` | `30m`, `12h` | [Logins and network access](#logins-and-network-access) |
| `KAJERO_SURFACES` | `http`, plus `mcp` with tokens | [Requests](#requests) |
| `KAJERO_MCP_TOKENS` | | [Per-agent tokens](#per-agent-tokens) |
| `KAJERO_MCP_TOKEN_FILE`, `KAJERO_MCP_ACTOR`, `KAJERO_MCP_KEY` | | [The single token file](#the-single-token-file) |
| `KAJERO_RATE_MCP_REQUESTS`, `KAJERO_RATE_MCP_WRITES`, `KAJERO_RATE_PAGES` | `600/m,burst=120`, `60/m,burst=30`, `600/m,burst=120` | [Rate limits](#rate-limits) |
| `KAJERO_SCAN_PERMITS` | from the heap | [Scan budget](#scan-budget) |
| `KAJERO_OPS_BIND`, `KAJERO_OPS_PORT` | `127.0.0.1`, none | [Health](#health) |
| `KAJERO_METRICS_TOKEN_FILE` | | [Metrics](#metrics) |
| `KAJERO_LOG_FORMAT` | `text` | [Log](#log) |
| `KAJERO_TIK_ROOT` | | [tik tickets as evidence](#tik-tickets-as-evidence) |
| `KAJERO_EVIDENCE` | | [Git commits and digest-pinned URLs as evidence](#git-commits-and-digest-pinned-urls-as-evidence) |
| `KAJERO_RECHECKS` | | [Re-checks](#re-checks) |
| `KAJERO_CHECKPOINT_KEY`, `KAJERO_CHECKPOINT_PUBKEY`, `KAJERO_CHECKPOINT_DIR`, `KAJERO_CHECKPOINT_INTERVAL`, `KAJERO_CHECKPOINT_WRITES`, `KAJERO_CHECKPOINT_KEEP` | | [Signed checkpoints](#signed-checkpoints) |
| `KAJERO_ANCHOR_DIR`, `KAJERO_ANCHOR_WITNESSES` | | [Retained anchors](#retained-anchors), [Retiring a signing key](#retiring-a-signing-key) |

### Upgrades

Versions are calendar versions (`YYYY.M.D` and the UTC time of the release
run), and the image tags carry the same version as the GitHub release. To move
a server to a new version:

1. Read the [Upgrading](#upgrading) notes of every version since the running
   one; a version that needs operator action has an entry there.
2. Stop the server and copy `/var/lib/kajero` (the notebook, its checkpoints
   and usage counts) and the configuration directory aside. A rollback
   restores that copy along with the old version.
3. Verify the new binary's checksums or the new image's signature, and pin the
   image by digest where the orchestrator allows it.
4. Start the new version and wait for `/readyz`. People log in again, since
   sessions live in memory; agent tokens, keys and the notebook carry over.

## Reading the notebook from tools

The pages answer with EDN instead of HTML when the path ends in `.edn`, for
probes and scripts that read the same data the pages show:

| Path | Returns |
|---|---|
| `/view.edn?selector=…` | the summaries of the entries the selector picks |
| `/e/<id>.edn` | one entry with its data, standing, links and cited tickets |
| `/e/<id>/history.edn` | every revision, observation and link of the entry |
| `/labels.edn` | every label with its value counts |
| `/citations.edn?cite=…` | the check of a list of citations `<entry>@<revision>`, separated by commas or spaces (see [Answer provenance](#answer-provenance)) |

A selector the notebook refuses answers 400 with `{:refused … :message …}`.
With an OIDC login these reads need a session like the pages, and answer 401
with `{:refused "unauthenticated"}` without one; tools read through MCP
instead.

## tik tickets as evidence

Evidence of the form `tik:<ticket id>` cites a ticket of the tik store named
by `KAJERO_TIK_ROOT`. A write citing a ticket that store does not hold is
refused; a notebook bound to no store takes citations unchecked, and a
store that cannot be read refuses the write as `tik-unavailable`. Entries
show each cited ticket with its title and the stages it derives, read in
process through tik's library (`tik.api`) at most a minute before, and
`ticket=<id>` selects every entry whose records cite it. A write checks a
citation against a remembered answer only when that answer found the
ticket, so a ticket minted a moment ago is never refused from memory.

A stage is shown only when the ticket verifies: every check of tik's
verification ladder passes, every event carries a signature a key of the
store grants, and the ticket derives under the process definition it
pinned. Otherwise the ticket shows its title and, under `problems`, why no
stage is shown: `unverified`, `definition-mismatch`, `tik-unavailable`,
the reason tik could not read it (`too-large`, `unreadable`,
`definition-missing`, `malformed-roles`, `underivable`), or `tik-error` for
a failure of tik itself. A verdict is reused for at most ten minutes, and
only while the ticket's events and the store's trust files (`actors`, `pq-signers`, `signatures.edn`, `oidc.edn`,
`roles.edn`, `delegation.edn`) are unchanged.

Verifying reads the tik store's whole trust base and can take seconds, so
no read waits for it. A cited ticket without a fresh verdict comes back at
once with `verification` `pending`, its title and no stage, and one
background thread verifies the pending tickets in batches through
`tik.api/verify-tickets`; a later read shows `verified` with the stage, or
`failed` with the reason under `problems`. The pages show a pending ticket
as "verifying". The command line answers `kajero get` the same way, since
a one-shot command has no later read; `kajero get --verify ID` waits for
the verdicts instead. A citation in a write is checked for existence only
and never waits for verification.

## Git commits, digest-pinned URLs and GitHub links as evidence

Three more kinds of evidence are checked when the operator configures
them; without a configuration their items are plain text like any other.

| Evidence item | Cites | Checked against |
|---|---|---|
| `git:<repository>@<commit>` | a commit by its full id (40 hex digits, or 64 in a SHA-256 repository) | the local clone the configuration names for the repository |
| `<owner>/<repo>@<commit>` as the whole item | the same, for a configured repository | the same |
| `url:<https URL>#sha256=<digest>` | the exact bytes the URL served | a fetch of the URL, only when fetching is turned on |
| `https://github.com/<owner>/<repo>/pull/<n>` or `/issues/<n>` as the whole item | a pull request or an issue | the GitHub REST API at api.github.com, with the operator's read-only token |

`KAJERO_EVIDENCE` names an EDN file that configures them, for `serve`,
`mcp` and the command line:

```clojure
{:git {:repositories {"metio/kajero" {:path "/srv/git/kajero" :branch "origin/main"}}}
 :url {:fetch true
       :hosts #{"github.com" "raw.githubusercontent.com"}
       :max-bytes 4194304 :timeout-ms 10000 :max-redirects 3}
 :github {:token-file "/etc/kajero/github-token"
          :owners #{"metio"}}}
```

A repository in evidence is a name the file maps to a clone, never a path,
so a writer cannot make the server read a directory the operator did not
list. A commit is `verified` when the clone holds it and it is reachable
from the repository's `:branch` (by default `origin/HEAD`, else `HEAD`);
it `failed` when the clone holds no such commit, the id names another kind
of object, it is not reachable, or git reports its signature bad; it is
`unverifiable` when the name is not configured or git cannot read the
clone. git runs without the network (no lazy fetch, every transport
refused), with replace refs ignored and a deadline per call. Results carry
the branch, whether the commit is reachable, and git's signature verdict
(`good`, `none`, `cannot-check`, ...). Keep the clones fetched, since a
commit pushed after the last fetch reads as missing.

A URL is fetched only with `:fetch true`, because fetching opens
connections that writers chose. Every fetch is https only, resolves the
host once and refuses it unless every address is public (no loopback,
private, carrier-grade NAT, link-local, multicast or reserved range;
IPv4-mapped and NAT64 addresses are judged by the IPv4 address they
carry), connects to the checked address so a second DNS answer cannot
move it, follows at most `:max-redirects` redirects to https URLs that
pass the same checks, and stops at `:max-bytes` and `:timeout-ms`.
`:hosts` narrows the hosts further, redirects included. A URL is
`verified` when it answers 200 with the pinned digest, `failed` (with the
digest it served) for other bytes, and `unverifiable` for anything else.
Limits have ceilings (64 MiB, 60 s, 5 redirects), and an unknown key in
the file refuses the start, so nothing in it can turn off https or the
address check.

A GitHub item is read only when it is exactly the URL of a pull request
or an issue, with at most a trailing slash; a fragment such as
`#issuecomment-1`, a query, a sub-page such as `/files` or surrounding
prose leaves it plain text, because the check vouches for the pull
request or issue and nothing it holds. The resolver asks
`https://api.github.com/repos/<owner>/<repo>/pulls/<n>` (or `/issues/<n>`)
and no other host: the same public-address check and pinned connection
as for URLs, redirects only to api.github.com (a renamed repository, a
transferred issue), at most `:max-bytes` (1 MiB, ceiling 4 MiB) within
`:timeout-ms`. The token comes from `:token-file`, a file only its owner
may read, whose first line is a read-only token (a fine-grained token
with read access to the repositories' pull requests and issues is
enough). It is read for every request, so it can be rotated in place,
and it appears only in the Authorization header, never in a result,
reason, log line or error. `:owners` limits the owners asked about; an
item of another owner is `unverifiable` without a request.

A pull request or issue is `verified` when GitHub answers it. A pull
request's result carries `state` (`open` or `closed`), `merged`, and once
merged `merge-commit`, plus `head`; a pull request closed without
merging is `verified` with `merged` false, since the item cites it and
does not claim a merge. An issue carries `state` and `state-reason`. It
`failed` when GitHub answers 404 or 410, which GitHub also answers when
the token cannot see a private repository. Anything else is
`unverifiable`: a rate limit, a refused token, a server error, a body
over the limit or a deadline. Requests go out one at a time, at least
`:min-interval-ms` (1 s) apart. After a rate limit (429, or 403 with
`Retry-After` or no requests left) nothing is sent until the wait GitHub
named, at least a minute and at most an hour; once an answer leaves
`:reserve` (100) or fewer requests of the hour, nothing is sent until the
quota resets; after another failure the wait doubles from 30 s to 15
minutes. Meanwhile results are `unverifiable` with `retry-at` and are
reused only until then. A result is reused for `:ttl-ms` (ten minutes),
a merged pull request for a day.

The checks are advisory and never refuse a write. A read never waits for
them: `kajero_get` and `/e/<id>.edn` list each checked item under
`evidence-checks` with `verification` `pending` until one background
thread per kind has checked it, one item at a time, and then `verified`,
`failed` or `unverifiable` with a `reason`; `kajero get --verify` waits.
A result is reused for ten minutes (commits) or an hour (URLs), a failure
included, so readers cannot make the server fetch a URL more often than
that. An entry without checked items has no `evidence-checks` key.

## Re-checks

An entry can name a check that re-checks it, and `kajero serve` then runs
that check on a schedule and records `held` or `failed` as an observation
signed by its own actor. Only checks the operator listed run, and nothing
an entry holds is ever run: the entry names a check by its id and gives
parameter values, which must pass the rules the operator wrote. Without a
configuration nothing runs.

An entry names its check in its labels:

```sh
kajero write "docs.example.org answers over https" --label kind=fact \
  --label recheck=https-ok --label recheck.url=https://docs.example.org/
```

`KAJERO_RECHECKS` names the EDN file that lists the checks:

```clojure
{:kajero/rechecks 1
 :actor "rechecker"
 :key "/var/lib/kajero/keys/rechecker"
 :outputs "/var/lib/kajero/recheck-outputs"
 :checks
 {"https-ok" {:description "the URL answers 2xx over https"
              :argv ["/usr/local/libexec/kajero-checks/https-ok" {:param "url"}]
              :params {"url" {:re "https://[a-z0-9.-]+(/[A-Za-z0-9._~/-]*)?" :max-length 512}}
              :env {"PATH" "/usr/bin:/bin"}
              :timeout-ms 10000
              :interval-ms 86400000}
  "dns-soa" {:description "the zone's nameservers serve the same SOA serial"
             :argv ["/usr/local/bin/bb" "run" "runbooks/detectives/dns.clj" "--zone" {:param "zone"}
                    "--output" "json"]
             :params {"zone" {:re "[a-z0-9-]+(\\.[a-z0-9-]+)+\\.?"}}
             :dir "/srv/casebook"
             ;; the book needs dig, bb its home for the dependency cache
             :env {"PATH" "/usr/local/bin:/usr/bin:/bin" "HOME" "/var/lib/kajero"}
             :timeout-ms 120000
             :judge :gumshoe}}}
```

| Key | Default | Meaning |
|---|---|---|
| `:actor`, `:key` | | The scheduler's own actor and private key. The actors file must grant the key to the actor, and the actor must differ from `KAJERO_ACTOR` and `KAJERO_MCP_ACTOR`, or the start is refused. |
| `:tick-ms` | `60000` | How often the scheduler looks for due checks. |
| `:max-per-tick` | `10` | The most checks one tick runs, one after another. |
| `:require-signed?` | `true` | Only a revision whose signature verifies may start a check. |
| `:outputs` | | A directory where every run's output record is kept owner-only under its digest. |
| `:checks` | | The checks, by id (`[a-z0-9][a-z0-9._-]*`). |

A server of [several notebooks](#several-notebooks) reads a notebook's
re-checks from its `:rechecks` key and runs one scheduler per notebook,
signing with the actor the configuration names against that notebook's
actors file.

A check:

| Key | Default | Meaning |
|---|---|---|
| `:argv` | | The program and its arguments. The first element is a fixed absolute path. `{:param "p"}` is the value of parameter `p` as one whole argument, `{:param "p" :prefix "@"}` the value behind a fixed prefix; an absent optional parameter leaves its argument out. |
| `:params` | | Each parameter's rule: exactly one of `:re` (the whole value must match) or `:enum` (a set of values), and optionally `:max-length` (256), `:optional?`, `:allow-dash?` and `:description`. |
| `:judge` | `:exit` | `:exit` judges by the exit; `:gumshoe` reads a gumshoe book's JSON report. |
| `:held-exit`, `:failed-exit` | `#{0}`, `#{1}` | The exits that hold and that fail. 124, 126, 127 and 128 and above are refused. |
| `:fail-on` | `:warning` | For `:gumshoe`, the least severity of a finding that fails the entry. |
| `:env` | `{}` | The program's whole environment. Nothing of the server's is passed on. |
| `:dir` | a fresh private directory | The working directory. |
| `:timeout-ms` | `60000` | The deadline; at most ten minutes. |
| `:interval-ms` | a day | How long a recorded result stands before the check is due again. |
| `:retry-ms` | an hour | When a run that recorded nothing is tried again. |
| `:max-output-bytes` | `65536` | The stdout kept; stderr keeps at most 64 KiB. |

The file decides which programs the server runs, so the server refuses it
unless it is a regular file owned by the server's user that nobody else may
write, in a directory nobody else may write. Every key is checked and an
unknown one refuses the start. A parameter value is refused when it does not
fit its rule, is empty, holds a control character or starts with `-` (so it
cannot become an option), and a check is skipped when the entry names a
parameter the check does not declare. Programs never run through a shell.
For anything one argv cannot say, write a small script, keep it where only
the operator can change it, and list it as a check.

A check is due when the scheduler's actor has recorded no observation on
the entry's current revision, or its latest is older than `:interval-ms`;
a new revision is due at once. Observations count only when their signature
verifies. The `:exit` judge records `held` for an exit in `:held-exit` and
`failed` for one in `:failed-exit`. The `:gumshoe` judge records `failed` for
a finding at `:fail-on` or worse and `held` when there is none and every
detective read what it needed. A timeout, a missing program, a crash, any
other exit, an unread detective and a report that cannot be read record
nothing: they are logged and counted, and retried after `:retry-ms`. Before
each run the scheduler takes one write from its actor's
`KAJERO_RATE_MCP_WRITES` budget, so it is rate limited like any agent.

An observation's evidence names the check and the digest of its definition
(`recheck:https-ok@sha256:...`), the digest of the run's output record
(`output:sha256:...`) and a line with the exit, the duration and the output
sizes. The output record is the argv, exit and both streams as EDN; with
`:outputs` it is kept as `<digest>.edn`, so `sha256sum` over the file
reproduces the digest. Output never enters the notebook.

Agents see the checks with `kajero_rechecks` over MCP (id, description,
parameter rules, judge, interval; never the argv, environment or paths). A
write whose labels name a check that would not run, an unknown one or one
with a value that breaks its rule, comes back with a `recheck:` warning.

```sh
kajero recheck list    # the checks, as agents see them
kajero recheck due     # what is due now with its argv, and what cannot run and why
kajero recheck run     # run what is due now, as the scheduler would
kajero recheck run --entry 0d3606b0
```

`kajero recheck run` signs as the configured actor and draws on a budget of
its own process, so a systemd timer or cron can run the checks instead of
`serve`. Each run counts in `kajero_rechecks_total{check,outcome}`, outcome
`held`, `failed`, `inconclusive` or `refused`.

## Storage

A notebook lives in one SQLite database (`KAJERO_DB`, default `notes.db`),
or, for local testing, in a directory of flat files (`KAJERO_DIR`). Every
record is named by the sha256 of its canonical bytes (ADR 0002):

```
notes/layout.edn                                 {:layout 2}
notes/entries/<entry>/revisions/<hash>.edn
notes/entries/<entry>/observations/<hash>.edn
notes/links/<hash>.edn
notes/pages/<hash>.edn
```

A notebook written before revisions were content-addressed is of layout 1:
it names revisions `revisions/00000001.edn` by their number, has no
`layout.edn`, and its SQLite database keeps a unique key on (entry,
number). kajero reads both layouts, and both names of a revision at once,
and keeps writing a layout-1 notebook the way it always did until
`kajero store migrate --apply` moves it to layout 2 (see
[Upgrading](#upgrading)). Nothing migrates a notebook on its own. A new
notebook is created in layout 2.

Each file holds one record as EDN, with its signature beside it in a `.sig`
file, so a flat-file notebook can be read, diffed and grepped without kajero.
A signature is an SSHSIG armor, or for a [composite](#composite-signatures)
the line `mldsa87-p384 <fingerprint>`, naming the SHA-256 of the signer's
public key, followed by the raw signature, which `tail -c +79` prints. The
SQLite column and the objects of a bucket hold the same bytes.
Both stores create files and rows once and never change them. kajero writes
each file owner-only (`rw-------`), whole and forced to disk: a record is
staged beside its name and hard-linked into place, a signature renamed into
place, so a flat-file notebook needs a file system with hard links and
atomic renames, and one without them is refused rather than written in
place. A revision lands only while its writer holds the notebook's write
lock - a lock on `.kajero.lock` in a flat-file notebook, a transaction in
SQLite - and only when it builds on the entry's heads as the store holds
them then, so of two writers revising the same revision of one store the
second is refused. In layout 1 the store also refuses a second revision
with the same number.

A running notebook holds an in-memory index in front of its store: the
current revision of every entry, the actors and evidence of all its
revisions, its observations, every link by source and target, and every
page. What a search derives from a revision - its hash, its searched text
and the paths it cites - is held for current revisions only and leaves
memory with them. Searches, the label counts and the entry pages read the
index; the history of an entry is read from the store. A write goes to the store
first and joins the index once it landed, so the store alone decides
whether a revision built on a superseded head is refused. Records another process
writes - the command line, a `git pull` of a flat-file notebook, a second
server - appear within a second, when a read finds the index older than
that and re-lists the store. A record file read before the `.sig` beside it
was written is read again once the signature appears.

## Replication

`kajero sync FROM TO` copies every record and signature notebook `FROM`
holds that notebook `TO` lacks. Records are immutable and named by their
hash, so a sync is idempotent, the order of syncs does not matter, and
syncing both ways leaves both copies holding the same records. Revisions
written apart on the same base both arrive, and the entry is
[forked](#entries-revisions-and-observations) in both copies until a writer
joins the heads. An existing directory is a flat-file notebook and an
existing file a SQLite one, so a notebook moves between the two backends by
syncing into an empty one.

```sh
export KAJERO_ACTORS=~/.config/kajero/allowed_signers
kajero sync ~/notes /mnt/backup/notes --dry-run
kajero sync ~/notes /mnt/backup/notes
kajero sync /mnt/backup/notes ~/notes
```

A sync checks every record of `FROM` before it writes anything: its file
name must be its hash (or, for a layout-1 revision, its number) below the
directory of its entry, a SQLite row's hash column must be its hash, and its
signature must verify against `KAJERO_ACTORS`. An unsigned record is refused
too unless `--allow-unsigned` is given; a record file of a flat-file `FROM`
younger than a minute and still without its `.sig` is one a writer is about
to sign, and the sync leaves it for its next run. One record that fails
refuses the whole sync, writes nothing and exits 1 with the problems listed,
so a tampered copy can not leak part of itself into another. `TO` must be of
layout 2; a layout-1 `FROM` syncs into it as usual. The report names how
many records of each kind were added, how many signatures were added to
records `TO` held unsigned, and the entries that are forked afterwards.

### Copying part of a notebook

`--selector` copies only the entries a [selector](#selectors) picks in
`FROM`, so one notebook splits into several - one per organisation, say -
without a tool of its own:

```sh
kajero sync ~/notes ~/notes-metio --selector 'label:project=metio' --dry-run
kajero sync ~/notes ~/notes-metio --selector 'label:project=metio'
```

The selector picks entries as a search does, by their current revisions,
and each picked entry travels whole: every revision of it, every
observation of it and the links between two picked entries, each with its
signature. A link to an entry the selector leaves out stays behind, and so
do pages, which are selectors over the whole notebook, and checkpoints,
which cover records the part leaves out. Only the records that travel are
checked, so a record of an entry left behind does not refuse the sync; a
record that can not be read names no entry and refuses it as before.
Retired entries travel only with a selector that names `retired`, so a
split that keeps them runs a second sync with `retired` added. The report
carries how many entries were picked as `:selected`. A selector can not use
`never-returned`, `returned-unopened`, `missing-records` or `unanchored`,
since the usage counts, checkpoints and anchors they read belong to a
running notebook, not to its records.

A flat-file notebook in git also replicates with `git pull` and `git push`,
since two copies never write the same file with different bytes.

## Backups to object storage

`kajero sync` also copies a notebook to and from S3-compatible object
storage - AWS S3, Hetzner Object Storage, Cloudflare R2, MinIO - named as
`s3://<bucket>/<prefix>`. The bucket holds the flat-file layout of
[Storage](#storage) as object keys under the prefix, each signature as the
object beside its record with `.sig` appended, and the newest signed
checkpoint under `<prefix>/checkpoints/`:

```sh
export KAJERO_ACTORS=~/.config/kajero/allowed_signers
export KAJERO_S3_ENDPOINT=https://fsn1.your-objectstorage.com KAJERO_S3_REGION=fsn1
export AWS_SHARED_CREDENTIALS_FILE=~/.config/kajero/s3-credentials   # owner-only
kajero sync ~/notes s3://kajero-backups/team --dry-run
kajero sync ~/notes s3://kajero-backups/team
```

A bucket copy is a backup and a replica, never a notebook a server writes
to: a writer must land a revision against the entry's heads under a lock
(ADR 0002), and object storage has none to take. Serve the notebook from a
directory or SQLite and sync it to the bucket on a schedule.

| Variable | Meaning |
| --- | --- |
| `KAJERO_S3_ENDPOINT` | the service's base URL; else `AWS_ENDPOINT_URL_S3`, else `AWS_ENDPOINT_URL`, else `https://s3.<region>.amazonaws.com` |
| `KAJERO_S3_REGION` | the signing region; else `AWS_REGION`, `AWS_DEFAULT_REGION` or the profile's `region` in `~/.aws/config`; required |
| `KAJERO_S3_PATH_STYLE` | `true` for `<endpoint>/<bucket>/<key>`, `false` for `<bucket>.<endpoint>/<key>`; `true` with an endpoint set, `false` for AWS |
| `KAJERO_S3_SSE` | server-side encryption asked for every upload: `AES256`, `aws:kms` or `aws:kms:dsse` |
| `KAJERO_S3_SSE_KMS_KEY_ID` | the KMS key of `aws:kms` and `aws:kms:dsse` |
| `KAJERO_S3_PARALLELISM` | how many objects a listing reads at once, 8 |
| `KAJERO_S3_UPLOAD_PARALLELISM` | how many records a sync to the bucket uploads at once, 1 to 64, 8 |

Credentials come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`
(with `AWS_SESSION_TOKEN`), else from the profile `AWS_PROFILE` (default
`default`) of the shared credentials file `AWS_SHARED_CREDENTIALS_FILE`
(default `~/.aws/credentials`), which must be accessible to its owner only.
Nothing reads credentials from the command line or the location, and
nothing prints them: errors name the method, bucket, key and S3 error code.
The instance metadata service, SSO and `credential_process` are not read.
Requests are signed with AWS Signature Version 4 over the SHA-256 of their
body, so the service refuses an upload that arrives altered or cut short.
They go over https only; plain http is accepted for an endpoint written as
a loopback address (`http://127.0.0.1:9000`), for a local test server. The
key needs `s3:ListBucket`, `s3:GetObject` and `s3:PutObject`; kajero never
deletes an object.

| Service | `KAJERO_S3_ENDPOINT` | `KAJERO_S3_REGION` |
| --- | --- | --- |
| Hetzner Object Storage | `https://<location>.your-objectstorage.com`, as the console shows it | the location, such as `fsn1` |
| Cloudflare R2 | `https://<account id>.r2.cloudflarestorage.com` | `auto` |
| MinIO | its URL, such as `http://127.0.0.1:9000` | `us-east-1` unless configured |
| AWS S3 | unset | the bucket's region |

The endpoints follow the forms the providers document and were not tested
against the services themselves; kajero's tests run against an in-process
S3 fake, and a backup and restore of a copy of a real notebook was
rehearsed against rclone's `serve s3` server. A Hetzner Storage Box speaks SFTP,
SMB and WebDAV, not S3; it can hold a backup as a directory notebook
(`kajero sync ~/notes /mnt/storage-box/notes` on a mounted box).

A sync checks the bucket's records exactly as a directory's: a tampered,
renamed or unsigned object refuses a restore whole, writing nothing. An
object key under `entries/`, `links/` or `pages/` that fits no record of
the layout, or names an entry directory that is not a plain name, refuses
it too. A second sync of an unchanged notebook lists the bucket and
uploads nothing. Each record is uploaded after its signature and only if
its key is absent (`If-None-Match: *`, or a HEAD first where the service
does not implement it), so a sync cut off at any point leaves a bucket
whose every record is whole and signed. Records go up in levels: the
revisions of each depth (`:seq`), shallowest first, then observations, then
links and pages. The records of one level are uploaded
`KAJERO_S3_UPLOAD_PARALLELISM` at a time, and a level starts only once the
previous one is in the bucket, so a revision never arrives before the one
it builds on. A failed upload stops the sync once the uploads already
running have ended, and nothing of a later level is started. The checkpoint is uploaded after
every record, so a bucket holds a checkpoint only once it holds the
records the checkpoint covers; a cut-off sync leaves the bucket's older
checkpoint, or none, and running the sync again finishes it.

Server-side encryption is the service's: kajero passes the headers above
and does not encrypt objects itself. Bucket versioning or object lock
protect a backup against a key that can overwrite; a lifecycle rule on
`<prefix>/checkpoints/` bounds the checkpoints that accumulate, one per
sync that found a newer one.

### Restoring a backup

Restore into an empty directory, check it, then serve it:

```sh
kajero sync s3://kajero-backups/team ~/restore/notes
KAJERO_DIR=~/restore/notes KAJERO_CHECKPOINT_PUBKEY='mldsa87-p384 <base64> kajero-checkpoint' \
  kajero store verify
```

The restored directory holds every record and signature of the bucket, and
the bucket's newest checkpoint lands in `~/restore/notes.checkpoints`.
`store verify` then shows the restored copy's records by kind, signature
verdicts and forked entries, and how much of it that checkpoint covers:
`:missing 0` says nothing the checkpoint held was lost, and `:uncovered`
(`:records` minus `:covered`) counts what was written after the checkpoint
was signed. Compare the counts with `store verify` on the live notebook, or
keep the report of each backup.

With `KAJERO_CHECKPOINT_PUBKEY` set, `store verify` exits 1, naming the
reasons under `:checkpoint :failures`, unless a checkpoint vouches for the
store:

- the pinned key is usable: an ssh-ed25519 or mldsa87-p384 key the actors
  file does not grant;
- a checkpoint valid under the pinned key exists;
- no checkpoint newer than that one was ignored because it does not
  verify under the pinned key;
- every record the checkpoint holds is still in the store (`:missing 0`,
  which fails with or without a pinned key);
- the checkpoint covers at least one record, when the store holds any.

Records written after the checkpoint do not fail it, however many: each is
checked against its own signature, and a server signs its next checkpoint
only after some writes or some time, so a healthy notebook is often a few
records ahead of its latest checkpoint. A backup cut off before its
checkpoint was uploaded therefore restores to a copy whose `store verify`
exits 1, with no checkpoint, or with an older one if an earlier backup
left one; running the backup and the restore again finishes it. Without
`KAJERO_CHECKPOINT_PUBKEY`, only missing records fail. A restore cut off
midway exits 1 itself.

## Signed checkpoints

A server can sign checkpoints of the notebook: a Merkle tree over every
record, earlier revisions included, whose leaves are each record's hash
computed from its canonical bytes, the sha256 of its signature, its
verdict, its kind and the entries it belongs to. The tree is a trie on the
record hashes whose shape depends only on the set of records, so two copies
holding the same records have the same tree whichever order the records
arrived in. A checkpoint signs `sha256(format, actors-file digest, tree)`.
The verdict of a composite signature reads `verified:mldsa87-p384`, so a
checkpoint, and an anchor made from it, says which records rest on one.

At start, the server answers as soon as its index has loaded and warms up
in the background: it reads the latest valid checkpoint, takes its verdicts
for every record it covers with the same hash and signature under the same
actors file, and judges only the records added or changed since, in
parallel. It takes over only verdicts that say a signature verified; every
bad signature is judged again at each start. Until the warm-up ends, a page or tool that needs a verdict judges
the signature itself, so no record reads as verified on the checkpoint's
word alone; `kajero_checkpoint` and the home page say the notebook is
warming up, missing records are pending, a `missing-records` search is
refused (HTTP 503 on the pages), and no checkpoint is signed, at shutdown
neither. Records written meanwhile join the tree before the warm-up ends. A record edited in place has another hash and is judged again. A
changed actors file invalidates every checkpoint's verdicts, and while a
line of the actors file has `valid-before` or `valid-after` no verdict is
taken from a checkpoint: every start judges every signature again, in the
background. A checkpoint
whose signature, format or digests do not hold is ignored whole, with a
warning, and nothing of it is used.

A record the latest checkpoint held that is gone from the store is reported
as missing: on the home page, by `kajero checkpoint`, by the MCP tool
`kajero_checkpoint` and by the selector term `missing-records`. A notebook
only grows, so a missing record was deleted or edited in place. The report
is a warning and the notebook keeps serving. Each new checkpoint carries the
missing records forward until they are back; to accept a loss, delete the
checkpoint directory, and the next start judges every record and signs a
fresh checkpoint.

| Variable | Meaning |
| --- | --- |
| `KAJERO_CHECKPOINT_KEY` | the private key that signs checkpoints, used by `serve` and `mcp` only: an OpenSSH Ed25519 key or a composite PEM key from `kajero key generate` |
| `KAJERO_CHECKPOINT_PUBKEY` | the pinned public key, `ssh-ed25519 …` or `mldsa87-p384 <base64> [comment]`, as its line or a file holding it; defaults to the signing key's own |
| `KAJERO_CHECKPOINT_DIR` | where checkpoints live, by default `<KAJERO_DIR>.checkpoints` or `<KAJERO_DB>.checkpoints` |
| `KAJERO_CHECKPOINT_INTERVAL` | seconds between checkpoints, 600 |
| `KAJERO_CHECKPOINT_WRITES` | writes that cause a checkpoint, 64 |
| `KAJERO_CHECKPOINT_KEEP` | how many checkpoints are kept, 8 |

The checkpoint key must be a dedicated key that signs no records: a key the
actors file grants is refused. Its type alone decides how checkpoints are
signed and read, with no setting of its own:

| Pinned key | Signature | File beside the checkpoint |
| --- | --- | --- |
| `ssh-ed25519 …` | Ed25519 SSHSIG under the namespace `kajero-checkpoint` | `<time>-<root>.checkpoint.sig` |
| `mldsa87-p384 <base64>` | RFC 10073 composite `id-MLDSA87-ECDSA-P384-SHA512` under the context `kajero-checkpoint` | `<time>-<root>.checkpoint.csig` |

Both sign the same header bytes, and a checkpoint file is the same under
either key. Both halves of the composite must verify, so a forger has to
break ML-DSA-87 and ECDSA P-384: a quantum computer that breaks Ed25519
breaks P-384 too, and ML-DSA-87 still holds. Whoever forges the checkpoint
key's signature and can write the checkpoint directory makes records read
as verified or as bad, so a notebook whose records must outlast Ed25519
pins a composite key. A pin never reads the
other type's signature: under a composite pin, Ed25519 checkpoints are
ignored with one warning that counts them, and the reverse. `kajero
checkpoint`, `kajero_checkpoint` and the home page report the pinned key's
`:key-type`. The server signs a checkpoint once warm,
every interval, after the given number of writes and when it stops; a
notebook whose root did not change signs none. Checkpoints sit beside the
store, never in it, so neither `git` nor a sync between two directories or
databases carries them; a sync to or from object storage carries the newest
one (see [Backups to object storage](#backups-to-object-storage)).
The command line reads checkpoints with `KAJERO_CHECKPOINT_PUBKEY` set, and
never signs one.

```sh
kajero key generate ~/.config/kajero/checkpoint.pem
# prints {:file … :public-key "mldsa87-p384 <base64> kajero-checkpoint" :fingerprint …}
export KAJERO_CHECKPOINT_KEY=~/.config/kajero/checkpoint.pem
export KAJERO_CHECKPOINT_PUBKEY='mldsa87-p384 <base64> kajero-checkpoint'
```

`kajero key generate` refuses a path where anything exists, a symbolic link
included, writes the key rw------- from the start, opens no notebook and
writes no public key file: paste the printed line into
`KAJERO_CHECKPOINT_PUBKEY` in the service's unit or plist, where the
service cannot change it. The server reads the composite key anew for every
checkpoint, and only from a regular file its own user owns that group and
others cannot read. A file replaced by another composite key signs nothing: the
server logs the refusal and keeps the checkpoints it has. A Kubernetes secret volume mounts each key as a
root-owned symbolic link, so copy it into place with mode 0600 when the
container starts.

To move a notebook from an Ed25519 checkpoint key to a composite one:

1. `kajero checkpoint` shows `:missing 0`, or record the missing records it
   lists: they are not carried across the change.
2. `kajero anchor make` and `kajero anchor sign` retain the last Ed25519
   checkpoint, its missing records included, under the composite witnesses
   (see [Retained anchors](#retained-anchors)).
3. Generate the composite key and pin it.
4. Restart the server. It ignores the Ed25519 checkpoints, judges every
   record once and signs a `.csig` checkpoint; until then `kajero store
   verify` with the new pin exits 1, as for any fresh key.
5. `kajero checkpoint` shows `:key-type "mldsa87-p384"` and a checkpoint
   covering every record. The old checkpoints are pruned over time.


## Retained anchors

Checkpoints are a cache: only the newest few are kept. A retained anchor is the notebook's long-lived
root. It holds one checkpoint's header and leaves, so every record hash and
verdict of that moment, and is never pruned. tik's witness keys sign it
with the RFC 10073 composite `id-MLDSA87-ECDSA-P384-SHA512` under the
context string `kajero-anchor`, so the signature counts only while both
ML-DSA-87 and ECDSA P-384 hold, and never passes for a signature over a tik
anchor or any other object. Each anchor names the digest of the one before
it, so the chain proves the oldest anchor as long as the newest one holds.
A reader pins an anchor by its digest, which involves no signature.

```sh
# where the notebook is, with the checkpoint key pinned
KAJERO_DIR=~/notes KAJERO_CHECKPOINT_PUBKEY='mldsa87-p384 <base64> kajero-checkpoint' \
  kajero anchor make
# where the offline witness key is
kajero anchor sign ~/notes.anchors/20261221T101500000Z-1a2b3c4d5e6f7a8b.anchor --key witness.pem
# anywhere the anchors are
KAJERO_DIR=~/notes KAJERO_ANCHOR_WITNESSES=~/.config/kajero/anchor-witnesses kajero anchor verify
```

`anchor make` copies the latest checkpoint valid under
`KAJERO_CHECKPOINT_PUBKEY` into `<time>-<root>.anchor`, and refuses when the
newest anchor already holds the same root. `anchor sign` opens no notebook
and writes `<anchor>.csig.<fingerprint>` beside the anchor, where the
fingerprint is the hex SHA-256 of the composite public key. `anchor verify`
lists every anchor with its digest and exits 1 unless at least one anchor
exists and each one is valid, names its predecessor and carries a verifying
signature from every pinned witness.

| Variable | Meaning |
| --- | --- |
| `KAJERO_ANCHOR_DIR` | where anchors live, by default `<KAJERO_DIR>.anchors` or `<KAJERO_DB>.anchors` |
| `KAJERO_ANCHOR_WITNESSES` | the witnesses file: one `<name> mldsa87-p384 <base64>` line per witness key, the canonical base64 of the 2689-byte key, the name letters, digits and `._@+-` |

A witness key that the actors file also names for a record signer pins
nothing, and neither does a key named on two lines. `anchor make` and
`anchor verify` refuse, with `:anchor/checkpoint-key-is-witness`, a
witnesses file that names the pinned composite checkpoint key: the online
key that signs checkpoints must never also be an offline witness. Anchors sit beside the
store, like checkpoints, so neither a sync nor a backup carries them; keep
them, and publish each digest the day it is made. The server and the
notebook commands read both variables too, once a key is retired.

## Retiring a signing key

A signature is judged at the time its record names. An actor's OpenSSH key
therefore ends with `valid-before` on its line of the actors file: the
records dated up to that second keep verifying, later ones read as
`bad-signature`, and the key signs no new record and opens no token.

Whoever kept a copy of the key can still sign a record and date it before
the end. The anchor made right after the key ended, its cutover anchor,
tells such a record from the honest ones: `kajero checkpoint`,
`kajero_checkpoint`, `kajero store verify` and the home page list under
`:backdating` every verified record of a retired key that the cutover anchor
does not hold, and the selector term `unanchored` picks their entries.

1. Turn on [signed checkpoints](#signed-checkpoints) and set
   `KAJERO_ANCHOR_WITNESSES`.
2. Upgrade every kajero that reads the notebook or syncs with it. An older
   one reads every record of a key with an end as `bad-signature`.
3. Stop the actor's writer, sync its last records in and destroy the key.
4. Write the end on the key's line, in full, in UTC and not in the future:

   ```
   claude namespaces="kajero",valid-before="20261215093000Z" ssh-ed25519 AAAA...
   ```

   The check of a token's key remembers its answer until a file changes, so
   an end in the future would pass unnoticed there.
5. Restart the server.
6. Wait until `kajero checkpoint` shows `:actors-match? true` and an `:at`
   under `:latest` in a later second than the end. `anchor make` takes the
   latest checkpoint, also one from before. If the checkpoint fell into the
   very second of the end, write any record and wait for the next one.
7. `kajero anchor make`, then `kajero anchor sign` with every witness key.
8. `kajero checkpoint` shows the key as `:checked` under `:backdating`.

The cutover anchor of a record is the first one whose checkpoint is later
than the record's time and was signed when the actors file no longer granted
the key. When that anchor or any before it is missing, damaged or lacks a
witness's signature, `:state` is `:unknown` with the reason, and an
`unanchored` search is refused: a later anchor may already hold a forgery,
so it never takes the place. An unknown state never means that there are no
such records.

What the check can not show:

- A forgery that was in the store when the cutover anchor's checkpoint was
  signed. Each key shows its `:valid-before` and `:checkpoint-at`; the span
  between them is when one could have slipped in, so keep it short.
- Whether a listed record is forged. One written on another copy before the
  end and synced after the cutover is listed too, so nothing fails because
  of it: `store verify` keeps its exit status.
- Anything on a copy without the anchors, which answers `:unknown`. Neither
  a sync nor a backup carries them.

A sync accepts a record dated back, since its signature verifies. A witness
added later must sign every earlier anchor, or the answer becomes
`:unknown`. Skill manifests are judged at the current time, so a manifest
signed with a retired key no longer verifies. Composite keys take no
`valid-before`.

## Selectors

Selectors use the grammar of tik's `--where`: whitespace-separated terms, all
of which must hold, each optionally prefixed `not`.

```
label:system=calico label:kind not disputed ~apiservices
```

| Term | Picks entries |
| --- | --- |
| `label:key` | with the label |
| `label:key=value` | with the label set to the value |
| `actor=name` | that the actor wrote or observed |
| `ticket=<id>` | whose records cite the tik ticket as evidence |
| `schema-revision=<hash>` | whose data was checked against that schema revision |
| `outdated-schema` | whose data was checked against an older schema revision |
| `disputed`, `stale`, `superseded` | in that derived state (`superseded`: by an entry that is not retired) |
| `forked` | with several heads: revisions on one base that copies wrote apart |
| `unsigned` | whose current revision carries no signature |
| `bad-signature` | whose current revision carries a signature that does not verify against the actors file |
| `unverified` | whose current revision is unsigned or carries a bad signature |
| `retired` | that somebody retired |
| `missed` | whose current revision a search missed: they need better titles or labels |
| `missing-records` | with a record that the latest signed checkpoint held and the store no longer does |
| `unanchored` | with a verified record of a [retired key](#retiring-a-signing-key) that the key's cutover anchor does not hold |
| `coverage` | labelled `kind=coverage`: the records of questions asked |
| `never-returned` | that no search returned since the counting began |
| `never-returned=YYYY-MM-DD` | that no search returned on that day or later |
| `returned-unopened` | that searches returned at least 3 times and no session opened after any of them |
| `returned-unopened=N` | the same, for at least N returns |
| `data:field` | whose data has the field |
| `data:field=value` | whose data has the field with the value |
| `~text` or a bare word | whose title, body, labels or data contain the text |
| `a\|b\|c` | for which any of the terms holds |

An alternation is one term among the ANDed ones. `calico|coredns` picks
entries holding either word, `label:kind=gotcha|label:kind=fact` either
kind, and `not a|b` the entries holding none of them. Its text alternatives
all count towards ranking, so an entry holding more of them comes first. A
`data:` term cannot be an alternative, because the data terms of a selector
must hold together in one element.

A retired entry is left out of every selector that does not name `retired`,
so `retired` lists the retired entries and `not retired` the others.

A data field is a dotted path of keys, each read as a keyword or a string. A
step into a map reads the key; a step into a list tries every map in it, so
`data:hosts.domain=lms.example.org` matches a reading with that host among its
`:hosts`, and when the data is itself a list, each of its maps is tried. A
value is compared with the field's printed form, a keyword without its colon,
so `data:ttl=300` and `data:record=aaaa` both match; the whole value must
match, and a list of plain values matches when any element does.

The positive `data:` terms of a selector must hold together: two terms about
the elements of one list must hold in the same element, so
`data:hosts.domain=pad.example.org data:hosts.flavor=gateway` asks whether
that host is a gateway host, while a term about the whole reading, such as
`data:cluster=kube.example.org`, holds for each of its hosts. Each result
carries as `:rows` the deepest elements where all of them hold - the matching
hosts, not the whole reading - and `not data:...` picks entries in which the
term holds nowhere.

A search with text terms puts the best match first. Per term, a match in the
title weighs 12, in the labels 6, in the body 2 and in the data 1, and up to
five matches of a term in one field count, so a title naming a word outranks
a body repeating it. Each result carries its `:score` and, per term, a
`:matches` item with the field it matched in and a snippet of the text around
the match.

Citations then lift an entry within its neighbourhood of term scores. An
entry cites another when its current revision names it in the body as
`[[<id or prefix>]]` or holds a `see-also` link to it. Each result carries
`:citations`, the number of entries in the notebook citing it, and is
ordered by

```
rank = score + min(citations, 3)
```

highest first, carried as `:rank`. The bound of 3 is less than the gap of 4
between one match in the labels (6) and one in the body (2), so a heavily
cited entry mentioning a term once in its body stays below an entry
carrying it in a label or the title, and citations decide between close
term scores only. A body repeating the term up to five times can still
pass a title match once cited, as it can come within 2 of one uncited. A citation is a costly signal, since it means the
entry shaped a later write. A `supersedes` or `contradicts` link points at
a replaced or disputed entry and does not count; each citing entry counts
once per target however many references and links it holds; an entry
citing itself, in any revision, counts nothing; only the current revision
of the citing entry counts, so a removed reference stops counting; and a
retired entry, or one superseded by an entry that is not retired, cites
nothing. `tik:<id>` evidence cites a
ticket, not an entry, and does not count. The counts are derived from the
revisions and links on each search and never stored. Equal ranks, and
searches without text, go most recently changed first.

## Search retrievals and opens

kajero counts, per entry and UTC day, how often a search returned the entry
(`returned`), how often it was read (`opened`), and how many of those reads
followed a search of the same MCP session that returned it
(`opened-after-return`). Searches over MCP, the command line and the `/view`
page count, as do reads by `kajero_get`, `kajero get` and the entry page; the
front page, saved pages and the `.edn` reads for tools do not. A search with
an empty selector, or one naming `never-returned` or `returned-unopened`,
counts nothing. A search naming `missed`, like one naming `disputed` or
`coverage`, counts the entries it returns. Recording a `missed` observation
runs no search and counts nothing: the search it reports was counted when
it ran, with the results it returned. No selector, query text, result
position or actor is kept, and ranking, citations included, does not read
the counts.

A session is the `Mcp-Session-Id` the HTTP endpoint answers an `initialize`
with, or one stdio connection. It is held in memory for 30 minutes after
its last search; `/mcp` refuses a request naming an id it did not mint. Reads
from the command line and the pages have no session, so they add to
`opened` only.

The counts live beside the notebook and never in it: in the `usage`,
`usage_folded` and `usage_meta` tables of the database, or in
`<dir>.usage.edn` next to a flat-file notebook, whose writers take turns
through an OS lock on `<dir>.usage.edn.lock`. They are unsigned, deleting
them loses only the measurement, and daily rows older than 180 days fold
into one total per entry. A count is kept in memory and written every 30
seconds, when the server shuts down, and when a command-line command ends,
so the search or read never waits for the usage file. A report reads the
counts written and those still in memory. Counts that can not be written
are logged on stderr and kept for the next attempt, up to 100,000 daily
per-entry counts in memory; the search or read answers as it would have, and a report that
can not read the counts is refused rather than answered as if nothing was
returned.

```sh
bb kajero usage                       # both lists, and the day counting began
bb kajero usage --since 2026-11-01 --min 10
```

## Retiring an entry

An entry written by mistake, as a test or twice is retired: `kajero retire
<id> --base <rev> --reason <why>` (or `kajero_retire`) writes a signed revision
with the content unchanged and the reason recorded. Search, the label counts
and the similar-entry check of a write leave it out; reading it by id and its
history still work, and nothing is deleted. A revision of a retired entry
keeps it retired. `kajero restore <id> --base <rev>` (or `kajero_restore`)
lifts the retirement. An entry that a better one replaces is linked as
`supersedes` instead, so the reader finds the replacement.

A `supersedes` or `contradicts` link counts only while its source entry is not
retired: retiring the source lifts what the link derives (the `superseded`
term, `superseded?` in `kajero_get`, citations, `kajero_verify_citations` and
schema deprecation), and restoring it makes the link count again. The link
record stays: `link=` and `link:<type>=` still match through it and the
history lists it, and `kajero_get` marks every link from a retired entry into
the one read, whatever its type, `:source-retired? true`. A target stays
superseded while another entry that is not retired supersedes it.
Links cannot be removed, so a link set by mistake is undone by retiring its
source and writing that entry again without the link. Retiring an entry that
is the source of such links answers `:warnings` naming their targets and
which of them no longer read superseded.

## Answer provenance

An answer that rests on the notebook cites each entry it used as
`<entry>@<revision>`: the entry's id (the full uuid, or a prefix of at
least eight characters) and the full revision hash a read returned
(`sha256-` and 64 hex digits), with the standing and signature verdict that
read showed. The hash covers the revision's canonical bytes, which name the
entry, so a citation names one record in every copy of the notebook.

`kajero_verify_citations`, `GET /citations.edn?cite=…` and `kajero
verify-citations` check such a list later. Each citation is answered on its
own, in the order given:

| `:status` | Meaning |
|---|---|
| `current` | the revision is the entry's current one |
| `superseded` | a later revision exists; `:superseded-by` lists the revisions built on it, `:current-revision` names the current one |
| `unknown-revision` | the entry has no revision with that hash |
| `unknown-entry` | no entry has that id or prefix |
| `ambiguous-entry` | the prefix fits several entries; cite the full id |
| `malformed` | not `<entry>@sha256-<64 hex digits>` |

A known revision also carries its `:signature` verdict, its `:standing`
derived when asked from the observations of that revision, its `:actor` and
`:at`, `:retired?` and `:superseded-by-entries`, the entries not retired
linked as superseding it, sorted by id. The answer names `:checked-at`, `:counts` per status, and
`:intact?`, which holds when every citation is current, verified,
undisputed, not retired, not superseded by another entry and not forked
(a head of a forked entry reads `current` with `:forked?` and `:heads`); the command
exits 1 otherwise. A check returns no title, body, labels, data or evidence,
of the cited entries or of any other, and counts nothing in the retrieval
records. It takes at most 100 citations; a longer or empty list is refused
whole, and a citation over 128 characters is answered `malformed` without
being echoed. [ADR 0006](docs/decisions/0006-answer-provenance-contract.md)
records the contract.

## Command line

```sh
export KAJERO_DB=notes.db KAJERO_ACTOR=seb KAJERO_KEY=~/.config/tik/id_ed25519
bb kajero write "Calico v3 is served by CRDs" --body - --label kind=gotcha --label system=calico < note.md
bb kajero search 'label:kind=gotcha not disputed'
bb kajero observe <id> held --evidence "kubectl get apiservices"
bb kajero observe <id> missed --selector 'etherpad lernraum'
echo '[{:entry "e8da4903" :outcome "held" :evidence ["book dns"]}]' | bb kajero observe-many -
bb kajero revise <id> --base <revision> --body -
bb kajero revise <id> --bases <head> --bases <head> --body -   # join a fork
bb kajero revise <id> --base <revision> --data-patch '[[:assoc [:hosts {:name "w-1"} :cpus] 16]]'
bb kajero revise <id> --base <revision> --body-append - < addendum.md
bb kajero labels
bb kajero usage
bb kajero checkpoint
bb kajero key generate ~/.config/kajero/checkpoint.pem   # see Signed checkpoints
bb kajero verify-citations 0d3606b0@sha256-<64 hex digits> <entry>@<revision>
bb kajero store verify
bb kajero store migrate            # what --apply would change
bb kajero sync <from> <to>
bb kajero sync ~/notes s3://kajero-backups/team   # see Backups to object storage
bb kajero recheck due                              # see Re-checks
```

`store verify` reports the notebook's layout, its records by kind, their
signature verdicts against `KAJERO_ACTORS`, how many verified as SSHSIG and
how many as a composite, every record whose name does not
fit its content or whose signature does not verify, the forked entries, and
how much of the store the latest checkpoint covers; it exits 1 on any
problem, a bad signature or a missing record. It also lists the records of
[retired keys](#retiring-a-signing-key) that may be dated back, which does
not change its exit status.

`observe-many` records one observation per item and judges each on its own:
the result lists the observation and new standing of each recorded item and
the reason for each refused one, so a book can feed every entry it checked
back in one call.

`revise` changes part of a large entry without the rest being sent again.
`--data-patch` takes a vector of the operations `[:assoc path value]`,
`[:dissoc path]` and `[:append path value]`; a map in a path names the one row
of a vector that has its values, and `[:append [] row]` adds to data that is
itself a vector. `--body-edits` takes `[{:old "..." :new "..."}]`, each `:old`
occurring exactly once in the body, and `--body-append` adds text at its end.
A change that does not fit is refused as `bad-patch` or `bad-edit` and writes
nothing.

Each command reads only its own options, and `kajero` with no command lists
them all. An option the command does not read, a single-valued option given
twice, an option without a value and more positional arguments than the
command takes are refused before any notebook is opened. `--label` and
`--evidence` repeat. A valued option never takes the next token as its value
when that token starts with `-`, so a value such as a Markdown list item is
written `--body='- item'`; a lone `-` reads the value from stdin, which only
one option of a command may do. A lone `--` ends the options, so a title or
other positional starting with `-` follows it:
`kajero write --label kind=fact -- '-v is verbose'`. `--since` takes a day
(`YYYY-MM-DD`) and `--min` a positive count.

Every command prints EDN. A write whose labels nobody used before succeeds
and warns, naming the labels already in use, so agents converge on one
spelling.

## Pages

`bb web` serves the notebook to humans on `http://127.0.0.1:7270`
(`KAJERO_PORT`): saved pages, a view of any selector (which can be saved as a
page), each entry with its standing, evidence, links and history, and the
labels in use. The pages follow the system's light or dark setting, and the
moon button switches between them. Forms write, revise and observe as
`KAJERO_ACTOR`, signed with `KAJERO_KEY`, and refuse forms from other sites.
Without a login the server listens on the loopback interface only; with one,
people log in first and their writes carry their actor as `:for` (see
[Logins and network access](#logins-and-network-access)).

## MCP server

`bb mcp` serves the notebook over stdio to an MCP client, with the tools
`kajero_search`, `kajero_get`, `kajero_history`, `kajero_labels`,
`kajero_write`, `kajero_revise`, `kajero_observe`, `kajero_observe_many`, `kajero_retire`,
`kajero_restore`, `kajero_link`, `kajero_migrate`, `kajero_checkpoint`,
`kajero_verify_citations` and `kajero_rechecks`. It reads
the same environment as the command line; every write names `KAJERO_ACTOR`
and is signed with `KAJERO_KEY` when it is set.

```sh
claude mcp add kajero -e KAJERO_DB=$HOME/notes.db -e KAJERO_ACTOR=claude -- sh -c 'cd /path/to/kajero && exec clojure -M:mcp'
```

## Agent skill

`skills/kajero` teaches an agent when to search the notebook, how to write
and revise entries, and when an observation is evidence. The MCP server
serves it, over stdio and on `/mcp`, so an agent connected to kajero reads
the skill of the version it talks to without installing anything. Linking
the directory into `~/.claude/skills/kajero` still works.

Clients that support the MCP Skills extension (`io.modelcontextprotocol/skills`)
list it with `skills/list` and `skills/get`. Claude Code from v2.1.331 does
so over revision 2026-07-28 only, and names the skill `kajero:kajero`. Every other client finds
`skill://kajero/SKILL.md` with `resources/list` and `resources/read`, and
the server instructions name that URI. The jar and the binary carry the
skill as classpath resources the build copies from `skills/`, so a release
serves exactly the files of its commit; a run from the checkout with
`clojure -M:mcp` serves none.

The extension's manifest gives each file's sha256 digest and size, which
tells a client the files it read are the ones listed, but not who listed
them. kajero therefore signs each manifest with the server's key (on
`/mcp`, `KAJERO_MCP_KEY` when set, else `KAJERO_KEY`; over stdio,
`KAJERO_KEY`), under the `ssh-keygen -Y` namespace `kajero-skill-manifest`, and carries the signature
in the skill entry's `_meta` under `wtf.metio/skill-manifest`. A server
without a key serves the manifest with `"signed": false` and the reason. To
check a listing, save the `skills/list` or `skills/get` result and run

```sh
KAJERO_ACTORS=~/.config/kajero/allowed_signers kajero skill verify listing.json --root skills
```

which exits 0 only when every entry's signature verifies as its actor under
that actors file and, with `--root`, every file under the directory matches
the manifest. An actors line that restricts its key with `namespaces="kajero"`
must also name `kajero-skill-manifest` for the key's manifests to verify.
A manifest the format refuses fails as `bad-manifest` before its signature
is read: a path with a `.` or `..` segment, an entry whose URI is not its
skill's `SKILL.md` or that does not list it, a file of another skill, more
than 256 files, a file over 100000 bytes or a skill over 400000 bytes. A
signature no reader could judge fails as `unchecked`.
`kajero skill manifest` prints the entries this build serves, signed as
`KAJERO_ACTOR` when `KAJERO_KEY` is set.

## Binary and uberjar

Each release on GitHub carries a native binary for Linux on amd64 with
glibc (`kajero-linux-amd64-glibc`), one for Linux on arm64 with glibc
(`kajero-linux-aarch64-glibc`), one for macOS on Apple silicon
(`kajero-darwin-aarch64`), an uberjar for any platform with a JDK 25
(`kajero.jar`), and a `SHA256SUMS` file signed with cosign keyless
(`SHA256SUMS.bundle`); the two Linux binaries go into the container
image, each for its platform (see [Container image](#container-image)).
The macOS binary carries the ad-hoc code signature Apple silicon requires
to run it; it has no Developer ID signature and is not notarised. Check a download before
running it; on a Mac without `sha256sum`, compare the output of
`shasum -a 256 kajero-darwin-aarch64` with its line in `SHA256SUMS`:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.bundle \
  --certificate-identity-regexp '^https://github.com/metio/kajero/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

The first argument picks what runs, and every surface reads the same
environment as `clojure -M:web`, `-M:mcp` and `-M:run`:

```sh
kajero serve                  # the pages, and MCP on /mcp with KAJERO_MCP_TOKENS or KAJERO_MCP_TOKEN_FILE
kajero mcp                    # the MCP server over stdio
kajero search 'label:kind=gotcha'   # any command of the command line
java --enable-native-access=ALL-UNNAMED -jar kajero.jar serve
```

The binary needs no JVM. Signing a write and checking a `tik:` citation
still run `ssh-keygen` and `tik` from `PATH`, as on the JVM. It hands every
argument to kajero, an argument beginning with `-X`, `-XX:` or `-D`
included, and takes no runtime options; its heap is capped at 512 MB when
it is built, and it exits with code 3 when that heap runs out, so systemd
or launchd restarts it. The uberjar takes the JVM's options as usual.

On the TLS connections it opens, to GitHub, cited URLs, the OpenID provider
and S3, the binary offers the key exchange groups SecP384r1MLKEM1024,
X25519MLKEM768, x25519, secp384r1, secp256r1 and secp521r1 in this order, fixed
when it is built. The uberjar offers the JDK's own default unless the option
names the same list:

```sh
java --enable-native-access=ALL-UNNAMED \
  -Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1,secp256r1,secp521r1 \
  -jar kajero.jar serve
```

The two hybrid groups need JDK 25.0.5 or later; an older JDK drops their names
without a message and offers the classical ones only.

To build both locally, with the toolchain from breto and a static zlib
(`zlib1g-dev` on Debian and Ubuntu, `zlib-ng-compat-static` on Fedora):

```sh
eval "$(breto env)"
bb uber            # target/kajero.jar
bb build-native    # target/kajero.jar and target/kajero
bb smoke           # serve, MCP, the served skill, the command line and signatures, against a throwaway notebook
bb smoke java --enable-native-access=ALL-UNNAMED -jar target/kajero.jar
```

`dev/build-native.sh` reads extra native-image options from
`NATIVE_IMAGE_OPTS`, for example `-Ob` for a quicker build while developing,
or `--native-compiler-options=-L<dir>` for a `libz.a` outside the linker's
search path.

## Development

The toolchain comes from breto: `eval "$(breto env)"`, then `bb test` and
`bb lint`.

## Upgrading

### The first release with composite signatures

Nothing changes for a notebook without [composite signatures](#composite-signatures),
and its checkpoints and anchors keep their bytes. A `.sig` with bytes around
its SSHSIG reads as `bad-signature`; run `kajero store verify` with the new
version on a copy of the notebook and compare its `:signatures` with those
of the running one before moving a server. Upgrade every copy before the
first composite record is written.

### 2026.12.6

A server without `KAJERO_OIDC_ISSUER` on 127.0.0.1 behaves as before. Setting
it puts every page and EDN read behind a login and needs `KAJERO_ACTOR`,
`KAJERO_KEY`, `KAJERO_OIDC_CLIENT_ID`, `KAJERO_OIDC_USERS` and
`KAJERO_PUBLIC_URL` (see [Logins and network access](#logins-and-network-access));
scripts that read `.edn` paths then need MCP instead. `KAJERO_BIND` with an
address that is not loopback fails the start unless a login and TLS or
`KAJERO_TRUSTED_PROXIES` are configured.

Revisions are stored under their content hash (layout 2). Existing
notebooks keep working unchanged in layout 1, and every kajero of this
release reads both. Moving a notebook to layout 2 is a separate step that
only renames files (flat files) or rebuilds the revisions table without its
unique key (SQLite): every signature verifies afterwards, and the latest
checkpoint covers every record with the same Merkle root. Only a notebook of
layout 2 can receive `kajero sync` or hold a fork.

1. Upgrade every kajero that reads or writes the notebook - the server, the
   command line, stdio MCP - and stop them all. A kajero older than this
   release orders hash-named revision files by name and can write a second
   revision of the same number into a layout-2 notebook.
2. Back the notebook up: `cp -a notes notes.bak` (and its `.checkpoints`
   directory), or copy the database file.
3. `kajero store verify` (exits 1 on any problem; fix those first) and
   `kajero store migrate` (a dry run: how many revision files it renames).
4. `kajero store migrate --apply`. It refuses, writing nothing, when a record
   file's name does not fit it, and compares every record hash and
   signature before and after. Interrupted, the notebook still reads whole;
   run it again to finish. Running it on a migrated notebook changes
   nothing.
5. `kajero store verify` again: `:layout 2`, no problems, and the checkpoint
   `:covered` equal to `:records` with `:missing 0`. Start the server.

`kajero` with `KAJERO_DIR` or `KAJERO_DB` names the notebook as for any
other command; `KAJERO_ACTORS` and the checkpoint settings are needed by
`store verify` only.

`kajero store verify` with `KAJERO_CHECKPOINT_PUBKEY` set exits 1 when no
checkpoint vouches for the store: none valid under the pinned key, a newer
one that does not verify, a pinned key that turns checkpoints off, or a
checkpoint that covers none of the records (see
[Restoring a backup](#restoring-a-backup)). It used to report `:covered 0`
and exit 0. A script or timer that runs it on a notebook without
checkpoints should leave `KAJERO_CHECKPOINT_PUBKEY` unset there. The
command line pins the checkpoint key from `KAJERO_CHECKPOINT_PUBKEY` only
and ignores `KAJERO_CHECKPOINT_KEY`, which on its own used to turn its
checkpoints off with a warning. `kajero sync` to object storage uploads up to 8 records at
once (`KAJERO_S3_UPLOAD_PARALLELISM`); set it to 1 to upload one at a time
as before.

A signature is judged at its record's `:at`, so a signed record without one,
or with one that is no instant, reads as `bad-signature`. kajero writes a
time into every record; only a record another program made can lack it.
Records signed with an RSA or ECDSA key are judged by the host's `ssh-keygen`,
which must know the option `-Overify-time`; one that does not reads them all
as `bad-signature`.

`kajero serve` rate limits `/mcp` per actor and the pages as a whole by
default (see [Rate limits](#rate-limits)). A client over a budget gets 429 or
a `rate-limited` tool error where it used to be served. Raise a budget with
its variable, or set it to `off` to serve as before.

### 2026.11.30

The command line refuses arguments it used to ignore or read loosely. An
unknown option such as `--lable`, an option of another command, a
single-valued option given twice (it used to keep the last), a trailing option
without a value (it used to pass nil) and extra positional arguments now exit 1
with the command's usage line, and nothing is written. A value that starts
with `-`, such as `--body '- item'`, used to be taken as given and is now
refused; write it as `--body='- item'`. A positional such as a title that
starts with `-` is read as an option and refused; put it after `--`. `--since` must be a day `YYYY-MM-DD`
and `--min` a positive whole number. Scripts that call `kajero` with any of
these need the corrected arguments.

## License

[AGPL-3.0-or-later](LICENSES/AGPL-3.0-or-later.txt).

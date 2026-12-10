---
type: decision
status: proposed
date: 2026-12-06
title: An entry names an operator allow-listed re-check by id and parameters; a scheduler signed as its own actor runs it without a shell and records held or failed, and nothing for a run that could not finish
supersedes: null
---

# ADR 0008: Re-checks

## Decision

**An entry names a check the operator allow-listed, by its id and
parameter values, and a scheduler that is an actor of its own runs the
operator's program for it and records `held` or `failed` as an ordinary
observation.** Nothing an entry holds is ever run: the operator's file
defines every program, an entry chooses one and supplies values that
must pass the parameter's rule. This settles the open item ADR 0001 left
("an entry may later name the book that re-checks it").

1. **The entry names the check in its labels.** `recheck=<check id>`, and
   one label `recheck.<parameter>=<value>` per parameter. The check is
   part of the signed revision that names it, so the writer who claims
   something is the one who says how to re-check it, and a revision that
   changes the check starts without a result. Labels need no change to
   the record format; `label:recheck=<id>` finds every entry a check
   covers. A parameter label is a value for one entry, so a new one does
   not draw the "new label" warning; a write whose labels name a check
   that would not run warns why instead.

2. **The operator's configuration is the allow-list.** `KAJERO_RECHECKS`
   names an EDN file (closed malli schema, no reader tags, 256 KiB at
   most). It decides which programs the server runs, so it is trusted
   only as far as its owner: a regular file, no link, owned by the
   server's user, writable by nobody else, in a directory nobody else
   may write; anything else refuses the start. Without the file nothing
   is re-checked and the scheduler does not start. A server of several
   notebooks (ADR 0004) reads the file from each notebook's `:rechecks`
   key and runs one scheduler per notebook, checked against that
   notebook's actors file, so a check configured for one notebook never
   signs into another; the process environment may not set
   `KAJERO_RECHECKS` beside `KAJERO_NOTEBOOKS`.

3. **A check is an argv, never a shell line.** Its first element is a
   fixed absolute path (no `PATH` lookup). A parameter is a whole argv
   element, or a whole element behind a fixed prefix the operator wrote
   (`{:param "server" :prefix "@"}`), never interpolated into text. Each
   parameter has exactly one rule, `:re` (the whole value must match,
   `Matcher.matches`, so an unanchored pattern cannot pass a value that
   merely contains a match) or `:enum`, plus a length bound (256 by
   default, 4096 at most). Every value is refused when it is empty, holds
   a control character or starts with `-` (unless the parameter sets
   `:allow-dash?`), so a value cannot become an option. Undeclared
   parameters are refused, and the configuration is refused when an argv
   names an undeclared parameter or a declared one is never used. The
   program runs through `briko.process`: stdin closed, the check's own
   `:env` and nothing of the server's environment (a token in it cannot
   leak into a check), its `:dir` or a fresh owner-only temporary
   directory removed afterwards, a deadline (60 s by default, 10 min at
   most) after which the process tree is stopped, and bounded output.

4. **A gumshoe book is a check like any other.** It is referenced by its
   check id and runs only because the operator listed it, for example
   `:argv ["/usr/local/bin/bb" "run" "runbooks/detectives/dns.clj"
   "--output" "json"] :dir "/srv/casebook" :judge :gumshoe`. The
   `:gumshoe` judge reads the JSON report: `failed` when it holds a
   finding at `:fail-on` (`warning` by default) or worse, `held` when it
   holds none and every detective read what it needed, inconclusive
   otherwise, following ADR 0001 point 3: a detective that read nothing
   proves nothing. A truncated or unreadable report is inconclusive.

5. **Only a finished run is a verdict.** The `:exit` judge records `held`
   for an exit in `:held-exit` (`#{0}`) and `failed` for one in
   `:failed-exit` (`#{1}`). A timeout, a program that cannot be launched
   (a missing tool), a stopped run, a crash and any exit the check names
   neither way are inconclusive: they record nothing in the notebook, are
   logged, counted, and retried after `:retry-ms` (an hour). The
   configuration refuses 124, 126, 127 and anything from 128 on in either
   set, and an exit in both.

6. **The scheduler is its own actor.** The configuration names `:actor`
   and `:key`; the server refuses to start unless the notebook's actors
   file grants that key to that actor (the same challenge-signature check
   as a per-agent MCP token, ADR 0004 point 4 and F02) and unless the
   actor differs from `KAJERO_ACTOR` and `KAJERO_MCP_ACTOR`. Observations
   go through `kajero.core/observe!` signed with that key, so signing,
   evidence and secret rules apply as to anybody's. Before each run it
   takes one token of its actor's `:mcp-writes` budget from the server's
   own limiter and ends the tick when the budget is spent.

7. **What is due is derived from the notebook.** A candidate is the
   current revision of every entry that is not retired and names a check.
   It is due when the scheduler's actor has no observation on that
   revision whose signature verifies, or the latest is older than the
   check's `:interval-ms` (a day). An unsigned observation naming the
   scheduler's actor counts for nothing, so nobody can hold a re-check off
   by forging one. By default only a revision whose own signature verifies
   may start a run (`:require-signed?`), so a record nobody vouches for
   cannot. The memory of inconclusive runs is in process and bounded by
   what the notebook names. A tick runs at most `:max-per-tick` checks,
   most overdue first, one at a time.

8. **Evidence is a digest, never the output.** An observation carries
   `recheck:<id>@sha256:<digest of the check's definition>`,
   `output:sha256:<digest>` and one line with the exit, the time and the
   output sizes. The output digest is taken over the run's output record,
   the argv, exit and both captured streams as canonical EDN; with
   `:outputs` the record is kept owner-only under its digest, so
   `sha256sum` reproduces it. Output never enters the notebook, where a
   leaked credential could not be taken back.

9. **Agents see the checks, not the programs.** The read-only tool
   `kajero_rechecks` and `kajero recheck list` show each check's id,
   description, parameter rules, judge and interval, and whether this
   process runs them on a schedule. The argv, environment, working
   directory and key path stay with the operator.

## Context

kajero derives an entry's standing from observations, and a `stale`
entry asks for a fresh check that somebody has to make. F18 of the
product plan asks for checks that run without a person. The obvious
design, an entry naming a command, is remote code execution for anybody
who can write an entry: an agent, a person with a login, or a replica
whose records arrive by `kajero sync`. Every choice above follows from
never running anything an entry wrote, and from keeping the results
ordinary signed observations that readers already know how to weigh.

## Alternatives considered

- **A command line in the entry, run through a shell**: remote code
  execution for every writer. Rejected outright.
- **A program name in the entry, checked against an allow-list of
  programs**: the arguments would still be the writer's, and most tools
  have an option that runs something (`ssh -oProxyCommand`, `git -c`,
  `find -exec`). Checks are defined whole by the operator instead.
- **Arbitrary malli schemas for parameters**: more expressive, but a
  schema with `:fn` is code, and an anchored regex or an enum covers what
  a parameter of a reviewed check needs. A check that needs more takes a
  small wrapper script the operator reviews.
- **The re-check in the entry's data**: the data is the entry's own
  content, often a list, and a reserved key would collide with it. A
  separate `kind=recheck` entry linked to the claim was also considered:
  it lets anybody attach a check to anybody's claim, and the observation
  would rest on a revision its writer never saw. Labels keep the check in
  the claim's own signed revision.
- **Recording a timeout or a missing tool as `failed`**: it would dispute
  true entries whenever a network or a tool is down. Recording it as a
  third outcome would need a new observation kind every reader learns;
  inconclusive runs are logged and counted in the metrics instead.
- **Keeping the last run per entry on disk**: survives restarts, but is
  state outside the notebook to back up and secure. The notebook already
  holds the scheduler's signed observations, which say when a check last
  finished; only inconclusive runs are remembered in memory, and a
  restart at worst retries one early.
- **Running checks in parallel**: faster for many entries, but several
  deadlines at once multiply the load a misbehaving tool can cause. One at
  a time, bounded per tick.
- **The scheduler as a separate service**: cleaner process isolation, but
  another unit to deploy; `kajero recheck run` covers operators who prefer
  a systemd timer or cron, with the same code path.

## Consequences

- An operator turns re-checks on with three things: a key for a new
  actor in the actors file, the `KAJERO_RECHECKS` file listing reviewed
  checks, and, for checks needing logic beyond one argv, small scripts
  owned by the operator.
- A replica that receives entries by `kajero sync` runs only the checks
  its own operator configured; an entry naming an unknown check is
  skipped and logged once per revision.
- The scheduler's write budget is shared with nothing else, but it draws
  from the same limiter as the agents, so a burst of due checks cannot
  exceed what any agent may write.

## Open items

- A schedule per label or kind (all `kind=gotcha` entries of a system
  every week) instead of per check.
- A page or selector term showing the last inconclusive run of an entry,
  which today is in the log and the metrics only.
- Resolving `output:sha256:` evidence against the outputs directory, as
  ADR 0007 resolves other kinds.

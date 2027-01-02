#!/usr/bin/env python3
# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decide which jobs of the Verify workflow a pull request reaches.

Each changed path takes the jobs of the first rule whose pattern it matches.
A path no rule names runs every job, so a new kind of file is tested until a
rule says otherwise. The merge queue runs every job regardless. On the pull
request itself the aarch64 answer decides whether the macOS job runs, which it
also does when this script fails; the other jobs wait for the merge queue, and
the summary names them so the author knows which checks the change can break.

    dev/ci_changes.py --base REV --head REV   # compare two revisions
    dev/ci_changes.py PATH...                 # explain the given paths

It prints one `job=true|false` line per job, appends them to $GITHUB_OUTPUT
when that is set, and writes the rule of every path to $GITHUB_STEP_SUMMARY
when that is set.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

JOBS = (
    "clojure",
    "native",
    "aarch64",
)

EVERY_JOB = frozenset(JOBS)

# The jobs that build and smoke-test the container image, one per platform.
IMAGE_JOBS = frozenset({"native", "aarch64"})

# Verify has no job that reads every file; the Baseline workflow lints them.
ALWAYS: frozenset[str] = frozenset()

# First match wins. `*` crosses directories, and a pattern without `/` matches
# top-level paths only.
RULES: tuple[tuple[str, frozenset[str]], ...] = (
    # The toolchain, the dependencies, the build, the workflows and this
    # script decide what every job runs.
    (".github/*", EVERY_JOB),
    (".breto.edn", EVERY_JOB),
    ("breto.lock", EVERY_JOB),
    ("deps.edn", EVERY_JOB),
    ("bb.edn", EVERY_JOB),
    ("build.clj", EVERY_JOB),
    ("dev/ci_changes.py", EVERY_JOB),
    ("dev/ci_changes_test.py", EVERY_JOB),
    # The code, its resources and the skill it serves end up in the jar and
    # the binary, and the test suite reads the skill.
    ("src/*", EVERY_JOB),
    ("resources/*", EVERY_JOB),
    ("skills/*", EVERY_JOB),
    # The test suite and the configuration of the Clojure pipeline.
    ("test/*", frozenset({"clojure"})),
    ("tests.edn", frozenset({"clojure"})),
    (".clj-kondo/*", frozenset({"clojure"})),
    (".cljfmt.edn", frozenset({"clojure"})),
    (".splint.edn", frozenset({"clojure"})),
    # The native build, on amd64 Linux and on arm64 Linux and macOS, and
    # native_build_test, which reads the options it hands native-image. The
    # smoke test and the tik stores it reads belong to every job, since
    # smoke_test runs dev/smoke.clj against a stub.
    ("dev/build-native.sh", EVERY_JOB),
    ("dev/check-darwin-binary.sh", frozenset({"aarch64"})),
    # The container image around the native binary, built and smoke-tested
    # for linux/amd64 by the native job and for linux/arm64 by the aarch64
    # job.
    ("Containerfile", IMAGE_JOBS),
    (".dockerignore", IMAGE_JOBS),
    ("container/*", IMAGE_JOBS),
    ("dev/image-smoke.sh", IMAGE_JOBS),
    ("dev/image-stage.sh", IMAGE_JOBS),
    # Examples for operators, which nothing builds.
    ("contrib/*", frozenset()),
    ("dev/smoke.clj", EVERY_JOB),
    ("dev/smoke-tik/*", EVERY_JOB),
    # Prose, licences and lint configuration, which only the Baseline
    # workflow reads.
    ("docs/*", frozenset()),
    ("*.md", frozenset()),
    ("LICENSES/*", frozenset()),
    ("LICENSE", frozenset()),
    ("REUSE.toml", frozenset()),
    ("CITATION.cff", frozenset()),
    ("renovate.json5", frozenset()),
    (".typos.toml", frozenset()),
    (".gitignore", frozenset()),
    (".gitattributes", frozenset()),
    (".editorconfig", frozenset()),
    (".mailmap", frozenset()),
    (".markdownlint.yaml", frozenset()),
    (".yamllint.yaml", frozenset()),
)


def matches(path: str, pattern: str) -> bool:
    if "/" not in pattern and "/" in path:
        return False
    return fnmatch.fnmatchcase(path, pattern)


def classify(path: str) -> tuple[str | None, frozenset[str]]:
    """The pattern that decides a path, and the jobs it runs."""
    for pattern, jobs in RULES:
        if matches(path, pattern):
            return pattern, jobs | ALWAYS
    return None, EVERY_JOB


def jobs_for(paths: list[str]) -> tuple[dict[str, bool], list[tuple[str, str | None, frozenset[str]]]]:
    run = {job: job in ALWAYS for job in JOBS}
    reasons = []
    for path in paths:
        pattern, jobs = classify(path)
        reasons.append((path, pattern, jobs))
        for job in jobs:
            run[job] = True
    return run, reasons


def changed_paths(base: str, head: str) -> list[str]:
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", base, head],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [line for line in out.splitlines() if line]


def _append(variable: str, text: str) -> None:
    target = os.environ.get(variable)
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(text)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="revision the change is compared against")
    parser.add_argument("--head", help="revision of the change")
    parser.add_argument("paths", nargs="*", help="changed paths")
    args = parser.parse_args(argv)
    if args.base or args.head:
        if not (args.base and args.head) or args.paths:
            parser.error("--base and --head go together, without paths")
        paths = changed_paths(args.base, args.head)
    else:
        paths = args.paths

    run, reasons = jobs_for(paths)
    lines = "".join(f"{job}={'true' if run[job] else 'false'}\n" for job in JOBS)
    sys.stdout.write(lines)
    _append("GITHUB_OUTPUT", lines)

    summary = [
        "## Jobs this pull request reaches",
        "",
        "The merge queue runs every job; "
        "the pull request itself runs only the macOS build, for aarch64.",
        "",
    ]
    summary += [f"- {job}: {'reached' if run[job] else 'not reached'}" for job in JOBS]
    if reasons:
        summary += ["", "| Path | Rule | Jobs |", "| --- | --- | --- |"]
        summary += [
            f"| `{path}` | {f'`{pattern}`' if pattern else 'no rule: every job'} | {', '.join(sorted(jobs))} |"
            for path, pattern, jobs in reasons
        ]
    _append("GITHUB_STEP_SUMMARY", "\n".join(summary) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

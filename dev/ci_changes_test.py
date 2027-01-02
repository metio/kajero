#!/usr/bin/env python3
# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests of dev/ci_changes.py: python3 dev/ci_changes_test.py"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# The import leaves no __pycache__ beside the script.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ci_changes  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "verify.yml"


def running(paths: list[str]) -> set[str]:
    run, _ = ci_changes.jobs_for(paths)
    return {job for job, on in run.items() if on}


class Rules(unittest.TestCase):
    def test_prose_runs_no_job(self):
        self.assertEqual(running(["docs/decisions/0001-gumshoe-findings-as-data.md", "README.md"]), set())

    def test_code_runs_every_job(self):
        for path in ("src/kajero/core.clj", "resources/META-INF/x.json", "skills/kajero/SKILL.md"):
            self.assertEqual(running([path]), set(ci_changes.JOBS), path)

    def test_tests_run_clojure_alone(self):
        self.assertEqual(running(["test/kajero/core_test.clj", "tests.edn"]), {"clojure"})

    def test_native_build_runs_every_job(self):
        self.assertEqual(running(["dev/build-native.sh"]), set(ci_changes.JOBS))

    def test_darwin_binary_check_runs_aarch64_alone(self):
        self.assertEqual(running(["dev/check-darwin-binary.sh"]), {"aarch64"})

    def test_container_image_runs_both_image_jobs(self):
        for path in ("Containerfile", ".dockerignore", "container/collect.sh",
                     "dev/image-smoke.sh", "dev/image-stage.sh"):
            self.assertEqual(running([path]), {"native", "aarch64"}, path)

    def test_operator_examples_run_no_job(self):
        self.assertEqual(running(["contrib/systemd/kajero.service"]), set())

    def test_smoke_runs_every_job(self):
        self.assertEqual(running(["dev/smoke-tik/file/actors"]), set(ci_changes.JOBS))

    def test_unknown_path_runs_every_job(self):
        self.assertEqual(running(["something-new/file.txt"]), set(ci_changes.JOBS))
        self.assertEqual(running(["x"]), set(ci_changes.JOBS))

    def test_toolchain_and_workflows_run_every_job(self):
        for path in (".breto.edn", "deps.edn", "bb.edn", "build.clj",
                     ".github/workflows/verify.yml", "dev/ci_changes.py"):
            self.assertEqual(running([path]), set(ci_changes.JOBS), path)

    def test_top_level_patterns_do_not_match_nested_paths(self):
        # `*.md` names top-level prose; the skill's Markdown is served code.
        self.assertEqual(running(["skills/kajero/references/x.md"]), set(ci_changes.JOBS))

    def test_no_paths_runs_no_job(self):
        self.assertEqual(running([]), set())

    def test_every_rule_names_known_jobs(self):
        for pattern, jobs in ci_changes.RULES:
            self.assertLessEqual(jobs, set(ci_changes.JOBS), pattern)

    def test_every_rule_can_match(self):
        # A rule shadowed by an earlier one would never decide a path.
        for index, (pattern, _) in enumerate(ci_changes.RULES):
            sample = pattern.replace("*", "x/y")
            if "/" not in pattern:
                sample = pattern.replace("*", "x")
            first = next(p for p, _ in ci_changes.RULES if ci_changes.matches(sample, p))
            self.assertEqual(first, pattern, f"rule {index} {pattern} is shadowed by {first}")


class Workflow(unittest.TestCase):
    def job_condition(self, job: str) -> str:
        text = WORKFLOW.read_text(encoding="utf-8")
        found = re.search(rf"\n  {re.escape(job)}:\n(?:    .*\n)*?    if: (.*)\n", text)
        self.assertIsNotNone(found, job)
        return found.group(1)

    def test_jobs_verify_needs_run_in_the_merge_group_only(self):
        for job in ci_changes.JOBS:
            self.assertEqual(self.job_condition(job), "github.event_name == 'merge_group'", job)

    def test_macos_runs_when_the_change_reaches_aarch64(self):
        self.assertEqual(self.job_condition("aarch64-macos"), "needs.changes.outputs.aarch64 == 'true'")
        self.assertIn(
            "aarch64: ${{ steps.detect.outcome == 'success' && steps.detect.outputs.aarch64 || 'true' }}",
            WORKFLOW.read_text(encoding="utf-8"),
        )

    def test_verify_waits_for_changes(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        needs = re.search(r"\n  verify:\n(?:    .*\n)*?    needs: \[([^\]]*)\]", text)
        self.assertIsNotNone(needs)
        listed = {n.strip() for n in needs.group(1).split(",")}
        self.assertEqual(listed, set(ci_changes.JOBS) | {"changes"})


class Cli(unittest.TestCase):
    def test_writes_outputs_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            output, summary = Path(tmp, "output"), Path(tmp, "summary")
            env = dict(os.environ, GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary))
            subprocess.run(
                [sys.executable, str(ROOT / "dev" / "ci_changes.py"), "docs/x.md", "test/a.clj"],
                check=True, env=env, capture_output=True,
            )
            lines = output.read_text().splitlines()
            self.assertEqual(len(lines), len(ci_changes.JOBS))
            self.assertIn("clojure=true", lines)
            self.assertIn("native=false", lines)
            self.assertIn("`test/*`", summary.read_text())

    def test_compares_two_revisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            git = ["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
            subprocess.run(["git", "init", "-q", tmp], check=True)
            Path(tmp, "README.md").write_text("a\n")
            subprocess.run(git + ["add", "."], check=True)
            subprocess.run(git + ["commit", "-qm", "a"], check=True)
            Path(tmp, "test").mkdir()
            Path(tmp, "test", "a.clj").write_text("b\n")
            subprocess.run(git + ["add", "."], check=True)
            subprocess.run(git + ["commit", "-qm", "b"], check=True)
            ci_changes.ROOT = Path(tmp)
            try:
                self.assertEqual(ci_changes.changed_paths("HEAD^1", "HEAD"), ["test/a.clj"])
            finally:
                ci_changes.ROOT = ROOT


if __name__ == "__main__":
    unittest.main()

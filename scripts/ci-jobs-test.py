#!/usr/bin/env python3
"""ci.yml's jobs: every test script under scripts/ is named in it or in the stated exceptions, the linters (scripts/lint.sh
only) and the suites run in two jobs, and CI Gate waits for every other job."""
import re
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

TEXT = (ROOT / ".github/workflows/ci.yml").read_text()
JOBS = yaml.safe_load(TEXT)["jobs"]
# A test script ci.yml does not name, and what runs it instead. A name leaves this when ci.yml names it.
NOT_IN_CI = {"owner-strings-test.py": "scripts/check-instance.sh, on an instance that carries owner-strings.txt"}
TEST = re.compile(r"scripts/([A-Za-z0-9_-]+-test\.[a-z]+)")


def runs(job):
    return "\n".join(s.get("run", "") for s in JOBS[job]["steps"])


class Suites(unittest.TestCase):
    def test_every_test_script_is_named_in_ci_or_excepted(self):
        scripts = {p.name for p in ROOT.glob("scripts/*-test.*")}
        named = {name for job in JOBS for name in TEST.findall(runs(job))}
        self.assertEqual(named - scripts, set(), "ci.yml names a test script that does not exist")
        self.assertEqual(scripts - named, set(NOT_IN_CI))
        for name, runner in NOT_IN_CI.items():
            with self.subTest(name=name):
                self.assertIn(name, (ROOT / runner.split(",")[0]).read_text())

    def test_lint_runs_no_suite_and_unit_runs_them_without_bytecode(self):
        self.assertEqual(TEST.findall(runs("lint")), [])
        self.assertEqual(runs("lint").split(), ["pip", "install", "-r", "requirements.txt", "scripts/install-collections.sh", "scripts/lint.sh"])
        self.assertTrue(TEST.findall(runs("unit")))
        self.assertEqual(JOBS["unit"]["env"]["PYTHONDONTWRITEBYTECODE"], "1")
        for job in ("lint", "unit"):
            self.assertNotIn("needs", JOBS[job], job)


class Gate(unittest.TestCase):
    def test_the_gate_waits_for_every_other_job_and_fails_with_any(self):
        gate = JOBS["ci-gate"]
        self.assertEqual((gate["name"], gate["if"]), ("CI Gate", "always()"))
        self.assertEqual(sorted(gate["needs"]), sorted(set(JOBS) - {"ci-gate"}))
        echo, fail = gate["steps"]
        for job in gate["needs"]:
            with self.subTest(job=job):
                self.assertIn(f"${{{{ needs.{job}.result }}}}", echo["run"])
        self.assertEqual(fail["if"], "contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled')")
        self.assertIn("exit 1", fail["run"])


if __name__ == "__main__":
    unittest.main()

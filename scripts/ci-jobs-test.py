#!/usr/bin/env python3
"""ci.yml's jobs: every test script under scripts/ is named in it or in the stated exceptions, the linters (scripts/lint.sh
only) and the suites run in two jobs, each Docker suite in its own, Caddy is built in one job and loaded by those that
run it, every job but verdict and CI Gate runs only when verdict says so, and CI Gate waits for every other job, takes a
skipped one as passed only then, and records the tree of a run that ran."""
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
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
RAN = "needs.verdict.outputs.run == 'true'"


def runs(job):
    return "\n".join(s.get("run", "") for s in JOBS[job].get("steps", []))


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
        self.assertEqual(runs("lint").split(), ["pip", "install", "--require-hashes", "-r", "requirements-dev.txt", "scripts/install-collections.sh", "scripts/lint.sh"])
        self.assertTrue(TEST.findall(runs("unit")))
        self.assertEqual(JOBS["unit"]["env"]["PYTHONDONTWRITEBYTECODE"], "1")
        for job in ("lint", "unit"):
            self.assertEqual(JOBS[job]["needs"], "verdict", job)


class Docker(unittest.TestCase):
    def test_each_docker_suite_runs_in_its_own_job(self):
        for job, suites in (("sso-stack", ["sso-stack-test.py"]), ("beszel-oidc", ["beszel-oidc-test.py"]),
                            ("tenant-stack", ["tenant-stack-test.py"]), ("check-mode", ["check-mode-test.py", "plan-report-test.py"])):
            with self.subTest(job=job):
                self.assertEqual(TEST.findall(runs(job)), suites)

    def test_one_job_builds_caddy_and_the_jobs_that_run_it_load_that_image(self):
        self.assertEqual([j for j in JOBS if "docker build" in runs(j)], ["caddy-image"])
        self.assertEqual(JOBS["caddy-image"]["needs"], "verdict")
        (upload,) = [s for s in JOBS["caddy-image"]["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
        self.assertEqual((upload["with"]["name"], upload["with"]["path"], upload["with"]["if-no-files-found"]),
                         ("edge-caddy", "${{ runner.temp }}/edge-caddy.tar", "error"))
        self.assertIn('docker save -o "$RUNNER_TEMP/edge-caddy.tar" ', runs("caddy-image"))
        self.assertEqual(sorted(j for j in JOBS if "docker load" in runs(j)), ["caddy", "tenant-stack"])
        for job in ("caddy", "tenant-stack"):
            with self.subTest(job=job):
                self.assertEqual(JOBS[job]["needs"], ["verdict", "caddy-image"])
                steps = JOBS[job]["steps"]
                (download,) = [s for s in steps if str(s.get("uses", "")).startswith("actions/download-artifact@")]
                self.assertEqual(download["with"], {"name": "edge-caddy", "path": "${{ runner.temp }}"})
                (load,) = [s for s in steps if "docker load" in s.get("run", "")]
                self.assertEqual(load["run"], 'docker load -i "$RUNNER_TEMP/edge-caddy.tar"')
                self.assertEqual(steps.index(load), steps.index(download) + 1)
                first_use = next(i for i, s in enumerate(steps) if "edge-caddy:ci" in s.get("run", "") or "-test.py" in s.get("run", ""))
                self.assertLess(steps.index(load), first_use)

    def test_the_core_start_test_is_told_the_image_is_loaded(self):
        (step,) = [s for s in JOBS["tenant-stack"]["steps"] if "tenant-stack-test.py" in s.get("run", "")]
        self.assertEqual(step["env"], {"TENANT_STACK_TEST_REQUIRE_DOCKER": "1", "TENANT_STACK_TEST_CADDY_LOADED": "1"})
        tagged = [t["name"] for t in yaml.safe_load((ROOT / "roles/stack/tasks/main.yml").read_text()) if "caddy_build" in t.get("tags", [])]
        self.assertEqual(tagged, ["Build the Caddy image (needed to validate the Caddyfile)"])


class Verdict(unittest.TestCase):
    def test_verdict_waits_for_nothing_and_reads_only(self):
        verdict = JOBS["verdict"]
        self.assertFalse({"needs", "if"} & set(verdict))
        self.assertEqual(verdict["permissions"], {"actions": "read", "contents": "read", "pull-requests": "read"})
        self.assertEqual(verdict["outputs"], {"tree": "${{ steps.verdict.outputs.tree }}", "run": "${{ steps.verdict.outputs.run }}"})
        checkout, step = verdict["steps"]
        self.assertEqual(checkout, {"uses": CHECKOUT, "with": {"fetch-depth": 2, "persist-credentials": False}})  # a merge commit and its base
        self.assertEqual(step["id"], "verdict")

    def test_every_other_job_runs_only_when_verdict_says_so(self):
        """A job with no such condition would run on a tree verdict skipped, and one that needs no verdict cannot read it."""
        for name, job in JOBS.items():
            if name not in ("verdict", "ci-gate"):
                with self.subTest(job=name):
                    self.assertEqual(job["if"], RAN)
                    self.assertIn("verdict", [job["needs"]] if isinstance(job["needs"], str) else job["needs"])


class Gate(unittest.TestCase):
    def test_the_gate_waits_for_every_other_job_and_fails_with_any(self):
        gate = JOBS["ci-gate"]
        self.assertEqual((gate["name"], gate["if"]), ("CI Gate", "always()"))
        self.assertEqual(sorted(gate["needs"]), sorted(set(JOBS) - {"ci-gate"}))
        checkout, echo, decide = gate["steps"][:3]
        self.assertEqual(checkout, {"uses": CHECKOUT, "with": {"persist-credentials": False}})
        for job in gate["needs"]:
            with self.subTest(job=job):
                self.assertIn(f"${{{{ needs.{job}.result }}}}", echo["run"])
        self.assertEqual(decide["env"], {"RUN": "${{ needs.verdict.outputs.run }}", "RESULTS": "${{ join(needs.*.result, ' ') }}"})
        self.assertEqual([line for line in decide["run"].splitlines() if not line.startswith("#")], ['scripts/ci-verdict.sh gate "$RUN" $RESULTS'])
        for step in (echo, decide):  # neither is skipped, whatever came before
            self.assertNotIn("if", step)

    def test_only_a_run_that_ran_records_its_tree_and_only_the_tree_it_checked_out(self):
        """A skipped run passed nothing itself: its tree's record would let a later push skip on a run that never ran."""
        name, upload = JOBS["ci-gate"]["steps"][3:]
        self.assertEqual((name["if"], upload["if"]), (RAN, RAN))
        self.assertEqual(name["env"], {"TREE": "${{ needs.verdict.outputs.tree }}"})
        self.assertEqual(name["run"].splitlines(), ['test "$TREE" = "$(git rev-parse \'HEAD^{tree}\')"',
                                                    'echo "name=$(scripts/ci-verdict.sh name "$TREE")" >> "$GITHUB_OUTPUT"',
                                                    'echo "$TREE" > "$RUNNER_TEMP/tree"'])
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
        self.assertEqual(upload["with"], {"name": "${{ steps.name.outputs.name }}", "path": "${{ runner.temp }}/tree", "retention-days": 30,
                                          "overwrite": True, "if-no-files-found": "error"})
        uploads = [(j, s["with"]["name"]) for j in JOBS for s in JOBS[j].get("steps", []) if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
        self.assertEqual(uploads, [("caddy-image", "edge-caddy"), ("ci-gate", "${{ steps.name.outputs.name }}")])


if __name__ == "__main__":
    unittest.main()

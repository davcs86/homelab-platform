#!/usr/bin/env python3
"""Checks scripts/release-guard.sh against a fake gh: which commit a release may tag, and every refusal. The fake applies
each call's --jq with the real jq, so the script's expressions are exercised too."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import caller_path, child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

SHA = "a" * 40
FAKE_GH = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(a) + "\n")
path = a[1]
jq = a[a.index("--jq") + 1]
if "/git/matching-refs/tags/v" in path:
    if os.environ.get("FAKE_TAGS_FAIL"):
        sys.stderr.write("gh: HTTP 502\n"); sys.exit(1)
    doc = [{"ref": "refs/tags/" + t} for t in os.environ["FAKE_TAGS"].split()]
elif path.endswith("/commits/main"):
    doc = {"sha": os.environ["FAKE_SHA"]}
elif "/check-runs?check_name=CI%20Gate" in path:
    answers = json.loads(os.environ["FAKE_GATES"])
    n = sum(1 for line in open(os.environ["FAKE_LOG"]) if "/check-runs?" in line)
    doc = {"check_runs": answers[min(n, len(answers)) - 1]}
else:
    sys.exit(f"fake gh: unexpected call {a}")
sys.exit(subprocess.run(["jq", "-r", jq], input=json.dumps(doc), text=True).returncode)
"""


def run_(name, status, conclusion, started):
    return {"name": name, "status": status, "conclusion": conclusion, "started_at": started}


GREEN = [run_("CI Gate", "completed", "success", "2026-01-01T00:00:00Z")]
RUNNING = [run_("CI Gate", "in_progress", None, "2026-01-01T00:00:00Z")]


class Guard(unittest.TestCase):
    def guard(self, version="0.6.0", ref="refs/heads/main", tags="v0.4.1 v0.5.0 go/v9.9.9 v0.10", gates=(GREEN,), wait="60", **extra):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "gh").write_text(FAKE_GH)
        (d / "gh").chmod(0o755)
        self.log = d / "log"
        self.log.write_text("")
        env = child_env({"PATH": f"{d}:{caller_path()}", "GH_TOKEN": "t", "GITHUB_REPOSITORY": "o/platform", "GITHUB_REF": ref,
                         "VERSION": version, "FAKE_LOG": str(self.log), "FAKE_TAGS": tags, "FAKE_SHA": SHA,
                         "FAKE_GATES": json.dumps(list(gates)), "RELEASE_GUARD_WAIT_SECONDS": wait, "RELEASE_GUARD_POLL_SECONDS": "0",
                         **extra})
        r = subprocess.run(["bash", str(ROOT / "scripts/release-guard.sh")], env=env, capture_output=True, text=True, check=False)
        return r.returncode, (r.stdout if r.returncode == 0 else r.stderr).strip()

    def calls(self):
        return [json.loads(line)[1] for line in self.log.read_text().splitlines()]

    def test_a_new_higher_version_on_a_green_head_prints_the_commit(self):
        self.assertEqual(self.guard(), (0, SHA))

    def test_the_first_release_of_a_repository_passes(self):
        self.assertEqual(self.guard(version="0.1.0", tags=""), (0, SHA))

    def test_only_main_releases_and_nothing_is_asked_first(self):
        code, out = self.guard(ref="refs/heads/fix/x")
        self.assertEqual((code, self.calls()), (1, []))
        self.assertIn("runs from main, not 'refs/heads/fix/x'", out)

    def test_a_version_that_is_not_x_y_z_is_refused(self):
        for version in ("v0.6.0", "0.6", "0.6.0-rc1", "", "0.6.0; id"):
            with self.subTest(version=version):
                code, out = self.guard(version=version)
                self.assertEqual((code, self.calls()), (1, []))
                self.assertIn("the version is X.Y.Z", out)

    def test_an_existing_or_lower_version_is_refused(self):
        for version, said in (("0.5.0", "v0.5.0 already exists"), ("0.4.1", "v0.4.1 already exists"),
                              ("0.4.9", "v0.4.9 is not above the newest tag, v0.5.0"), ("0.1.0", "is not above the newest tag, v0.5.0")):
            with self.subTest(version=version):
                code, out = self.guard(version=version)
                self.assertEqual(code, 1)
                self.assertIn(said, out)

    def test_versions_compare_as_numbers(self):
        self.assertEqual(self.guard(version="0.10.0", tags="v0.9.0 v0.2.0"), (0, SHA))
        self.assertEqual(self.guard(version="0.9.1", tags="v0.10.0")[0], 1)

    def test_tags_that_cannot_be_listed_refuse_rather_than_pass(self):
        code, out = self.guard(FAKE_TAGS_FAIL="1")
        self.assertEqual(code, 1)
        self.assertIn("could not list the tags", out)

    def test_a_red_cancelled_or_missing_gate_is_refused(self):
        red = [run_("CI Gate", "completed", "failure", "2026-01-01T00:00:00Z")]
        cancelled = [run_("CI Gate", "completed", "cancelled", "2026-01-01T00:00:00Z")]
        for gates, said in ((red, "CI Gate is failure"), (cancelled, "CI Gate is cancelled")):
            with self.subTest(said=said):
                code, out = self.guard(gates=(gates,))
                self.assertEqual(code, 1)
                self.assertIn(f"{said} on {SHA}", out)
        code, out = self.guard(gates=([],), wait="0")
        self.assertEqual(code, 1)
        self.assertIn("CI Gate did not finish", out)

    def test_the_newest_gate_run_decides(self):
        old_red = run_("CI Gate", "completed", "failure", "2026-01-01T00:00:00Z")
        new_green = run_("CI Gate", "completed", "success", "2026-01-01T02:00:00Z")
        self.assertEqual(self.guard(gates=([new_green, old_red],)), (0, SHA))
        old_green = run_("CI Gate", "completed", "success", "2026-01-01T00:00:00Z")
        new_red = run_("CI Gate", "completed", "failure", "2026-01-01T02:00:00Z")
        self.assertEqual(self.guard(gates=([old_green, new_red],))[0], 1)

    def test_a_running_gate_is_waited_for_then_decides(self):
        self.assertEqual(self.guard(gates=(RUNNING, RUNNING, GREEN)), (0, SHA))
        self.assertEqual(len([c for c in self.calls() if "/check-runs?" in c]), 3)
        red = [run_("CI Gate", "completed", "failure", "2026-01-01T00:00:00Z")]
        self.assertEqual(self.guard(gates=(RUNNING, red))[0], 1)

    def test_a_gate_that_never_finishes_is_refused_after_the_wait(self):
        code, out = self.guard(gates=(RUNNING,), wait="3")
        self.assertEqual(code, 1)
        self.assertIn("did not finish", out)

    def test_another_check_named_differently_is_not_the_gate(self):
        code, _ = self.guard(gates=([run_("lint", "completed", "success", "2026-01-01T00:00:00Z")],), wait="0")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()

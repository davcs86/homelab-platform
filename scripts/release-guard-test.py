#!/usr/bin/env python3
"""Checks scripts/release-guard.sh against a fake gh: which commit and version a release may tag, and every refusal. The
fake applies each call's --jq with the real jq, so the script's expressions are exercised too. Then
scripts/release-notes.sh (operator actions above the generated notes), scripts/release-dispatch.sh (what it asks of the
instance, and when it asks nothing) and release.yml's wiring."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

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


def ok(version):
    return 0, f"sha={SHA}\nversion={version}"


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

    def test_a_new_higher_version_on_a_green_head_prints_the_commit_and_the_version(self):
        self.assertEqual(self.guard(), ok("0.6.0"))

    def test_the_first_release_of_a_repository_passes(self):
        self.assertEqual(self.guard(version="0.1.0", tags=""), ok("0.1.0"))

    def test_without_a_version_the_newest_tag_is_raised_by_the_bump(self):
        for bump, tags, want in (("patch", "v0.4.1 v0.5.0 go/v9.9.9 v0.10", "0.5.1"), ("minor", "v0.4.1 v0.5.3", "0.6.0"),
                                 ("patch", "v0.9.9 v0.10.9 v0.2.0", "0.10.10"), ("minor", "v1.9.4 v0.30.0", "1.10.0"),
                                 ("patch", "v0.08.09", "0.8.10")):
            with self.subTest(bump=bump, tags=tags):
                self.assertEqual(self.guard(version="", tags=tags, BUMP=bump), ok(want))

    def test_a_typed_version_overrides_the_bump(self):
        self.assertEqual(self.guard(version="0.9.0", BUMP="patch"), ok("0.9.0"))
        code, out = self.guard(version="0.4.9", BUMP="minor")
        self.assertEqual(code, 1)
        self.assertIn("v0.4.9 is not above the newest tag, v0.5.0", out)

    def test_a_bump_that_is_not_patch_or_minor_is_refused_and_nothing_is_asked_first(self):
        for bump in ("major", "", "patch; id", "Patch", "patch\n"):
            with self.subTest(bump=bump):
                code, out = self.guard(version="", BUMP=bump)
                self.assertEqual((code, self.calls()), (1, []))
                self.assertIn("without one, bump is patch or minor", out)

    def test_a_bump_with_no_tag_to_raise_is_refused(self):
        code, out = self.guard(version="", tags="go/v9.9.9 v0.10", BUMP="patch")
        self.assertEqual(code, 1)
        self.assertIn("no vX.Y.Z tag to raise", out)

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
        self.assertEqual(self.guard(version="0.10.0", tags="v0.9.0 v0.2.0"), ok("0.10.0"))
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
        self.assertEqual(self.guard(gates=([new_green, old_red],)), ok("0.6.0"))
        old_green = run_("CI Gate", "completed", "success", "2026-01-01T00:00:00Z")
        new_red = run_("CI Gate", "completed", "failure", "2026-01-01T02:00:00Z")
        self.assertEqual(self.guard(gates=([old_green, new_red],))[0], 1)

    def test_a_running_gate_is_waited_for_then_decides(self):
        self.assertEqual(self.guard(gates=(RUNNING, RUNNING, GREEN)), ok("0.6.0"))
        self.assertEqual(len([c for c in self.calls() if "/check-runs?" in c]), 3)
        self.assertEqual(self.guard(version="", BUMP="minor", gates=(RUNNING, GREEN)), ok("0.6.0"))
        red = [run_("CI Gate", "completed", "failure", "2026-01-01T00:00:00Z")]
        self.assertEqual(self.guard(gates=(RUNNING, red))[0], 1)

    def test_a_gate_that_never_finishes_is_refused_after_the_wait(self):
        code, out = self.guard(gates=(RUNNING,), wait="3")
        self.assertEqual(code, 1)
        self.assertIn("did not finish", out)

    def test_another_check_named_differently_is_not_the_gate(self):
        code, _ = self.guard(gates=([run_("lint", "completed", "success", "2026-01-01T00:00:00Z")],), wait="0")
        self.assertEqual(code, 1)


FAKE_NOTES_GH = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(a) + "\n")
if os.environ.get("FAKE_FAIL") and os.environ["FAKE_FAIL"] in " ".join(a):
    sys.stderr.write("gh: HTTP 502\n"); sys.exit(1)
if a[:4] == ["api", "-X", "POST", "repos/o/platform/releases/generate-notes"]:
    sys.exit(subprocess.run(["jq", "-r", a[a.index("--jq") + 1]], input=json.dumps({"name": "n", "body": os.environ["FAKE_NOTES"]}), text=True).returncode)
elif a[0] == "api" and a[1].startswith("repos/o/platform/pulls/") and len(a) == 2:
    print(json.dumps(json.loads(os.environ["FAKE_PRS"])[a[1].rsplit("/", 1)[1]]))
else:
    sys.exit(f"fake gh: unexpected call {a}")
"""
URL = "https://github.com/o/platform/pull"
GENERATED = (f"## What's Changed\n* One by @a in {URL}/7\n* Two by @b in {URL}/12\n* Other repo by @c in https://github.com/o/other/pull/3\n\n"
             f"## New Contributors\n* @b made their first contribution in {URL}/12\n\n**Full Changelog**: https://github.com/o/platform/compare/v0.5.0...v0.6.0")


class Notes(unittest.TestCase):
    def notes(self, prs, generated=GENERATED, version="0.6.0", sha=SHA, **extra):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "gh").write_text(FAKE_NOTES_GH)
        (d / "gh").chmod(0o755)
        self.log = d / "log"
        self.log.write_text("")
        env = child_env({"PATH": f"{d}:{caller_path()}", "GH_TOKEN": "t", "GITHUB_REPOSITORY": "o/platform", "VERSION": version, "SHA": sha,
                         "FAKE_LOG": str(self.log), "FAKE_NOTES": generated, "FAKE_PRS": json.dumps(prs), **extra})
        r = subprocess.run(["bash", str(ROOT / "scripts/release-notes.sh")], env=env, capture_output=True, text=True, check=False)
        return r.returncode, (r.stdout if r.returncode == 0 else r.stderr)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_one_flagged_pull_request_puts_its_section_above_the_generated_notes(self):
        flagged = "Why.\r\n\r\n## Operator actions\r\n\r\nRun `init-secrets` with `fill_missing` before the deploy.\r\n\r\n## Testing\r\n\r\nran it\r\n"
        code, out = self.notes({"7": {"title": "One", "body": flagged}, "12": {"title": "Two", "body": "No section here."}})
        self.assertEqual(code, 0, out)
        self.assertEqual(out, "## Operator actions\n\n### One (#7)\n\nRun `init-secrets` with `fill_missing` before the deploy.\n\n" + GENERATED + "\n")
        self.assertEqual(self.calls(), [
            ["api", "-X", "POST", "repos/o/platform/releases/generate-notes", "-f", "tag_name=v0.6.0", "-f", f"target_commitish={SHA}", "--jq", ".body"],
            ["api", "repos/o/platform/pulls/7"], ["api", "repos/o/platform/pulls/12"]])

    def test_every_flagged_pull_request_is_listed_in_number_order(self):
        code, out = self.notes({"7": {"title": "One", "body": "## Operator actions\nfirst"}, "12": {"title": "Two", "body": "x\n## Operator actions \n\nsecond\n"}})
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith("## Operator actions\n\n### One (#7)\n\nfirst\n\n### Two (#12)\n\nsecond\n\n## What's Changed\n"), out)

    def test_the_section_ends_at_the_next_heading_of_its_level_but_not_inside_a_fence(self):
        body = "## Operator actions\n\n### On the edge\n\n```sh\n# a comment, not a heading\n## neither\nrun this\n```\n\nlast line\n# Next\nnot this\n"
        code, out = self.notes({"7": {"title": "One", "body": body}, "12": {"title": "Two", "body": None}})
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith("## Operator actions\n\n### One (#7)\n\n### On the edge\n\n```sh\n# a comment, not a heading\n## neither\nrun this\n```\n\n"
                                       "last line\n\n## What's Changed\n"), out)
        self.assertNotIn("not this", out)

    def test_no_section_an_empty_one_or_none_leaves_the_generated_notes_alone(self):
        for body in ("Just text.", "## Operator actions\n\n## Testing\nx", "## Operator actions\n\nNone.\n", "## Operator actions\nn/a",
                     "### Operator actions\ndeeper heading\n", "```\n## Operator actions\nin a fence\n```\n", None):
            with self.subTest(body=body):
                code, out = self.notes({"7": {"title": "One", "body": body}, "12": {"title": "Two", "body": ""}})
                self.assertEqual((code, out), (0, GENERATED + "\n"))

    def test_a_section_that_mentions_none_among_other_lines_is_kept(self):
        code, out = self.notes({"7": {"title": "One", "body": "## Operator actions\n\nNone\nfor the edge; the home side: rerun db-host\n"}, "12": {"title": "Two", "body": ""}})
        self.assertIn("### One (#7)\n\nNone\nfor the edge; the home side: rerun db-host\n\n", out)

    def test_notes_that_link_no_pull_request_pass_through(self):
        generated = "**Full Changelog**: https://github.com/o/platform/commits/v0.1.0"
        self.assertEqual(self.notes({}, generated=generated), (0, generated + "\n"))
        self.assertEqual(len(self.calls()), 1)

    def test_a_failed_read_or_a_bad_input_prints_no_notes(self):
        prs = {"7": {"title": "One", "body": ""}, "12": {"title": "Two", "body": ""}}
        for kwargs, said in (({"FAKE_FAIL": "generate-notes"}, "could not generate the notes of v0.6.0"), ({"FAKE_FAIL": "pulls/12"}, "could not read pull request #12"),
                             ({"version": "v0.6.0"}, "the version is X.Y.Z"), ({"sha": "main"}, "the commit is not a full SHA")):
            with self.subTest(said=said):
                code, out = self.notes(prs, **kwargs)
                self.assertEqual(code, 1)
                self.assertIn(said, out)


INSTANCE, TOKEN = "someone/their-instance", "github_pat_SECRET_VALUE"
FAKE_DISPATCH_GH = r"""#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
if os.environ.get("FAKE_FAIL"):
    sys.stderr.write("gh: Not Found (HTTP 404)\n"); sys.exit(1)
"""


class Dispatch(unittest.TestCase):
    def dispatch(self, version="0.6.0", **extra):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "gh").write_text(FAKE_DISPATCH_GH)
        (d / "gh").chmod(0o755)
        self.log = d / "log"
        self.log.write_text("")
        env = child_env({"PATH": f"{d}:{caller_path()}", "VERSION": version, "FAKE_LOG": str(self.log), **extra})
        r = subprocess.run(["bash", str(ROOT / "scripts/release-dispatch.sh")], env=env, capture_output=True, text=True, check=False)
        for secret in (INSTANCE, TOKEN):
            self.assertNotIn(secret, r.stdout + r.stderr)
        return r.returncode, r.stdout + r.stderr

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_the_instances_bump_platform_is_dispatched_on_main_with_the_tag(self):
        code, out = self.dispatch(INSTANCE_REPOSITORY=INSTANCE, GH_TOKEN=TOKEN)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), [["api", "-X", "POST", f"repos/{INSTANCE}/actions/workflows/bump-platform.yml/dispatches",
                                         "-f", "ref=main", "-f", "inputs[tag]=v0.6.0"]])

    def test_with_neither_secret_nothing_is_asked_and_the_job_passes(self):
        for extra in ({}, {"INSTANCE_REPOSITORY": "", "GH_TOKEN": ""}):
            with self.subTest(extra=extra):
                code, out = self.dispatch(**extra)
                self.assertEqual((code, self.calls()), (0, []))
                self.assertIn("no instance was asked to pin it", out)

    def test_half_a_configuration_or_a_bad_value_is_refused_before_any_call(self):
        for extra, said in (({"INSTANCE_REPOSITORY": INSTANCE}, "INSTANCE_DISPATCH_TOKEN is not set"),
                            ({"GH_TOKEN": TOKEN}, "INSTANCE_REPOSITORY is not <owner>/<name>"),
                            ({"INSTANCE_REPOSITORY": INSTANCE + "/x", "GH_TOKEN": TOKEN}, "INSTANCE_REPOSITORY is not <owner>/<name>"),
                            ({"INSTANCE_REPOSITORY": INSTANCE, "GH_TOKEN": TOKEN, "VERSION": "v0.6.0"}, "the version is X.Y.Z"),
                            ({"INSTANCE_REPOSITORY": INSTANCE, "GH_TOKEN": TOKEN, "VERSION": ""}, "the version is X.Y.Z")):
            with self.subTest(said=said):
                code, out = self.dispatch(**extra)
                self.assertEqual((code, self.calls()), (1, []))
                self.assertIn(said, out)

    def test_a_dispatch_that_fails_fails_the_job_and_says_what_to_run(self):
        code, out = self.dispatch(INSTANCE_REPOSITORY=INSTANCE, GH_TOKEN=TOKEN, FAKE_FAIL="1")
        self.assertEqual(code, 1)
        self.assertIn("run it there with tag v0.6.0", out)


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / ".github/workflows/release.yml").read_text()
        self.doc = yaml.safe_load(self.text)
        self.steps = self.doc["jobs"]["release"]["steps"]

    def test_the_version_is_optional_and_the_bump_is_patch_or_minor(self):
        inputs = self.doc[True]["workflow_dispatch"]["inputs"]  # PyYAML reads the key `on` as True
        self.assertEqual((inputs["version"].get("required", False), inputs["version"]["default"]), (False, ""))
        self.assertEqual((inputs["bump"]["type"], inputs["bump"]["options"]), ("choice", ["patch", "minor"]))

    def test_inputs_reach_the_guard_through_env_and_its_outputs_name_what_is_tagged(self):
        guard, publish = self.steps[1], self.steps[2]
        self.assertEqual((guard["id"], guard["run"]), ("guard", 'scripts/release-guard.sh >> "$GITHUB_OUTPUT"'))
        self.assertEqual((guard["env"]["VERSION"], guard["env"]["BUMP"]), ("${{ inputs.version }}", "${{ inputs.bump }}"))
        self.assertEqual((publish["env"]["VERSION"], publish["env"]["SHA"]),
                         ("${{ steps.guard.outputs.version }}", "${{ steps.guard.outputs.sha }}"))
        for job in self.doc["jobs"].values():
            for step in job["steps"]:
                self.assertNotIn("${{", step.get("run", ""))

    def test_the_release_is_published_with_the_notes_the_script_wrote(self):
        self.assertEqual(self.doc["permissions"], {"contents": "write", "checks": "read", "pull-requests": "read"})
        publish = self.steps[2]["run"]
        self.assertIn('scripts/release-notes.sh > "$RUNNER_TEMP/notes.md"\n', publish)
        self.assertIn('-F body=@"$RUNNER_TEMP/notes.md"', publish)
        self.assertNotIn("generate_release_notes", publish)

    def test_only_the_pin_job_in_the_release_environment_reads_the_instance_secrets(self):
        self.assertEqual(list(self.doc["jobs"]), ["release", "pin"])
        release, pin = self.doc["jobs"]["release"], self.doc["jobs"]["pin"]
        self.assertNotIn("environment", release)
        self.assertNotIn("secrets.", yaml.safe_dump(release))
        self.assertEqual(release["outputs"], {"version": "${{ steps.guard.outputs.version }}"})
        self.assertEqual((pin["needs"], pin["environment"], pin["permissions"]), ("release", "release", {"contents": "read"}))
        self.assertNotIn("if", pin)  # skipped unless the release job published
        self.assertEqual(self.text.count("secrets."), 2)
        (step,) = [s for s in pin["steps"] if "secrets." in yaml.safe_dump(s)]
        self.assertEqual(step["run"], "scripts/release-dispatch.sh")
        self.assertEqual(step["env"], {"VERSION": "${{ needs.release.outputs.version }}", "INSTANCE_REPOSITORY": "${{ secrets.INSTANCE_REPOSITORY }}",
                                       "GH_TOKEN": "${{ secrets.INSTANCE_DISPATCH_TOKEN }}"})
        for s in pin["steps"]:
            if "uses" in s:
                self.assertEqual(s["with"]["persist-credentials"], False)


if __name__ == "__main__":
    unittest.main()

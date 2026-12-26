#!/usr/bin/env python3
"""Checks scripts/bump_platform.py (release choice, caller rewrite), scripts/bump-platform.sh (offline: fake gh, git without
a remote) and the reusable workflow that runs them."""
import datetime
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import bump_platform as bp  # noqa: E402
import instance  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import caller_path, child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

WF = ROOT / ".github/workflows/platform-bump-platform.yml"
REPO = "o/platform"
OLD, NEW, HOME = "a" * 64, "b" * 64, "c" * 40
DAY = 86400
NOW = 1_800_000_000


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def release(tag, age_days, now=NOW, **extra):
    return {"tag_name": tag, "published_at": iso(now - age_days * DAY), "draft": False, "prerelease": False, **extra}


def caller(called, sha, tag="v0.2.5", extra=""):
    return (f"---\nname: {called}\non:\n  workflow_dispatch:\njobs:\n  {called}:\n"
            f"    uses: {REPO}/.github/workflows/platform-{called}.yml@{sha}  # {tag}\n{extra}    secrets: inherit\n")


def home_caller(kind, sha, platform=REPO, tag="v0.2.5"):
    return (f"---\nname: {kind}-host\non:\n  workflow_dispatch:\njobs:\n  {kind}:\n"
            f"    uses: o/home/.github/workflows/home-{kind}-host.yml@{HOME}\n    with:\n      mode: check\n"
            f"      platform_repository: {platform}\n      platform_ref: {sha}  # {tag}\n    secrets: inherit\n")


def instance_files(sha=OLD, tag="v0.2.5"):
    return {"deploy.yml": caller("deploy", sha, tag), "verify.yml": caller("verify", sha, tag),
            "db-host.yml": home_caller("db", sha, tag=tag), "app-host.yml": home_caller("app", sha, tag=tag),
            "notes.yml": "---\nname: other\non: push\njobs:\n  a:\n    runs-on: x\n    steps: []\n"}


def write(d, files):
    for name, text in files.items():
        Path(d, name).write_text(text)


def read(d):
    return {p.name: p.read_text() for p in sorted(Path(d).iterdir())}


class Pick(unittest.TestCase):
    def test_the_highest_release_wins_whatever_its_age(self):
        self.assertEqual(bp.COOLDOWN_DAYS, 0)
        releases = [release("v0.2.10", 15), release("v0.2.9", 30), release("v0.3.0", 0), release("v0.2.11", 14)]
        self.assertEqual(bp.pick(releases, NOW), "v0.3.0")

    def test_drafts_prereleases_and_odd_tags_are_never_picked(self):
        releases = [release("v0.1.0", 40), release("v0.9.0", 40, draft=True), release("v0.8.0", 40, prerelease=True),
                    release("latest", 40), release("v1.0", 40), {"tag_name": "v0.7.0"}, "junk"]
        self.assertEqual(bp.pick(releases, NOW), "v0.1.0")

    def test_no_published_release_picks_nothing(self):
        self.assertIsNone(bp.pick([release("v0.2.5", 1, draft=True), release("v0.2.4", 13, prerelease=True)], NOW))
        self.assertIsNone(bp.pick([], NOW))

    def test_a_named_tag_must_be_a_published_release(self):
        releases = [release("v0.2.6", 0), release("v0.2.5", 30), release("v0.2.7", 0, draft=True)]
        self.assertEqual(bp.pick(releases, NOW, "v0.2.6"), "v0.2.6")
        for tag, want in (("v0.2.7", "not a published release"), ("v0.2.8", "not a published release"), ("main", "not vX.Y.Z"),
                          ("v0.2.6\n", "not vX.Y.Z")):
            with self.subTest(tag=tag), self.assertRaisesRegex(bp.BumpError, want):
                bp.pick(releases, NOW, tag)


class Notes(unittest.TestCase):
    RELEASES = [release("v0.2.6", 3, body="six"), release("v0.2.8", 1, body="## Operator actions\r\n\r\nfill\r\n\r\n## What's Changed\r\n* x"),
                release("v0.2.7", 2, body="seven"), release("v0.2.5", 9, body="five"), release("v0.2.9", 0, body="nine"),
                release("v0.2.75", 2, body="draft", draft=True), release("v0.2.4", 9, body=None)]

    def test_every_release_above_the_pinned_one_up_to_the_new_one_newest_first(self):
        self.assertEqual(bp.notes(self.RELEASES, "v0.2.8", "v0.2.5"),
                         "# v0.2.8\n\n## Operator actions\n\nfill\n\n## What's Changed\n* x\n\n# v0.2.7\n\nseven\n\n# v0.2.6\n\nsix\n")

    def test_without_a_pinned_tag_only_the_new_release(self):
        self.assertEqual(bp.notes(self.RELEASES, "v0.2.7"), "# v0.2.7\n\nseven\n")
        self.assertEqual(bp.notes(self.RELEASES, "v0.2.4"), "# v0.2.4\n\n(no notes)\n")

    def test_past_the_size_a_pull_request_holds_older_notes_become_links(self):
        releases = [release("v0.3.2", 0, body="a" * 30000), release("v0.3.1", 1, body="b" * 30000, html_url="https://example.com/r/v0.3.1"),
                    release("v0.3.0", 2, body="c")]
        out = bp.notes(releases, "v0.3.2", "v0.2.9")
        self.assertIn("a" * 30000, out)
        self.assertNotIn("bbb", out)
        self.assertIn("# v0.3.1\n\nNotes not shown, this pull request's body is full: https://example.com/r/v0.3.1\n", out)
        self.assertIn("# v0.3.0\n\nNotes not shown", out)
        self.assertLess(len(out), 65536)

    def test_tags_are_checked_and_the_cli_prints_the_notes(self):
        for tag, after in (("0.2.8", ""), ("v0.2.8", "main")):
            with self.subTest(tag=tag, after=after), self.assertRaisesRegex(bp.BumpError, "not vX.Y.Z"):
                bp.notes(self.RELEASES, tag, after)
        r = subprocess.run([sys.executable, str(ROOT / "scripts/bump_platform.py"), "notes", "--tag", "v0.2.7", "--after", "v0.2.5"],
                           input=json.dumps(self.RELEASES), env=tenant_test_vars.instance_env({}), capture_output=True, text=True, check=False)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "# v0.2.7\n\nseven\n\n# v0.2.6\n\nsix\n", ""))


class Rewrite(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        write(self.d, instance_files())

    def test_every_platform_line_moves_and_nothing_else(self):
        before = read(self.d)
        self.assertEqual(bp.rewrite(self.d, REPO, NEW, "v0.2.6"), (True, OLD))
        after = read(self.d)
        self.assertEqual(after, {n: t.replace(f"{OLD}  # v0.2.5", f"{NEW}  # v0.2.6") for n, t in before.items()})
        self.assertIn(f"home-db-host.yml@{HOME}\n", after["db-host.yml"])
        self.assertEqual(after["notes.yml"], before["notes.yml"])

    def test_a_second_run_changes_nothing(self):
        bp.rewrite(self.d, REPO, NEW, "v0.2.6")
        before = read(self.d)
        self.assertEqual(bp.rewrite(self.d, REPO, NEW, "v0.2.6"), (False, NEW))
        self.assertEqual(read(self.d), before)

    def test_the_pinned_tag_is_the_highest_tag_comment_or_empty(self):
        self.assertEqual(bp.pinned_tag(self.d, REPO), "v0.2.5")
        write(self.d, {"deploy.yml": caller("deploy", OLD, "v0.2.10")})
        self.assertEqual(bp.pinned_tag(self.d, REPO), "v0.2.10")
        self.assertEqual(bp.pinned_tag(self.d, "p/platform"), "")

    def test_a_sha1_platform_and_a_line_without_its_tag_comment(self):
        write(self.d, {"deploy.yml": caller("deploy", OLD).replace("  # v0.2.5", "")})
        self.assertEqual(bp.rewrite(self.d, REPO, "d" * 40, "v0.2.6"), (True, OLD))
        self.assertIn(f"platform-deploy.yml@{'d' * 40}  # v0.2.6\n", read(self.d)["deploy.yml"])

    def test_never_a_downgrade(self):
        before = read(self.d)
        self.assertEqual(bp.rewrite(self.d, REPO, NEW, "v0.2.4"), (False, OLD))
        self.assertEqual(read(self.d), before)

    def test_nothing_is_written_unless_every_caller_then_pins_the_release(self):
        cases = {
            "a home caller on another platform": {"db-host.yml": home_caller("db", OLD, platform="p/platform")},
            "callers already split": {"verify.yml": caller("verify", "e" * 64)},
            "no caller of this platform": {n: "---\non: push\njobs: {}\n" for n in instance_files()},
            "a line the rewrite does not match": {"verify.yml": caller("verify", OLD).replace(
                f"uses: {REPO}/.github/workflows/platform-verify.yml@{OLD}", f'uses: "{REPO}/.github/workflows/platform-verify.yml@{OLD}"')},
        }
        for label, files in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                write(d, {**instance_files(), **files})
                before = read(d)
                with self.assertRaises(bp.BumpError):
                    bp.rewrite(d, REPO, NEW, "v0.2.6")
                self.assertEqual(read(d), before)

    def test_inputs_are_checked(self):
        for args, want in (((REPO, "b" * 50, "v0.2.6"), "full commit SHA"), (("o/p/q", NEW, "v0.2.6"), "<owner>/<name>"),
                           ((REPO, NEW, "0.2.6"), "vX.Y.Z"), ((REPO, NEW.upper(), "v0.2.6"), "full commit SHA")):
            with self.subTest(args=args), self.assertRaisesRegex(bp.BumpError, want):
                bp.rewrite(self.d, *args)

    def test_the_cli_prints_the_outputs_and_errors_on_one_line(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts/bump_platform.py"), "rewrite", "--workflows", self.d, "--repository", REPO,
                            "--commit", NEW, "--tag", "v0.2.6"], env=tenant_test_vars.instance_env({}), capture_output=True, text=True, check=False)
        self.assertEqual((r.returncode, r.stdout), (0, f"changed=true\nprevious={OLD}\nprevious_tag=v0.2.5\n"), r.stderr)
        r = subprocess.run([sys.executable, str(ROOT / "scripts/bump_platform.py"), "pick", "--now", str(NOW)], input="not json",
                           env=tenant_test_vars.instance_env({}), capture_output=True, text=True, check=False)
        self.assertEqual((r.returncode, r.stderr), (1, "bump_platform: the releases list is not JSON\n"))
        r = subprocess.run([sys.executable, str(ROOT / "scripts/bump_platform.py"), "pick", "--now", str(NOW)],
                           input=json.dumps([release("v0.2.5", 1, draft=True)]), env=tenant_test_vars.instance_env({}), capture_output=True,
                           text=True, check=False)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
        r = subprocess.run([sys.executable, str(ROOT / "scripts/bump_platform.py"), "pick", "--now", str(NOW)],
                           input=json.dumps([release("v0.2.5", 0)]), env=tenant_test_vars.instance_env({}), capture_output=True,
                           text=True, check=False)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "v0.2.5\n", ""))


FAKE_GH = """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
a = sys.argv[1:]
if a[:1] == ["api"] and "/releases?per_page=100&page=" in a[1]:
    pages = json.loads(os.environ["FAKE_RELEASES"])
    n = int(a[1].rsplit("=", 1)[1])
    print(json.dumps(pages[n - 1] if n <= len(pages) else []))
elif a[:1] == ["api"] and "/commits/" in a[1]:
    print(os.environ["FAKE_COMMIT"])
elif a[:2] == ["pr", "list"]:
    print(os.environ.get("FAKE_PR_LIST", "[]"))
elif a[:2] == ["pr", "create"]:
    print("https://github.com/owner/repo/pull/9")
"""
# Every git command runs for real but a push, which is logged with its URL.
FAKE_GIT = """#!/bin/sh
for a in "$@"; do
  if [ "$a" = push ]; then printf '%s\\n' "$*" >> "$FAKE_PUSH_LOG"; exit 0; fi
done
exec "$REAL_GIT" "$@"
"""
TOKEN = "github_pat_SECRET_VALUE"


class Script(unittest.TestCase):
    def run_script(self, files=None, token=TOKEN, tag="", prs="[]", releases=None, pages=None):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        repo, bin_ = d / "repo", d / "bin"
        shutil.copytree(instance.instance_dir(), repo)  # bump_platform.py loads the instance's model
        (repo / ".github/workflows").mkdir(parents=True)
        bin_.mkdir()
        write(repo / ".github/workflows", files or instance_files())
        env = child_env()
        for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True)
        (bin_ / "gh").write_text(FAKE_GH)
        (bin_ / "git").write_text(FAKE_GIT)
        (bin_ / "python3").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        for f in bin_.iterdir():
            f.chmod(0o755)
        self.log, self.pushes, summary = d / "gh.log", d / "push.log", d / "summary"
        for f in (self.log, self.pushes, summary):
            f.write_text("")
        env = tenant_test_vars.instance_env({
            "PATH": f"{bin_}:{caller_path()}", "REAL_GIT": shutil.which("git"), "FAKE_LOG": str(self.log), "FAKE_PUSH_LOG": str(self.pushes),
            "FAKE_RELEASES": json.dumps(pages or [releases or [release("v0.2.6", 20, int(time.time())), release("v0.2.5", 40, int(time.time()))]]),
            "FAKE_COMMIT": NEW,
            "FAKE_PR_LIST": prs, "GH_TOKEN": token, "TAG": tag, "PLATFORM_REPOSITORY": REPO, "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_STEP_SUMMARY": str(summary), "RUNNER_TEMP": str(d)})
        env["PLATFORM_INSTANCE_DIR"] = str(repo)
        self.repo, self.body = repo, d / "bump-body.md"
        r = subprocess.run(["bash", str(ROOT / "scripts/bump-platform.sh")], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertNotIn(TOKEN, r.stdout + r.stderr + summary.read_text())
        return r

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_no_token_stops_before_any_call(self):
        r = self.run_script(token="")
        self.assertEqual(r.returncode, 1)
        self.assertIn("set the PLATFORM_BUMP_TOKEN secret", r.stdout)
        self.assertEqual((self.calls(), self.pushes.read_text()), ([], ""))

    def test_a_new_release_is_pushed_to_one_branch_and_proposed(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (push,) = self.pushes.read_text().splitlines()
        self.assertIn(f"push --force https://x-access-token:{TOKEN}@github.com/owner/repo.git HEAD:refs/heads/bump/platform", push)
        self.assertIn(["api", f"repos/{REPO}/commits/v0.2.6", "--jq", ".sha"], self.calls())
        (create,) = [c for c in self.calls() if c[:2] == ["pr", "create"]]
        self.assertEqual(create[create.index("--title") + 1], "Bump the platform to v0.2.6")
        shown = subprocess.run(["git", "-C", str(self.repo), "show", "--stat", "--format=%s", "HEAD"], env=child_env(),
                               capture_output=True, text=True, check=True).stdout
        self.assertTrue(shown.startswith("Bump the platform to v0.2.6\n"), shown)
        self.assertEqual(sorted(line.split("|")[0].strip() for line in shown.splitlines()[2:-1]),
                         [f".github/workflows/{n}" for n in ("app-host.yml", "db-host.yml", "deploy.yml", "verify.yml")])

    def test_the_body_carries_the_notes_of_every_release_skipped_over(self):
        now = int(time.time())
        r = self.run_script(releases=[release("v0.2.8", 0, now, body="## Operator actions\n\nrun init-secrets\n\neight"),
                                      release("v0.2.7", 1, now, body="seven"), release("v0.2.6", 2, now, body="six"),
                                      release("v0.2.5", 40, now, body="five")])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (create,) = [c for c in self.calls() if c[:2] == ["pr", "create"]]
        self.assertEqual(create[create.index("--body-file") + 1], str(self.body))
        body = self.body.read_text()
        self.assertTrue(body.endswith("# v0.2.8\n\n## Operator actions\n\nrun init-secrets\n\neight\n\n# v0.2.7\n\nseven\n\n# v0.2.6\n\nsix\n"), body)
        self.assertNotIn("five", body)
        self.assertIn(f"Previous: `{OLD}`", body)

    def test_a_named_release_past_the_first_hundred_is_still_found(self):
        now = int(time.time())
        young = [release(f"v0.3.{i}", 1, now) for i in range(100)]
        r = self.run_script(tag="v0.2.6", pages=[young, [release("v0.2.6", 20, now), release("v0.2.5", 40, now)]])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (create,) = [c for c in self.calls() if c[:2] == ["pr", "create"]]
        self.assertEqual(create[create.index("--title") + 1], "Bump the platform to v0.2.6")
        listed = [c[1] for c in self.calls() if c[:1] == ["api"] and "/releases?" in c[1]]
        self.assertEqual(listed, [f"repos/{REPO}/releases?per_page=100&page={n}" for n in (1, 2)])

    def test_up_to_date_or_already_proposed_or_rejected_pushes_nothing(self):
        title = "Bump the platform to v0.2.6"
        pr = {"number": 3, "url": "u", "title": title, "isCrossRepository": False}
        for label, kwargs, said in (
                ("up to date", {"files": instance_files(NEW, "v0.2.6")}, "already pin"),
                ("open", {"prs": json.dumps([{**pr, "state": "OPEN"}])}, "already proposed"),
                ("rejected", {"prs": json.dumps([{**pr, "state": "CLOSED"}])}, "not proposed again")):
            with self.subTest(case=label):
                r = self.run_script(**kwargs)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn(said, r.stdout)
                self.assertEqual(self.pushes.read_text(), "")
                self.assertFalse([c for c in self.calls() if c[:2] == ["pr", "create"]])

    def test_a_fork_pr_of_the_same_branch_does_not_count(self):
        pr = {"number": 3, "url": "u", "title": "Bump the platform to v0.2.6", "isCrossRepository": True, "state": "OPEN"}
        r = self.run_script(prs=json.dumps([pr]))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(self.pushes.read_text().splitlines()), 1)

    def test_a_release_published_a_minute_ago_is_proposed(self):
        r = self.run_script(releases=[release("v0.2.6", 1 / 1440, int(time.time())), release("v0.2.5", 13, int(time.time()))])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (create,) = [c for c in self.calls() if c[:2] == ["pr", "create"]]
        self.assertEqual(create[create.index("--title") + 1], "Bump the platform to v0.2.6")

    def test_no_release_ends_green_and_proposes_nothing(self):
        r = self.run_script(pages=[[]])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("The platform has no release yet", r.stdout)
        self.assertEqual(self.pushes.read_text(), "")
        self.assertEqual([c[1] for c in self.calls()], [f"repos/{REPO}/releases?per_page=100&page=1"])

    def test_bad_inputs_are_refused_before_any_write(self):
        for kwargs in ({"tag": "v1; rm -rf /"}, {"tag": "v0.2.9"}):
            with self.subTest(kwargs=kwargs):
                r = self.run_script(**kwargs)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("nothing proposed", r.stdout)
                self.assertEqual(self.pushes.read_text(), "")


class Workflow(unittest.TestCase):
    def setUp(self):
        self.doc = yaml.safe_load(WF.read_text())
        self.job = self.doc["jobs"]["bump"]

    def test_only_main_in_the_platform_bump_environment_reads_the_token(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        self.assertEqual(list(self.doc["jobs"]), ["ref", "bump"])  # ref refuses any ref allowed_refs does not list (scripts/callers-test.py)
        self.assertEqual((self.job["needs"], self.job["if"], self.job["environment"]), ("ref", "github.ref == 'refs/heads/main'", "platform-bump"))
        self.assertNotIn("permissions", self.job)  # every write is the token's, none the workflow token's
        text = WF.read_text()
        self.assertEqual(text.count("secrets."), 1)
        (step,) = [s for s in self.job["steps"] if "secrets." in yaml.safe_dump(s)]
        self.assertEqual(step["run"], "scripts/bump-platform.sh")
        self.assertEqual(step["env"]["GH_TOKEN"], "${{ secrets.PLATFORM_BUMP_TOKEN }}")
        self.assertEqual(step["env"]["TAG"], "${{ inputs.tag }}")

    def test_inputs_reach_shells_only_through_env(self):
        for s in self.job["steps"]:
            self.assertNotIn("${{", s.get("run", ""))
            if "run" in s:
                self.assertEqual(s.get("shell"), "bash")


if __name__ == "__main__":
    unittest.main()

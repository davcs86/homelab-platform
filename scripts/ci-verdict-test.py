#!/usr/bin/env python3
"""Checks scripts/ci-verdict.sh against a fake gh that applies each call's --jq with the real jq to GitHub-shaped answers:
which run a push believes (and that any doubt means "not passed"), the gate's decisions, which changes are documentation
only (on git repositories made here), and ci.yml's verdict step, run as written on such a repository, and its gate step."""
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

SCRIPT = ROOT / "scripts/ci-verdict.sh"
REPO, REPO_ID, FORK_ID = "o/platform", 1, 2
TREE, MAIN, HEAD, OTHER = "1" * 40, "3" * 40, "4" * 40, "5" * 40
CI = ".github/workflows/ci.yml"
DOCS = ("docs/", "README.md", "CLAUDE.md", "AGENTS.md")
FAKE_GH = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(a) + "\n")
world = json.loads(os.environ["FAKE_WORLD"])
path = a[1]
jq = a[a.index("--jq") + 1]
def fail(status):  # as gh does on an error with --jq: GitHub's answer on stdout, unfiltered
    print(json.dumps({"message": "an error", "status": str(status)}))
    sys.stderr.write(f"gh: HTTP {status}\n")
    sys.exit(1)
if "/actions/artifacts?" in path:
    if "artifacts" in world["fail"]:
        fail(500)
    name = path.split("name=")[1].split("&")[0]
    doc = {"artifacts": [x for x in world["artifacts"] if x["name"] == name]}
elif "/actions/workflows/ci.yml/runs?" in path:
    if "pushes" in world["fail"]:
        fail(500)
    doc = {"workflow_runs": world["pushes"]}
elif "/actions/runs/" in path:
    doc = world["runs"].get(path.rsplit("/", 1)[1])
    if doc is None:
        fail(404)
elif path.endswith("/pulls"):
    if "pulls" in world["fail"]:
        fail(500)
    asked = sum(1 for line in open(os.environ["FAKE_LOG"]) if "/pulls\"" in line)
    doc = world["pulls"] if asked >= world["pulls_from"] else []
else:
    sys.exit(f"fake gh: unexpected call {a}")
sys.exit(subprocess.run(["jq", "-r", jq], input=json.dumps(doc), text=True).returncode)
"""


def artifact(run=7, tree=TREE, expired=False, head_repo=REPO_ID):
    return {"name": f"ci-green-{tree}", "expired": expired,
            "workflow_run": {"id": run, "repository_id": REPO_ID, "head_repository_id": head_repo, "head_sha": HEAD}}


def run_(number=7, head=HEAD, path=CI, event="pull_request", conclusion="success", head_repo=REPO_ID, branch="x"):
    return {"id": number, "head_sha": head, "path": path, "event": event, "conclusion": conclusion, "head_branch": branch,
            "repository": {"id": REPO_ID}, "head_repository": {"id": head_repo}, "html_url": f"https://example/runs/{number}"}


def pull(head=HEAD, merged_at="2026-01-01T00:00:00Z", merge_commit=MAIN, repo=REPO):
    return {"merged_at": merged_at, "merge_commit_sha": merge_commit, "head": {"sha": head, "repo": repo and {"full_name": repo}}}


def world(artifacts=None, runs=None, pulls=None, pushes=(), pulls_from=1, fail=()):
    """What GitHub holds: by default one artifact for TREE, of a green pull request run of HEAD, merged as MAIN."""
    return {"artifacts": [artifact()] if artifacts is None else artifacts,
            "runs": {str(r["id"]): r for r in ([run_()] if runs is None else runs)},
            "pulls": [pull()] if pulls is None else pulls, "pushes": list(pushes), "pulls_from": pulls_from, "fail": list(fail)}


class Fake(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "bin").mkdir()
        (self.tmp / "bin/gh").write_text(FAKE_GH)
        (self.tmp / "bin/gh").chmod(0o755)
        self.log = self.tmp / "log"

    def env(self, held, **extra):
        self.log.write_text("")
        return child_env({"PATH": f"{self.tmp / 'bin'}:{caller_path()}", "GH_TOKEN": "t", "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": MAIN,
                          "CI_VERDICT_WAIT": "0", "FAKE_LOG": str(self.log), "FAKE_WORLD": json.dumps(held), **extra})

    def verdict(self, *args, held=None, cwd=None, **extra):
        r = subprocess.run(["bash", str(SCRIPT), *args], cwd=cwd or self.tmp, env=self.env(held or world(), **extra),
                           capture_output=True, text=True, check=False)
        self.err = r.stderr
        return r.returncode, r.stdout.strip()

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]


class Name(Fake):
    def test_the_artifact_a_passed_tree_is_recorded_under(self):
        self.assertEqual(self.verdict("name", TREE), (0, f"ci-green-{TREE}"))
        self.assertEqual(self.verdict("name", TREE + "2" * 24), (0, f"ci-green-{TREE}{'2' * 24}"))  # a SHA-256 tree

    def test_anything_but_an_object_id_is_refused_and_nothing_is_asked(self):
        for args in (("find", "main"), ("find", f"../{TREE}"), ("find", TREE[:39]), ("find", TREE, TREE), ("green-push", "main"),
                     ("verdict", TREE), ("docs-only", TREE), ("docs-only", "main", "docs/"), ("find",), ()):
            with self.subTest(args=args):
                self.assertEqual(self.verdict(*args), (2, ""))
                self.assertEqual(self.calls(), [])


class Find(Fake):
    """Review focus: a push skips its suites only for a green ci.yml run of the merged pull request's own head, here."""
    URL = "https://example/runs/7"

    def test_a_green_run_of_the_merged_pull_requests_head_passed_the_tree(self):
        self.assertEqual(self.verdict("find", TREE), (0, self.URL))
        asked = [c[1] for c in self.calls()]
        self.assertEqual(asked, [f"repos/{REPO}/actions/artifacts?name=ci-green-{TREE}&per_page=100", f"repos/{REPO}/commits/{MAIN}/pulls",
                                 f"repos/{REPO}/actions/runs/7"])

    def test_no_artifact_for_the_tree_and_the_pull_request_is_not_asked_for(self):
        self.assertEqual(self.verdict("find", TREE, held=world(artifacts=[artifact(tree=OTHER)])), (0, ""))
        self.assertEqual(len(self.calls()), 1)

    def test_an_artifact_that_is_not_to_be_believed(self):
        for case, held in (
                ("the artifact expired", world(artifacts=[artifact(expired=True)])),
                ("a fork's run uploaded it", world(artifacts=[artifact(head_repo=FORK_ID)])),
                ("a fork's run, whatever the artifact says", world(runs=[run_(head_repo=FORK_ID)])),
                ("the run failed", world(runs=[run_(conclusion="failure")])),
                ("the run was cancelled", world(runs=[run_(conclusion="cancelled")])),
                ("the run has not finished", world(runs=[run_(conclusion=None)])),
                ("another workflow's run", world(runs=[run_(path=".github/workflows/other.yml")])),
                ("a push's run", world(runs=[run_(event="push")])),
                ("a dispatched run", world(runs=[run_(event="workflow_dispatch")])),
                ("a pull_request_target run", world(runs=[run_(event="pull_request_target")])),
                ("a green run of another branch for the same tree", world(runs=[run_(head=OTHER)])),
                ("the pull request is open", world(pulls=[pull(merged_at=None)])),
                ("the pull request was merged as another commit", world(pulls=[pull(merge_commit=OTHER)])),
                ("the pull request came from a fork", world(pulls=[pull(repo="fork/platform")])),
                ("the pull request's repository is gone", world(pulls=[pull(repo=None)])),
                ("GitHub cannot list the pull requests", world(fail=["pulls"])),
                ("GitHub cannot show the run", world(runs=[])),
                ("GitHub cannot list the artifacts", world(fail=["artifacts"]))):
            with self.subTest(case):
                self.assertEqual(self.verdict("find", TREE, held=held), (0, ""))

    def test_no_commit_to_ask_about(self):
        self.assertEqual(self.verdict("find", TREE, GITHUB_SHA=""), (0, ""))
        self.assertEqual(self.calls(), [])

    def test_the_pull_request_is_asked_for_three_times_then_said_to_be_missing(self):
        self.assertEqual(self.verdict("find", TREE, held=world(pulls=[])), (0, ""))
        self.assertEqual(sum(1 for c in self.calls() if c[1].endswith("/pulls")), 3)
        self.assertIn(f"no pull request is listed as merged into {MAIN}; taking the tree as not passed", self.err)

    def test_the_pull_request_is_listed_on_the_second_attempt(self):
        self.assertEqual(self.verdict("find", TREE, held=world(pulls_from=2)), (0, self.URL))

    def test_the_next_run_is_asked_when_one_is_not_believed_or_cannot_be_shown(self):
        both = [artifact(run=6), artifact(run=7)]
        self.assertEqual(self.verdict("find", TREE, held=world(artifacts=both, runs=[run_(6, conclusion="failure"), run_(7)])), (0, self.URL))
        self.assertEqual(self.verdict("find", TREE, held=world(artifacts=both, runs=[run_(7)])), (0, self.URL))

    def test_a_listing_that_fails_is_said_and_is_no_failure(self):
        self.assertEqual(self.verdict("find", TREE, held=world(fail=["artifacts"])), (0, ""))
        self.assertIn("taking the tree as not passed", self.err)


class GreenPush(Fake):
    URL = "https://example/runs/9"

    def green(self, **changed):
        return run_(**{"number": 9, "head": HEAD, "event": "push", "branch": "main", **changed})

    def test_the_commits_push_to_main_ran_green(self):
        self.assertEqual(self.verdict("green-push", HEAD, held=world(pushes=[self.green()])), (0, self.URL))
        self.assertEqual([c[1] for c in self.calls()], [f"repos/{REPO}/actions/workflows/ci.yml/runs?head_sha={HEAD}&branch=main&event=push&status=success"])

    def test_a_run_that_is_not_that(self):
        for case, pushes in (("no run", []), ("another commit's", [self.green(head=OTHER)]), ("another branch's", [self.green(branch="x")]),
                             ("a pull request's", [self.green(event="pull_request")]), ("a failed one", [self.green(conclusion="failure")]),
                             ("a running one", [self.green(conclusion=None)])):
            with self.subTest(case):
                self.assertEqual(self.verdict("green-push", HEAD, held=world(pushes=pushes)), (0, ""))

    def test_a_listing_that_fails_prints_nothing_of_githubs_answer(self):
        self.assertEqual(self.verdict("green-push", HEAD, held=world(pushes=[self.green()], fail=["pushes"])), (0, ""))
        self.assertIn(f"cannot list the runs of {HEAD}; taking it as not passed", self.err)


class Gate(Fake):
    """Review focus: a skipped job is a pass only when verdict said not to run; a failed or cancelled verdict fails."""

    def test_the_gate(self):
        for case, want, run, results in (
                ("every job passed", 0, "true", "success success success"),
                ("a job failed", 1, "true", "success failure success"),
                ("a job was skipped in a run that ran", 1, "true", "success skipped success"),
                ("the run was cancelled", 1, "true", "success cancelled cancelled"),
                ("verdict said not to run, nothing else ran", 0, "false", "success skipped skipped"),
                ("verdict said not to run, yet a job failed", 1, "false", "success failure skipped"),
                ("verdict said not to run, yet a job was cancelled", 1, "false", "success cancelled skipped"),
                ("verdict failed, so run is empty", 1, "", "failure skipped skipped"),
                ("verdict was cancelled", 1, "", "cancelled skipped skipped"),
                ("verdict was skipped", 1, "", "skipped skipped skipped"),
                ("nothing succeeded", 1, "false", "skipped skipped"),
                ("run is neither true nor false", 1, "yes", "success success"),
                ("no result given", 2, "true", "")):
            with self.subTest(case):
                self.assertEqual(self.verdict("gate", run, *results.split()), (want, ""))
        self.assertEqual(self.calls(), [])


class Repo(Fake):
    """A repository with one commit (docs, code, the script itself), and one more commit per kind of change."""

    def setUp(self):
        super().setUp()
        self.repo = self.tmp / "repo"
        self.git(self.tmp, "init", "-q", "-b", "main", str(self.repo))
        for path, text in (("docs/runbooks/a.md", "a"), ("roles/b.yml", "b"), ("README.md", "c"), ("CLAUDE.md", "d"), ("AGENTS.md", "e")):
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text(text)
        (self.repo / "scripts").mkdir()
        shutil.copy(SCRIPT, self.repo / "scripts/ci-verdict.sh")
        self.base = self.commit("base")

    def git(self, cwd, *args):
        r = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args], cwd=cwd,
                           env=child_env(), capture_output=True, text=True, check=True)
        return r.stdout.strip()

    def commit(self, message, changes=None, remove=()):
        for path in remove:
            self.git(self.repo, "rm", "-q", path)
        for path, text in (changes or {}).items():
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text(text)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-q", "--allow-empty", "-m", message)
        return self.git(self.repo, "rev-parse", "HEAD")


class DocsOnly(Repo):
    def docs_only(self, base=None, docs=DOCS, cwd=None):
        return self.verdict("docs-only", base or self.base, *docs, cwd=cwd or self.repo)[0]

    def test_which_changes_are_documentation_only(self):
        for case, want, changes, remove in (
                ("nothing changed is not a documentation change", 1, {}, ()),
                ("files under docs/ changed and were added", 0, {"docs/runbooks/a.md": "a2", "docs/new.md": "n"}, ()),
                ("each named file changed", 0, {"README.md": "2", "CLAUDE.md": "2", "AGENTS.md": "2"}, ()),
                ("a file under docs/ removed", 0, {}, ("docs/runbooks/a.md",)),
                ("code changed", 1, {"roles/b.yml": "b2"}, ()),
                ("documentation and code changed", 1, {"docs/runbooks/a.md": "a2", "roles/b.yml": "b2"}, ()),
                ("the script changed", 1, {"scripts/ci-verdict.sh": "x"}, ()),
                ("a directory whose name only starts with docs", 1, {"docs2/x.md": "x"}, ()),
                ("a file whose name only starts with README.md", 1, {"README.md.j2": "x"}, ()),
                ("a README.md that is not the root's", 1, {"roles/README.md": "x"}, ()),
                ("a file named docs", 1, {"docs": "x"}, ("docs/runbooks/a.md",)),
                ("a path git quotes is taken as not documentation", 1, {"docs/caf\u00e9.md": "x"}, ())):
            with self.subTest(case):
                self.git(self.repo, "reset", "-q", "--hard", self.base)
                self.commit(case, changes, remove)
                self.assertEqual(self.docs_only(), want, self.err)
                self.assertEqual(self.calls(), [])

    def test_a_file_moved_from_code_into_docs_is_its_two_paths(self):
        self.git(self.repo, "mv", "roles/b.yml", "docs/b.yml")
        self.commit("moved")
        self.assertEqual(self.docs_only(), 1)

    def test_the_set_is_the_callers(self):
        self.commit("readme", {"README.md": "2"})
        self.assertEqual(self.docs_only(docs=("docs/",)), 1)
        self.assertEqual(self.docs_only(docs=("docs/", "README.md")), 0)
        self.commit("code", {"roles/b.yml": "2"})
        self.assertEqual(self.docs_only(docs=("docs/", "README.md", "roles/")), 0)

    def test_a_commit_git_cannot_find_is_said_and_is_not_documentation_only(self):
        self.commit("docs", {"docs/new.md": "n"})
        self.assertEqual(self.docs_only(base="2" * 40), 1)
        self.assertIn("taking the change as not only documentation", self.err)

    def test_a_base_the_shallow_checkout_lacks_is_fetched(self):
        origin, shallow = self.tmp / "origin.git", self.tmp / "shallow"
        self.git(self.tmp, "init", "-q", "--bare", "-b", "main", str(origin))
        self.git(self.repo, "remote", "add", "origin", str(origin))
        self.git(self.repo, "push", "-q", "origin", "main")
        self.git(self.tmp, "clone", "-q", "--depth=1", f"file://{origin}", str(shallow))
        self.commit("docs", {"docs/runbooks/a.md": "a3"})
        self.commit("more docs", {"docs/new.md": "n"})
        self.git(self.repo, "push", "-q", "origin", "main")
        self.git(shallow, "fetch", "-q", "--depth=1", "origin", "main")
        self.git(shallow, "reset", "-q", "--hard", "FETCH_HEAD")
        self.assertEqual(self.docs_only(cwd=shallow), 0, self.err)


class VerdictStep(Repo):
    """ci.yml's verdict step, as written, on a repository made here: what it writes to GITHUB_OUTPUT and why."""
    STEP = yaml.safe_load((ROOT / CI).read_text())["jobs"]["verdict"]["steps"][1]
    ALL, DOCS_ONLY, NOTHING = ("run=true", "full=true", ""), ("run=true", "full=false"), ("run=false", "full=false")

    def step(self, event, before="", held=None):
        head, tree = self.git(self.repo, "rev-parse", "HEAD"), self.git(self.repo, "rev-parse", "HEAD^{tree}")
        out, summary = self.tmp / "out", self.tmp / "summary"
        out.write_text("")
        summary.write_text("")
        env = self.env(held(head, tree) if held else world(artifacts=[]), GITHUB_SHA=head, EVENT=event, BEFORE=before,
                       DOCS=self.STEP["env"]["DOCS"], GITHUB_OUTPUT=str(out), GITHUB_STEP_SUMMARY=str(summary))
        r = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", self.STEP["run"]], cwd=self.repo, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        tree_line, run_line, full_line = out.read_text().splitlines()
        self.assertEqual(tree_line, f"tree={tree}")
        return run_line, full_line, summary.read_text()

    def passed(self, head, tree, **changed):
        """The tree's artifact is of a green run of the head of the pull request merged as this commit."""
        return world(**{"artifacts": [artifact(tree=tree)], "pulls": [pull(merge_commit=head)], **changed})

    def merge(self, changes):
        """A pull request's merge commit: its first parent is the base."""
        self.git(self.repo, "checkout", "-q", "-b", "pr")
        self.commit("pr", changes)
        self.git(self.repo, "checkout", "-q", "main")
        self.git(self.repo, "merge", "-q", "--no-ff", "-m", "merge", "pr")

    def test_the_step_reads_the_documentation_set_this_repository_states(self):
        self.assertEqual(self.STEP["env"], {"GH_TOKEN": "${{ github.token }}", "EVENT": "${{ github.event_name }}",
                                            "BEFORE": "${{ github.event.before }}", "DOCS": " ".join(DOCS)})
        self.assertNotIn("${{", self.STEP["run"])

    def test_a_push_of_a_tree_the_merged_pull_requests_run_passed_runs_nothing(self):
        for case, changes in (("code", {"roles/b.yml": "b2"}), ("documentation", {"docs/new.md": "n"})):
            with self.subTest(case):
                self.commit(case, changes)
                *answer, why = self.step("push", self.base, self.passed)
                self.assertEqual(tuple(answer), self.NOTHING)
                self.assertIn("already passed in https://example/runs/7: every job but CI Gate is skipped.", why)
                self.assertNotIn("Only documentation", why)

    def test_a_push_runs_when_the_run_that_passed_its_tree_is_not_the_merged_pull_requests(self):
        self.commit("code", {"roles/b.yml": "b2"})
        for case, changed in (("another tree passed", {"artifacts": [artifact(tree=OTHER)]}), ("another branch's run", {"runs": [run_(head=OTHER)]}),
                              ("a fork's run", {"runs": [run_(head_repo=FORK_ID)]}), ("a failed run", {"runs": [run_(conclusion="failure")]}),
                              ("a dispatched run", {"runs": [run_(event="workflow_dispatch")]}), ("no merged pull request", {"pulls": []}),
                              ("an answer that is no run's URL", {"runs": [{**run_(), "html_url": None}]}),
                              ("GitHub does not answer", {"fail": ["artifacts", "pulls", "pushes"]})):
            with self.subTest(case):
                self.assertEqual(self.step("push", self.base, lambda head, tree, c=changed: self.passed(head, tree, **c)), self.ALL)

    def test_a_documentation_only_push_runs_lint_and_unit_alone_only_onto_a_commit_whose_own_push_ran_green(self):
        self.commit("docs", {"docs/new.md": "n", "README.md": "2"})
        green = run_(9, head=self.base, event="push", branch="main")
        *answer, why = self.step("push", self.base, lambda head, tree: world(artifacts=[], pushes=[green]))
        self.assertEqual(tuple(answer), self.DOCS_ONLY)
        self.assertEqual(why, f"Only documentation changed since `{self.base}`, which passed in https://example/runs/9: only lint and unit run.\n")
        for case, pushes in (("never ran", []), ("failed", [run_(9, head=self.base, event="push", branch="main", conclusion="failure")]),
                             ("green for another commit", [run_(9, head=OTHER, event="push", branch="main")])):
            with self.subTest(case):
                self.assertEqual(self.step("push", self.base, lambda head, tree, p=pushes: world(artifacts=[], pushes=p)), self.ALL)

    def test_a_push_that_changes_code_runs_whatever_ran_before(self):
        self.commit("mixed", {"docs/new.md": "n", "roles/b.yml": "b2"})
        green = run_(9, head=self.base, event="push", branch="main")
        self.assertEqual(self.step("push", self.base, lambda head, tree: world(artifacts=[], pushes=[green])), self.ALL)
        self.assertEqual(self.step("push", "0" * 40), self.ALL)
        self.assertEqual(self.step("push", ""), self.ALL)

    def test_a_documentation_only_pull_request_runs_lint_and_unit_alone_and_asks_github_nothing(self):
        self.merge({"docs/new.md": "n", "CLAUDE.md": "2"})
        *answer, why = self.step("pull_request", held=self.passed)
        self.assertEqual(tuple(answer), self.DOCS_ONLY)
        self.assertEqual(why, f"Only documentation changed against `{self.base}`: only lint and unit run.\n")
        self.assertEqual(self.calls(), [])

    def test_any_other_pull_request_runs(self):
        self.merge({"docs/new.md": "n", "roles/b.yml": "b2"})
        self.assertEqual(self.step("pull_request", held=self.passed), self.ALL)
        self.assertEqual(self.calls(), [])

    def test_a_pull_request_whose_commit_is_no_merge_commit_runs(self):
        """Its first parent is then not the base: the commits before the last may have changed anything."""
        self.commit("code", {"roles/b.yml": "b2"})
        self.commit("docs", {"docs/new.md": "n"})
        self.assertEqual(self.step("pull_request"), self.ALL)

    def test_a_dispatched_run_runs_whatever_its_commit(self):
        self.merge({"docs/new.md": "n"})
        self.assertEqual(self.step("workflow_dispatch", self.base, self.passed), self.ALL)
        self.assertEqual(self.calls(), [])


class GateStep(Fake):
    """Review focus: ci.yml's gate step, as written. A skipped job passes only when verdict said not to run its group:
    lint and unit by run, the rest by full."""
    STEP = yaml.safe_load((ROOT / CI).read_text())["jobs"]["ci-gate"]["steps"][2]

    def gate(self, run, full, light, heavy, verdict="success"):
        env = self.env(world(), VERDICT=verdict, RUN=run, FULL=full, LIGHT=light, HEAVY=heavy)
        r = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", self.STEP["run"]], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        return r.returncode

    def test_the_gate_step(self):
        self.assertNotIn("${{", self.STEP["run"])
        ok, skip = "success success", "skipped skipped"
        for case, want, args in (
                ("every job passed", 0, ("true", "true", ok, ok)),
                ("a tree that had passed: nothing ran", 0, ("false", "false", skip, skip)),
                ("documentation only: lint and unit passed, the rest skipped", 0, ("true", "false", ok, skip)),
                ("documentation only, lint skipped", 1, ("true", "false", "skipped success", skip)),
                ("documentation only, unit skipped", 1, ("true", "false", "success skipped", skip)),
                ("documentation only, unit failed", 1, ("true", "false", "success failure", skip)),
                ("documentation only, lint cancelled", 1, ("true", "false", "cancelled success", skip)),
                ("documentation only, yet another job failed", 1, ("true", "false", ok, "failure skipped")),
                ("documentation only, yet another job was cancelled", 1, ("true", "false", ok, "skipped cancelled")),
                ("a full run, another job skipped", 1, ("true", "true", ok, "success skipped")),
                ("a full run, another job failed", 1, ("true", "true", ok, "success failure")),
                ("a full run, lint skipped", 1, ("true", "true", "skipped success", ok)),
                ("a full run, unit failed", 1, ("true", "true", "success failure", ok)),
                ("a tree that had passed, yet lint failed", 1, ("false", "false", "failure skipped", skip)),
                ("a tree that had passed, yet another job failed", 1, ("false", "false", skip, "skipped failure")),
                ("the run was cancelled", 1, ("true", "true", "cancelled cancelled", "cancelled cancelled")),
                ("verdict failed, so neither answer is given", 1, ("", "", skip, skip, "failure")),
                ("verdict was cancelled", 1, ("", "", skip, skip, "cancelled")),
                ("verdict was skipped", 1, ("", "", skip, skip, "skipped")),
                ("verdict failed after giving its answers", 1, ("false", "false", skip, skip, "failure")),
                ("verdict gave run alone", 1, ("true", "", ok, ok)),
                ("verdict gave full alone", 1, ("", "true", ok, ok))):
            with self.subTest(case):
                self.assertEqual(self.gate(*args), want)
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()

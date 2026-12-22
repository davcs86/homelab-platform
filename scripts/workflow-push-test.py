#!/usr/bin/env python3
"""Checks how the workflows that commit state do it: in the instance's repository, with the token the caller names (here the
`PUSH_TOKEN` PAT, confined to `production`) or else the workflow token, only when something changed, through
scripts/push-rebase.sh; pins, staging shell; and which callers may call them."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import instance  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, isolate, caller_path  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

WF = ROOT / ".github/workflows"
PUSHERS = {"deploy": "deploy", "init-secrets": "init", "node-admin": "run"}  # caller workflow -> the called workflow's job
REBASE = "scripts/push-rebase.sh "  # fetch, rebase and push in the instance's repository, retried
BRANCH = {"deploy": '"$GITHUB_REF_NAME"', "init-secrets": '"$GITHUB_REF_NAME"', "node-admin": "main"}  # node-admin checks out main
CI_KEY = str(instance.secrets_dir(Path()) / "ci-authkey.sops.yaml")  # instance-relative, as node-admin's play lists it
GUESTS = str(instance.inventory_dir(Path()) / "known_hosts_guests")
COMMITS = "inputs.action == 'mint-ci-key' || inputs.action == 'mint-key' || inputs.action == 'pin-host-key'"
PREFLIGHT = "The state token is set"
TOKEN = "${{ inputs.state_token_required && secrets.PUSH_TOKEN || '' }}"
# What may run before the pre-flight: the two checkouts, which change nothing.
CONDITIONS = {"deploy": "inputs.state_token_required", "init-secrets": "inputs.state_token_required",
              "node-admin": f"inputs.state_token_required && ({COMMITS})"}


def path(name):
    return WF / f"platform-{name}.yml"


def load(name):
    return yaml.safe_load(path(name).read_text())


def steps(name):
    return load(name)["jobs"][PUSHERS[name]]["steps"]


def step_by_id(name, sid):
    return next(s for s in steps(name) if s.get("id") == sid)


def push_step(name):
    return next(s for s in steps(name) if REBASE in s.get("run", ""))


def preflight(name):
    return next(s for s in steps(name) if s.get("name") == PREFLIGHT)


class Wiring(unittest.TestCase):
    def test_the_only_push_uses_the_state_token_after_staging(self):
        for name in PUSHERS:
            p = push_step(name)
            self.assertEqual(p["env"], {"STATE_TOKEN": TOKEN, "STATE_TOKEN_REQUIRED": "${{ inputs.state_token_required }}",
                                        "WORKFLOW_TOKEN": "${{ github.token }}"}, name)
            self.assertIn("steps.stage.outputs.changed == 'true'", p["if"], name)
            self.assertIn("github-push-token.md", p["run"], name)

    def test_every_push_uses_rebase(self):
        for name in PUSHERS:
            text = path(name).read_text()
            self.assertEqual(re.findall(r"\bgit\b[^\n]*\bpush\b", text), [], name)
            self.assertEqual(text.count(REBASE), 1, name)
            self.assertIn(f"{REBASE}{BRANCH[name]}\n", push_step(name)["run"], name)

    def test_no_secret_is_looked_up_by_a_computed_name(self):
        for f in WF.glob("*.yml"):
            self.assertNotIn("secrets[", f.read_text(), f.name)

    def test_the_named_token_is_checked_before_anything_changes(self):
        """Only the two checkouts precede it; an empty named secret is today's explicit error, before a play or a commit."""
        for name in PUSHERS:
            s = steps(name)
            at = s.index(preflight(name))
            self.assertEqual(at, 2, name)
            for before in s[:at]:
                self.assertEqual(list(before), ["uses", "with"], name)
                self.assertTrue(before["uses"].startswith("actions/checkout@"), name)
            pre = preflight(name)
            self.assertEqual(pre["if"], CONDITIONS[name], name)
            self.assertEqual(pre["env"], {"STATE_TOKEN": "${{ secrets.PUSH_TOKEN }}"}, name)
            for token, rc in (("", 1), ("TOKEN123", 0)):
                r = subprocess.run(["bash", "-e", "-c", pre["run"]], capture_output=True, text=True, check=False,
                                   env=child_env({"STATE_TOKEN": token}))
                self.assertEqual(r.returncode, rc, name)
                self.assertEqual("::error::main only accepts PRs: set the PUSH_TOKEN secret (docs/runbooks/github-push-token.md in the platform repository)" in r.stdout,
                                 rc == 1, name)
                self.assertNotIn("TOKEN123", r.stdout + r.stderr)

    def test_no_checkout_keeps_the_token_and_no_called_workflow_narrows_permissions(self):
        for name in PUSHERS:
            doc = load(name)
            self.assertNotIn("permissions", doc, name)  # the called workflow must not narrow what another caller grants
            self.assertNotIn("permissions", doc["jobs"][PUSHERS[name]], name)
            checkouts = [s for s in steps(name) if str(s.get("uses", "")).startswith("actions/checkout@")]
            self.assertEqual(len(checkouts), 2, name)
            for checkout in checkouts:
                self.assertIs(checkout["with"]["persist-credentials"], False, name)

    def test_no_app_token_action_remains(self):
        for f in WF.glob("*.yml"):
            self.assertNotIn("create-github-app-token", f.read_text(), f.name)
            self.assertNotIn("PUSH_APP", f.read_text(), f.name)

    def test_the_pat_is_read_only_by_the_workflows_that_commit_state(self):
        named = sorted(f.stem for f in WF.glob("*.yml") if "PUSH_TOKEN" in f.read_text())
        self.assertEqual(named, sorted(f"platform-{n}" for n in PUSHERS))
        for name in PUSHERS:  # the job that reads the token runs in the environment the caller names
            self.assertEqual(load(name)["jobs"][PUSHERS[name]]["environment"], "${{ inputs.environment }}", name)

    def test_deploy_still_records_state_after_a_failed_run(self):
        self.assertEqual(step_by_id("deploy", "stage")["if"], "always()")
        self.assertIn("always()", push_step("deploy")["if"])

    def test_node_admin_still_commits_what_a_minting_action_wrote_after_a_failed_step(self):
        self.assertEqual(step_by_id("node-admin", "stage")["if"], f"always() && ({COMMITS})")
        self.assertEqual(push_step("node-admin")["if"], "always() && steps.stage.outputs.changed == 'true'")

    def test_the_platforms_tree_is_checked_last_and_names_paths_only(self):
        for name in PUSHERS:
            last = steps(name)[-1]
            self.assertEqual((last["name"], last["if"]), ("The platform's tree is unchanged", "always()"), name)
            self.assertIn('changed="$(git status --porcelain)"', last["run"], name)
            with tempfile.TemporaryDirectory() as d:
                sh = lambda *a: subprocess.run(a, cwd=d, check=True, capture_output=True, text=True, env=child_env())  # noqa: E731
                sh("git", "init", "-q", "-b", "main")
                Path(d, "kept").write_text("x\n")
                sh("git", "add", "-A")
                sh("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
                run = lambda: subprocess.run(["bash", "-e", "-c", last["run"]], cwd=d, env=child_env(),  # noqa: E731
                                             capture_output=True, text=True, check=False)
                self.assertEqual((run().returncode, run().stdout), (0, ""), name)
                Path(d, "kept").write_text("SECRET-CONTENT\n")
                Path(d, "stray").write_text("SECRET-CONTENT\n")
                r = run()
                self.assertEqual(r.returncode, 1, name)
                self.assertEqual(r.stdout.splitlines()[1:], [" M kept", "?? stray"], name)
                self.assertNotIn("SECRET-CONTENT", r.stdout + r.stderr)


class PushStep(unittest.TestCase):
    """Runs the push script with a fake git first in PATH, to see exactly what it would push and where."""

    def run_push(self, name, token, required="true"):
        script = push_step(name)["run"]
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d, "git")
            fake.write_text('#!/bin/sh\necho "$*" >> "$FAKE_GIT_LOG"\n')
            fake.chmod(0o755)
            log = Path(d, "log")
            env = child_env({"PATH": f"{d}:{caller_path()}", "FAKE_GIT_LOG": str(log), "STATE_TOKEN": token, "STATE_TOKEN_REQUIRED": required,
                             "WORKFLOW_TOKEN": "WORKFLOW456", "GITHUB_REPOSITORY": "owner/repo", "GITHUB_REF_NAME": "the-branch",
                             "PLATFORM_INSTANCE_DIR": "/the/instance"})
            r = subprocess.run(["bash", "-e", "-c", script], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
            return r, (log.read_text().splitlines() if log.exists() else None)

    def pushed(self, calls):
        """The URL and refspec of the one push among the fake git's calls, all of them in the instance's repository."""
        self.assertTrue(all(c.startswith("-C /the/instance ") for c in calls), calls)
        (push,) = [c.split() for c in calls if " push " in c]
        return push[-2:]

    def test_pushes_head_to_the_current_branch_with_the_named_token_in_the_url_only(self):
        for name in PUSHERS:
            r, calls = self.run_push(name, "TOKEN123")
            self.assertEqual(r.returncode, 0, (name, r.stderr))
            branch = "main" if name == "node-admin" else "the-branch"
            self.assertEqual(self.pushed(calls), ["https://x-access-token:TOKEN123@github.com/owner/repo.git", f"HEAD:{branch}"], name)
            self.assertNotIn("TOKEN123", r.stdout + r.stderr)
            self.assertNotIn("WORKFLOW456", r.stdout + r.stderr)

    def test_a_named_token_that_is_empty_is_an_explicit_error_and_nothing_is_pushed(self):
        for name in PUSHERS:
            r, calls = self.run_push(name, "")
            self.assertEqual(r.returncode, 1, name)
            self.assertIn("::error::main only accepts PRs: set the PUSH_TOKEN secret", r.stdout)
            self.assertIsNone(calls, name)  # never the workflow token in its place

    def test_without_a_named_token_the_workflow_token_pushes(self):
        for name in PUSHERS:
            r, calls = self.run_push(name, "", required="false")
            self.assertEqual(r.returncode, 0, (name, r.stderr))
            self.assertEqual(self.pushed(calls)[0], "https://x-access-token:WORKFLOW456@github.com/owner/repo.git", name)
            self.assertNotIn("WORKFLOW456", r.stdout + r.stderr)


class StageStep(unittest.TestCase):
    """Runs each staging script in a throwaway repo, with the resolver and an instance in it: no change -> changed=false and
    exit 0; a change -> one commit and changed=true. files are the instance's paths, as functions of its directory.
    nested: the script runs in a second repository inside the first (the platform's tree), which must stay untouched."""

    def run_stage(self, name, files, env=None, change=True, nested=False, then=None, clean=True):
        script = re.sub(r"\$\{\{[^}]*\}\}", "X", step_by_id(name, "stage")["run"])
        with tempfile.TemporaryDirectory() as d:
            sh = lambda *a, cwd=d: subprocess.run(a, cwd=cwd, check=True, capture_output=True, text=True, env=child_env())  # noqa: E731
            sh("git", "init", "-q", "-b", "main")
            root = Path(d, "platform") if nested else Path(d)
            Path(root, "scripts").mkdir(parents=True)
            shutil.copy(ROOT / "scripts/instance.sh", Path(root, "scripts/instance.sh"))
            if nested:
                Path(d, ".gitignore").write_text("/platform/\n")
                sh("git", "init", "-q", "-b", "main", cwd=root)
                sh("git", "add", "-A", cwd=root)
                sh("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "platform", cwd=root)
            inst = Path(d, "inst")
            inst.mkdir()
            paths = [f(inst) for f in files]
            for p in paths:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("old\n")
            sh("git", "add", "-A")
            sh("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
            if change:
                paths[0].write_text("new\n")
            if then:
                then(inst)
            out = Path(d, "out")
            out.touch()
            r = subprocess.run(["bash", "-e", "-c", script], cwd=root,
                               env=child_env({"GITHUB_OUTPUT": str(out), "PLATFORM_INSTANCE_DIR": str(inst), **(env or {})}),
                               capture_output=True, text=True, check=False)
            commits = sh("git", "rev-list", "--count", "HEAD").stdout.strip()
            self.last_commit = sorted(sh("git", "show", "--name-status", "--format=", "HEAD").stdout.splitlines())
            self.left = sh("git", "status", "--porcelain", "--", str(inst)).stdout.splitlines()
            if then and clean:
                self.assertEqual(self.left, [], f"{name} left changes uncommitted")
            if nested:
                self.assertEqual(sh("git", "status", "--porcelain", cwd=root).stdout, "", name)
                self.assertEqual(sh("git", "rev-list", "--count", "HEAD", cwd=root).stdout.strip(), "1", name)
            return r, out.read_text().strip(), commits

    def named(self, *paths):
        """node-admin's list of the instance-relative paths its play wrote or removed, in a RUNNER_TEMP of its own."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        Path(d, "paths.txt").write_text("".join(f"{p}\n" for p in paths))
        return {"RUNNER_TEMP": d}

    def test_each_workflow_commits_only_when_its_file_changed(self):
        cases = {"init-secrets": [lambda i: instance.secrets_dir(i) / "platform.sops.yaml"],
                 "node-admin": [lambda i: instance.secrets_dir(i) / "ci-authkey.sops.yaml"],
                 "deploy": [lambda i: instance.vars_dir(i) / "generated.yml", lambda i: instance.inventory_dir(i) / "known_hosts",
                            lambda i: instance.secrets_dir(i) / "deploy-authkey.sops.yaml"]}
        env = {"FILL_MISSING": "false", **self.named(CI_KEY)}
        for name, files in cases.items():
            for nested in (False, True):
                r, out, commits = self.run_stage(name, files, env, change=True, nested=nested)
                self.assertEqual((r.returncode, out, commits), (0, "changed=true", "2"), (name, nested, r.stderr))
                r, out, commits = self.run_stage(name, files, env, change=False, nested=nested)
                self.assertEqual((r.returncode, out, commits), (0, "changed=false", "1"), (name, nested, r.stderr))

    def test_node_admin_stages_exactly_the_files_its_play_names(self):
        joins = instance.secrets_dir(Path()) / "nodes/pve/join"
        join, old, known = str(joins / "db.sops.yaml"), str(joins / "old.sops.yaml"), GUESTS

        def play(inst):
            (inst / join).parent.mkdir(parents=True, exist_ok=True)
            (inst / join).write_text("new\n")
            (inst / old).unlink()
            (inst / known).write_text("new\n")  # changed, but not named by this run
        files = [lambda i: i / CI_KEY, lambda i: i / old, lambda i: i / known]
        r, out, commits = self.run_stage("node-admin", files, self.named(CI_KEY, join, old),
                                         change=True, then=play, clean=False)
        self.assertEqual((r.returncode, out, commits), (0, "changed=true", "2"), r.stderr)
        self.assertEqual(self.last_commit, sorted([f"A\tinst/{join}", f"D\tinst/{old}", f"M\tinst/{CI_KEY}"]))
        self.assertEqual(self.left, [f" M inst/{known}"])
        r, out, commits = self.run_stage("node-admin", files, self.named(), change=True)
        self.assertEqual((r.returncode, out, commits), (0, "changed=false", "1"), r.stderr)  # nothing named, nothing staged

    def test_init_secrets_commits_the_home_and_tenants_files_with_the_platforms(self):
        def generate(inst):
            d = instance.secrets_dir(inst)
            for n in ("platform", "home", "tenants/a"):
                (d / f"{n}.sops.yaml").parent.mkdir(exist_ok=True)
                (d / f"{n}.sops.yaml").write_text("new\n")
        r, out, commits = self.run_stage("init-secrets", [lambda i: instance.secrets_dir(i) / "platform.sops.yaml"],
                                         {"FILL_MISSING": "false"}, change=False, then=generate)
        self.assertEqual((r.returncode, out, commits), (0, "changed=true", "2"), r.stderr)

    def test_deploy_ignores_state_files_that_do_not_exist(self):
        r, out, _ = self.run_stage("deploy", [lambda i: instance.vars_dir(i) / "generated.yml"], change=False)
        self.assertEqual((r.returncode, out), (0, "changed=false"))

    def test_fill_missing_gets_its_own_commit_message(self):
        script = step_by_id("init-secrets", "stage")["run"]
        self.assertIn("add missing generated credentials", script)


class PushRebase(unittest.TestCase):
    """scripts/push-rebase.sh against a real remote (a bare repository the token URL is rewritten to): another pusher's
    commit lands first and this one is rebased onto it; a conflict stops without pushing; a refused push is tried 4 times."""

    URL = "https://x-access-token:TOKEN123@github.com/owner/repo.git"

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.remote = self.d / "remote.git"
        (self.d / "bin").mkdir()
        Path(self.d, "bin/sleep").write_text('#!/bin/sh\necho "$1" >> "$SLEPT"\n')
        Path(self.d, "bin/sleep").chmod(0o755)
        self.git("init", "-q", "--bare", "-b", "main", str(self.remote))
        self.ours, self.theirs = self.clone("ours"), self.clone("theirs")
        self.commit(self.ours, "base", "x\n")
        self.git("-C", str(self.ours), "push", "-q", str(self.remote), "HEAD:main")
        self.git("-C", str(self.theirs), "pull", "-q", str(self.remote), "main")

    def git(self, *args):
        return subprocess.run(["git", *args], check=True, capture_output=True, text=True, env=child_env()).stdout

    def clone(self, name):
        self.git("init", "-q", "-b", "main", str(self.d / name))
        return self.d / name

    def commit(self, repo, path, text):
        Path(repo, path).write_text(text)
        self.git("-C", str(repo), "add", path)
        self.git("-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", path)

    def push_rebase(self, path=None):
        env = child_env({"PATH": f"{self.d / 'bin'}:{path or caller_path()}", "SLEPT": str(self.d / "slept"), "GIT_TOKEN": "TOKEN123",
                         "GITHUB_REPOSITORY": "owner/repo", "PLATFORM_INSTANCE_DIR": str(self.ours),
                         "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{self.remote}.insteadOf", "GIT_CONFIG_VALUE_0": self.URL})
        return subprocess.run([str(ROOT / "scripts/push-rebase.sh"), "main"], cwd=ROOT, env=env, capture_output=True, text=True, check=False)

    def remote_log(self):
        return self.git("--git-dir", str(self.remote), "log", "--format=%s", "main").split()

    def test_rebases_onto_what_another_pusher_committed(self):
        self.commit(self.theirs, "theirs", "t\n")
        self.git("-C", str(self.theirs), "push", "-q", str(self.remote), "HEAD:main")
        self.commit(self.ours, "ours", "o\n")
        Path(self.ours, "base").write_text("not staged\n")  # an unrelated change in the worktree stays as it was
        r = self.push_rebase()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.remote_log(), ["ours", "theirs", "base"])
        self.assertEqual(Path(self.ours, "base").read_text(), "not staged\n")
        self.assertNotIn("TOKEN123", r.stdout + r.stderr)

    def test_a_conflict_pushes_nothing_and_leaves_no_rebase_behind(self):
        self.commit(self.theirs, "same", "t\n")
        self.git("-C", str(self.theirs), "push", "-q", str(self.remote), "HEAD:main")
        self.commit(self.ours, "same", "o\n")
        r = self.push_rebase()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("::error::", r.stdout)
        self.assertEqual(self.remote_log(), ["same", "base"])
        self.assertFalse((self.ours / ".git/rebase-merge").exists() or (self.ours / ".git/rebase-apply").exists())
        self.assertFalse((self.d / "slept").exists())  # a conflict is not retried
        self.assertNotIn("TOKEN123", r.stdout + r.stderr)

    def test_a_refused_push_is_tried_four_times_with_backoff(self):
        fake = self.d / "bin/git"
        real = shutil.which("git", path=caller_path())
        fake.write_text(f'#!/bin/sh\ncase " $* " in *" push "*) echo push >> "$SLEPT"; exit 1 ;; esac\nexec {real} "$@"\n')
        fake.chmod(0o755)
        self.commit(self.ours, "ours", "o\n")
        r = self.push_rebase()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual((self.d / "slept").read_text().split(), ["push", "5", "push", "10", "push", "20", "push"])
        self.assertIn("::error::", r.stdout)
        self.assertEqual(self.remote_log(), ["base"])


ADD_GUEST = "add-guest.yml"
NODE_ADMIN_CALL = "o/homelab-platform/.github/workflows/platform-node-admin.yml@" + "a" * 40
HOME_CALL = "o/homelab-proxmox/.github/workflows/home-{}.yml@" + "b" * 40
PUSHER_CALL = re.compile(r"/platform-(deploy|init-secrets|node-admin)\.yml@|^\./\.github/workflows/platform-(deploy|init-secrets|node-admin)\.yml$")
ADMITTED = re.compile(r"^([\w.-]+/[\w.-]+/\.github/workflows/platform-node-admin\.yml@\S+|\./\.github/workflows/platform-node-admin\.yml"
                      r"|[\w.-]+/homelab-proxmox/\.github/workflows/home-[\w.-]+\.yml@\S+)$")


def caller_problems(directory):
    """Callers of a workflow that commits state: each named after the one it calls, or add-guest, whose jobs call only
    node-admin or homelab-proxmox's home-* workflows and set no concurrency (a pending run would be cancelled)."""
    problems = []
    for f in sorted(Path(directory).glob("*.yml")):
        doc = yaml.safe_load(f.read_text()) or {}
        jobs = doc.get("jobs") or {}
        called = {n: str(j.get("uses", "")) for n, j in jobs.items()}
        pushers = {m[1] or m[2] for m in map(PUSHER_CALL.search, called.values()) if m}
        if not pushers:
            continue
        if f.name != ADD_GUEST:
            if pushers != {f.stem}:
                problems.append(f"{f.name}: calls {', '.join(sorted(pushers))}, which commit state; only a caller of the same name or add-guest may")
            continue
        if "concurrency" in doc:
            problems.append(f"{f.name}: sets concurrency")
        for n, j in jobs.items():
            if "concurrency" in j:
                problems.append(f"{f.name}: job {n} sets concurrency")
            if not ADMITTED.match(called[n]):
                problems.append(f"{f.name}: job {n} calls {called[n] or 'no workflow'}, not node-admin or a homelab-proxmox home-* workflow")
    return problems


class Callers(unittest.TestCase):
    def problems(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, doc in files.items():
                Path(d, name).write_text(yaml.safe_dump(doc))
            return caller_problems(d)

    def add_guest(self, **jobs):
        default = {"facts": {"uses": HOME_CALL.format("guest-facts")},
                   "mint": {"needs": "facts", "uses": NODE_ADMIN_CALL, "with": {"action": "mint-key"}, "secrets": "inherit"},
                   "create": {"needs": "mint", "uses": HOME_CALL.format("proxmox-apply")},
                   "pin": {"needs": "create", "uses": NODE_ADMIN_CALL, "with": {"action": "pin-host-key"}, "secrets": "inherit"},
                   "play": {"needs": "pin", "uses": HOME_CALL.format("guest")}}
        return {ADD_GUEST: {"name": "add-guest", "on": {"workflow_dispatch": None}, "jobs": {**default, **jobs}}}

    def test_the_instances_callers(self):
        self.assertEqual(caller_problems(instance.instance_dir() / ".github/workflows"), [])

    def test_add_guest_caller_admitted(self):
        self.assertEqual(self.problems(self.add_guest()), [])
        same = {f"{n}.yml": {"jobs": {n: {"uses": f"o/p/.github/workflows/platform-{n}.yml@{'a' * 40}"}}} for n in PUSHERS}
        self.assertEqual(self.problems(same), [])
        local = {"node-admin.yml": {"jobs": {"x": {"uses": "./.github/workflows/platform-node-admin.yml"}}}}
        self.assertEqual(self.problems(local), [])
        verified = {"deploy.yml": {"jobs": {"deploy": {"uses": NODE_ADMIN_CALL.replace("node-admin", "deploy")},
                                             "verify": {"needs": "deploy", "uses": NODE_ADMIN_CALL.replace("node-admin", "verify")}}}}
        self.assertEqual(self.problems(verified), [])  # verify commits nothing: deploy's caller may call it in a second job

    def test_add_guest_rejects_other_jobs(self):
        for job in ({"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}]},
                    {"uses": NODE_ADMIN_CALL.replace("node-admin", "deploy")},
                    {"uses": HOME_CALL.format("guest").replace("homelab-proxmox", "homelab-other")},
                    {"uses": "o/homelab-proxmox/.github/workflows/other.yml@" + "b" * 40}):
            with self.subTest(job=job):
                (problem,) = self.problems(self.add_guest(extra=job))
                self.assertIn("add-guest.yml: job extra calls", problem)
        (problem,) = self.problems({"verify.yml": {"jobs": {"x": {"uses": NODE_ADMIN_CALL}}}})
        self.assertIn("verify.yml: calls node-admin", problem)

    def test_add_guest_rejects_concurrency(self):
        doc = self.add_guest()
        doc[ADD_GUEST]["concurrency"] = {"group": "deploy-edge", "cancel-in-progress": False}
        self.assertEqual(self.problems(doc), ["add-guest.yml: sets concurrency"])
        doc = self.add_guest(mint={"uses": NODE_ADMIN_CALL, "concurrency": "deploy-edge"})
        self.assertEqual(self.problems(doc), ["add-guest.yml: job mint sets concurrency"])


if __name__ == "__main__":
    unittest.main()

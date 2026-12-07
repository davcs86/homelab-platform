#!/usr/bin/env python3
"""Checks how the workflows that commit state do it: in the instance's repository, with the token the caller names (here the
`PUSH_TOKEN` PAT, confined to `production`) or else the workflow token, only when something changed; pins, staging shell."""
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
PUSH = 'git -C "$PLATFORM_INSTANCE_DIR" push '  # in the instance's repository, wherever the step runs
PREFLIGHT = "The state token is set"
TOKEN = "${{ inputs.state_token_required && secrets.PUSH_TOKEN || '' }}"
# What may run before the pre-flight: the two checkouts, which change nothing.
CONDITIONS = {"deploy": "inputs.state_token_required", "init-secrets": "inputs.state_token_required",
              "node-admin": "inputs.state_token_required && inputs.action == 'mint-ci-key'"}


def path(name):
    return WF / f"platform-{name}.yml"


def load(name):
    return yaml.safe_load(path(name).read_text())


def caller(name):
    doc = yaml.safe_load((WF / f"{name}.yml").read_text())
    (job,) = doc["jobs"].values()
    return job


def steps(name):
    return load(name)["jobs"][PUSHERS[name]]["steps"]


def step_by_id(name, sid):
    return next(s for s in steps(name) if s.get("id") == sid)


def push_step(name):
    return next(s for s in steps(name) if PUSH in s.get("run", ""))


def preflight(name):
    return next(s for s in steps(name) if s.get("name") == PREFLIGHT)


class Wiring(unittest.TestCase):
    def test_the_only_push_uses_the_state_token_after_staging(self):
        for name in PUSHERS:
            text = path(name).read_text()
            self.assertNotIn("git push origin", text, name)
            self.assertEqual(len(re.findall(r"\bgit\b[^\n]*\bpush ", text)), 1, name)
            self.assertEqual(text.count(PUSH), 1, name)
            p = push_step(name)
            self.assertEqual(p["env"], {"STATE_TOKEN": TOKEN, "STATE_TOKEN_REQUIRED": "${{ inputs.state_token_required }}",
                                        "WORKFLOW_TOKEN": "${{ github.token }}"}, name)
            self.assertIn("steps.stage.outputs.changed == 'true'", p["if"], name)
            self.assertIn("github-push-token.md", p["run"], name)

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

    @unittest.skipUnless((WF / "deploy.yml").exists(), "the callers are the owner's")
    def test_the_default_token_cannot_push_and_no_checkout_keeps_it(self):
        for name in PUSHERS:
            self.assertEqual(caller(name)["permissions"], {"contents": "read"}, name)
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

    @unittest.skipUnless((WF / "deploy.yml").exists(), "the callers are the owner's")
    def test_the_pat_is_read_only_by_the_workflows_that_commit_state_and_required_only_for_production(self):
        named = sorted(f.stem for f in WF.glob("*.yml") if "PUSH_TOKEN" in f.read_text())
        self.assertEqual(named, sorted(f"platform-{n}" for n in PUSHERS))
        for name in PUSHERS:
            job = caller(name)
            self.assertIs(job["with"]["state_token_required"], True, name)
            self.assertEqual(job["with"]["environment"], "production", name)
            self.assertEqual(job["secrets"], "inherit", name)
        for name in PUSHERS:  # the job that reads the token runs in the environment the caller names
            self.assertEqual(load(name)["jobs"][PUSHERS[name]]["environment"], "${{ inputs.environment }}", name)

    def test_deploy_still_records_state_after_a_failed_run(self):
        self.assertEqual(step_by_id("deploy", "stage")["if"], "always()")
        self.assertIn("always()", push_step("deploy")["if"])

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
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$FAKE_GIT_LOG"\n')
            fake.chmod(0o755)
            log = Path(d, "log")
            env = child_env({"PATH": f"{d}:{caller_path()}", "FAKE_GIT_LOG": str(log), "STATE_TOKEN": token, "STATE_TOKEN_REQUIRED": required,
                             "WORKFLOW_TOKEN": "WORKFLOW456", "GITHUB_REPOSITORY": "owner/repo", "GITHUB_REF_NAME": "main",
                             "PLATFORM_INSTANCE_DIR": "/the/instance"})
            r = subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True, text=True, check=False)
            return r, (log.read_text().split() if log.exists() else None)

    def test_pushes_head_to_the_current_branch_with_the_named_token_in_the_url_only(self):
        for name in PUSHERS:
            r, argv = self.run_push(name, "TOKEN123")
            self.assertEqual(r.returncode, 0, (name, r.stderr))
            self.assertEqual(argv, ["-C", "/the/instance", "push", "https://x-access-token:TOKEN123@github.com/owner/repo.git", "HEAD:main"], name)
            self.assertNotIn("TOKEN123", r.stdout + r.stderr)
            self.assertNotIn("WORKFLOW456", r.stdout + r.stderr)

    def test_a_named_token_that_is_empty_is_an_explicit_error_and_nothing_is_pushed(self):
        for name in PUSHERS:
            r, argv = self.run_push(name, "")
            self.assertEqual(r.returncode, 1, name)
            self.assertIn("::error::main only accepts PRs: set the PUSH_TOKEN secret", r.stdout)
            self.assertIsNone(argv, name)  # never the workflow token in its place

    def test_without_a_named_token_the_workflow_token_pushes(self):
        for name in PUSHERS:
            r, argv = self.run_push(name, "", required="false")
            self.assertEqual(r.returncode, 0, (name, r.stderr))
            self.assertEqual(argv, ["-C", "/the/instance", "push", "https://x-access-token:WORKFLOW456@github.com/owner/repo.git", "HEAD:main"], name)
            self.assertNotIn("WORKFLOW456", r.stdout + r.stderr)


class StageStep(unittest.TestCase):
    """Runs each staging script in a throwaway repo, with the resolver and an instance in it: no change -> changed=false and
    exit 0; a change -> one commit and changed=true. files are the instance's paths, as functions of its directory.
    nested: the script runs in a second repository inside the first (the platform's tree), which must stay untouched."""

    def run_stage(self, name, files, env=None, change=True, nested=False, then=None):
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
            if then:
                self.assertEqual(sh("git", "status", "--porcelain", "--", str(inst)).stdout, "", f"{name} left changes uncommitted")
            if nested:
                self.assertEqual(sh("git", "status", "--porcelain", cwd=root).stdout, "", name)
                self.assertEqual(sh("git", "rev-list", "--count", "HEAD", cwd=root).stdout.strip(), "1", name)
            return r, out.read_text().strip(), commits

    def test_each_workflow_commits_only_when_its_file_changed(self):
        cases = {"init-secrets": [lambda i: instance.secrets_dir(i) / "platform.sops.yaml"],
                 "node-admin": [lambda i: instance.secrets_dir(i) / "ci-authkey.sops.yaml"],
                 "deploy": [lambda i: instance.vars_dir(i) / "generated.yml", lambda i: instance.inventory_dir(i) / "known_hosts",
                            lambda i: instance.secrets_dir(i) / "deploy-authkey.sops.yaml"]}
        for name, files in cases.items():
            for nested in (False, True):
                r, out, commits = self.run_stage(name, files, {"FILL_MISSING": "false"}, change=True, nested=nested)
                self.assertEqual((r.returncode, out, commits), (0, "changed=true", "2"), (name, nested, r.stderr))
                r, out, commits = self.run_stage(name, files, {"FILL_MISSING": "false"}, change=False, nested=nested)
                self.assertEqual((r.returncode, out, commits), (0, "changed=false", "1"), (name, nested, r.stderr))

    def test_init_secrets_commits_the_split_with_the_tenants_files(self):
        def split(inst):
            d = instance.secrets_dir(inst)
            (d / "edge.sops.yaml").unlink()
            for n in ("platform", "home", "tenants/a"):
                (d / f"{n}.sops.yaml").parent.mkdir(exist_ok=True)
                (d / f"{n}.sops.yaml").write_text("new\n")
        r, out, commits = self.run_stage("init-secrets", [lambda i: instance.secrets_dir(i) / "edge.sops.yaml"],
                                         {"FILL_MISSING": "false", "SPLIT": "true"}, change=False, then=split)
        self.assertEqual((r.returncode, out, commits), (0, "changed=true", "2"), r.stderr)

    def test_deploy_ignores_state_files_that_do_not_exist(self):
        r, out, _ = self.run_stage("deploy", [lambda i: instance.vars_dir(i) / "generated.yml"], change=False)
        self.assertEqual((r.returncode, out), (0, "changed=false"))

    def test_fill_missing_gets_its_own_commit_message(self):
        script = step_by_id("init-secrets", "stage")["run"]
        self.assertIn("add missing generated credentials", script)


if __name__ == "__main__":
    unittest.main()

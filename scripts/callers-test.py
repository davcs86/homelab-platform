#!/usr/bin/env python3
"""Checks the workflows as callers and called: thin callers that pin one platform commit, called workflows that check out
the caller's tree and the platform's, the confirmation that precedes any secret, and where the composite actions look."""
import hashlib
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
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

ACTIONS = ROOT / ".github/actions"
WF = ROOT / ".github/workflows"
OWN = {"ci.yml", "release.yml"}  # the platform's own workflows: not an instance's callers, and never called
CI_CONCURRENCY = {"group": "${{ github.workflow }}-${{ github.event.pull_request.number || github.sha }}",
                  "cancel-in-progress": "${{ github.event_name == 'pull_request' }}"}
CALLED = sorted(p.name for p in WF.glob("platform-*.yml"))
HOME_CALLED = sorted(p.name for p in WF.glob("home-*.yml"))  # the home side's, checked by scripts/home-callers-test.py
CALLERS = sorted(p.name for p in WF.glob("*.yml") if p.name not in OWN and p.name not in CALLED + HOME_CALLED)
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
PLATFORM = {"repository": "${{ job.workflow_repository || github.repository }}", "ref": "${{ job.workflow_sha || 'unresolved-platform-commit' }}",
            "path": "platform", "persist-credentials": False}
CONFIRM = "The confirmation is the edge host's name"
SHA_A, SHA_B = "a" * 40, "b" * 40
MODES = ("tailnet", "plan", "provision", "bootstrap")
MODE_WORDS = "tailnet, plan, provision or bootstrap"
# The step that refuses a ref the caller did not allow, and the first job of each workflow that reads a secret, which holds it.
REF_GUARD = {"name": "The caller's ref is one that allowed_refs lists", "env": {"REF": "${{ github.ref }}", "ALLOWED_REFS": "${{ inputs.allowed_refs }}"},
             "shell": "bash", "run": "scripts/allowed-ref.sh"}
GUARDED = {"platform-backup-drill.yml": "ref", "platform-bump-platform.yml": "ref", "platform-bump-tenants.yml": "ref", "platform-deploy.yml": "confirm",
           "platform-init-secrets.yml": "ref", "platform-node-admin.yml": "confirm", "platform-verify.yml": "ref"}
PLAN = "Plan - site.yml in check mode; the report names tasks, never values"
PLAN_GUARD = "A plan leaves the platform's tree and the instance unchanged"


def workflow(name):
    return yaml.safe_load((WF / name).read_text())


def reads_a_secret(name):
    """Whether the caller must pass its secrets: secrets.GITHUB_TOKEN is the workflow token, there without being passed."""
    return re.search(r"\bsecrets(\[|\.(?!GITHUB_TOKEN\b))", (WF / name).read_text()) is not None


def caller_text(uses, given=None):
    return yaml.safe_dump({"name": "x", "on": {"workflow_dispatch": None}, "jobs": {"x": {"uses": uses, "with": given or {}}}})


def run_callers(directory):
    return subprocess.run([sys.executable, str(ROOT / "scripts/check_instance.py"), "callers", str(directory)], cwd=ROOT,
                          env=child_env({"PLATFORM_INSTANCE_DIR": str(instance.instance_dir())}), capture_output=True, text=True, check=False)


INSTANCE_STEP = "Instance directory for the later steps (scripts/instance.sh)"
PLATFORM_STEP = "This repository's root, its requirements file and the hash of its collection pins"
SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"


def action(name):
    return yaml.safe_load((ACTIONS / name / "action.yml").read_text())


def action_step(name, step):
    return next(s for s in action(name)["runs"]["steps"] if s.get("name") == step)


class Actions(unittest.TestCase):
    """A workflow that runs for another repository loads these from the platform's checkout, not from the workspace root."""

    def test_neither_action_reads_the_workspace_or_nests_a_local_action(self):
        for name in ("setup", "instance"):
            text = (ACTIONS / name / "action.yml").read_text()
            self.assertNotIn("GITHUB_WORKSPACE", text, name)
            self.assertNotIn("github.workspace", text, name)
            for s in action(name)["runs"]["steps"]:
                self.assertFalse(str(s.get("uses", "")).startswith("./"), (name, s))
                if "run" in s:
                    self.assertEqual(s.get("shell"), "bash", (name, s.get("name")))
                    self.assertNotIn("working-directory", s, (name, s.get("name")))

    def test_the_setup_action_repeats_the_instance_action(self):
        self.assertEqual(action_step("setup", INSTANCE_STEP), action_step("instance", INSTANCE_STEP))
        steps = [s.get("name", s.get("run", s.get("uses"))) for s in action("setup")["runs"]["steps"]]
        install = next(s for s in steps if "pip install" in s)
        self.assertEqual(install, 'pip install --require-hashes -r "$REQUIREMENTS_FILE"')
        self.assertLess(steps.index(install), steps.index(INSTANCE_STEP))

    def test_the_setup_action_caches_pip_and_the_collections_by_its_own_repositorys_files(self):
        """Keys come from this repository's requirements, never the workspace's: a caller's own requirements files change nothing."""
        steps = action("setup")["runs"]["steps"]
        root, python, pip, cache, galaxy = steps[:5]
        self.assertEqual((root["name"], root["id"]), (PLATFORM_STEP, "platform"))
        self.assertEqual(python["uses"], SETUP_PYTHON)
        self.assertEqual(root["env"], {"REQUIREMENTS": "${{ inputs.requirements }}"})
        self.assertEqual(python["with"], {"python-version": "3.13", "cache": "pip",
                                          "cache-dependency-path": "${{ steps.platform.outputs.requirements }}"})
        self.assertEqual((pip["env"], pip["run"]), ({"REQUIREMENTS_FILE": "${{ steps.platform.outputs.requirements }}"},
                                                    'pip install --require-hashes -r "$REQUIREMENTS_FILE"'))
        self.assertRegex(cache["uses"], r"^actions/cache@[0-9a-f]{40}$")
        self.assertEqual((cache["id"], cache["with"]), ("collections", {"path": "${{ steps.platform.outputs.root }}/collections",
                                                                        "key": "collections-${{ steps.platform.outputs.collections }}"}))
        self.assertEqual((galaxy["if"], galaxy["run"]), ("steps.collections.outputs.cache-hit != 'true'",
                                                         'cd "$GITHUB_ACTION_PATH/../../.." && scripts/install-collections.sh'))
        self.assertEqual([s for s in steps if "install-collections" in s.get("run", "")], [galaxy])
        self.assertIn(" -p collections ", (ROOT / "scripts/install-collections.sh").read_text())  # the directory cached

    def platform_step(self, d, ws, where, requirements):
        """The action's first step for a platform at `where` in the workspace `ws`: (rc, what it wrote to GITHUB_OUTPUT, stdout)."""
        out = Path(d, "out")
        out.write_text("")
        # as the runner spells a local action's path: the workspace, then the `uses` value
        env = child_env({"GITHUB_ACTION_PATH": f"{ws}/./{where.relative_to(ws) / '.github/actions/setup'}", "GITHUB_OUTPUT": str(out),
                         "REQUIREMENTS": requirements})
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", action_step("setup", PLATFORM_STEP)["run"]],
                           cwd=ws, env=env, capture_output=True, text=True, check=False)
        return r.returncode, out.read_text(), r.stdout + r.stderr

    def test_the_cache_paths_and_key_resolve_from_a_platform_inside_the_callers_checkout(self):
        """The root is a path without `..` (the cache actions' glob refuses one); the key is the hash of the platform's own requirements.yml."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d).resolve() / "ws"
            for root, text in ((ws, "caller's\n"), (ws / "platform", "platform's\n")):
                (root / ".github/actions/setup").mkdir(parents=True)
                (root / "requirements.yml").write_text(text)
            for where in (ws / "platform", ws):
                for requirements, file in (("deploy", "requirements.txt"), ("dev", "requirements-dev.txt")):
                    with self.subTest(where=where.name, requirements=requirements):
                        rc, out, said = self.platform_step(d, ws, where, requirements)
                        self.assertEqual(rc, 0, said)
                        digest = hashlib.sha256((where / "requirements.yml").read_bytes()).hexdigest()
                        self.assertEqual(out, f"root={where}\nrequirements={where}/{file}\ncollections={digest}\n")

    def test_the_setup_action_installs_the_deploys_packages_unless_asked_for_dev(self):
        """A job that holds a deploy's secrets gets no linter by saying nothing; any other value stops before pip."""
        self.assertEqual(action("setup")["inputs"]["requirements"]["default"], "deploy")
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d).resolve() / "ws"
            (ws / ".github/actions/setup").mkdir(parents=True)
            (ws / "requirements.yml").write_text("x\n")
            for value in ("", "all", "requirements-dev.txt", "dev "):
                with self.subTest(value=value):
                    rc, out, said = self.platform_step(d, ws, ws, value)
                    self.assertEqual((rc, out), (1, ""), said)
                    self.assertIn(f"::error::setup: requirements is deploy or dev, not '{value}'", said)
        for name in CALLED:  # the reusable workflows run for an instance: none asks for dev
            for job in workflow(name)["jobs"].values():
                for s in job["steps"]:
                    if str(s.get("uses", "")).endswith("/.github/actions/setup"):
                        self.assertNotIn("requirements", s.get("with", {}), name)
            self.assertNotIn("requirements-dev.txt", (WF / name).read_text(), name)
        for job in workflow("ci.yml")["jobs"].values():  # the platform's own CI runs tests and linters
            for s in job.get("steps", []):
                if s.get("uses") == "./.github/actions/setup":
                    self.assertEqual(s["with"], {"requirements": "dev"})

    def test_pins_are_read_from_the_actions_own_repository(self):
        for step in ("sops (pinned, checksum-verified)", "tailscale (pinned, checksum-verified)"):
            run = action_step("setup", step)["run"]
            self.assertIn('pin="$GITHUB_ACTION_PATH/../../../scripts/pin.sh"\n', run)
            self.assertEqual(run.count("pin.sh"), 1, step)
            self.assertNotIn("versions.yml", run, step)

    def test_the_instance_lines_resolve_from_a_platform_inside_the_callers_checkout(self):
        """The caller's tree at the root, the platform beneath it in platform/: the instance is the caller's, by either spelling."""
        script = action_step("instance", INSTANCE_STEP)["run"]
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d).resolve() / "ws"
            for root in (ws, ws / "platform"):
                (root / "scripts").mkdir(parents=True)
                (root / ".github/actions/instance").mkdir(parents=True)
                shutil.copy(ROOT / "scripts/instance.sh", root / "scripts/instance.sh")
                instance.inventory_dir(root / instance.DEFAULT).mkdir(parents=True)
            for where, value, want in ((ws / "platform", f"../{instance.DEFAULT}", ws / instance.DEFAULT), (ws / "platform", "../.", ws),
                                       (ws / "platform", None, ws / "platform" / instance.DEFAULT), (ws, None, ws / instance.DEFAULT)):
                with self.subTest(where=where.name, value=value):
                    out = Path(d, "env")
                    out.write_text("")
                    env = child_env({"GITHUB_ACTION_PATH": str(where / ".github/actions/instance"), "GITHUB_ENV": str(out)})
                    if value is not None:
                        env["PLATFORM_INSTANCE_DIR"] = value
                    r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=ws, env=env,
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(out.read_text(), f"PLATFORM_INSTANCE_DIR={want}\nANSIBLE_INVENTORY={instance.inventory_file(want)}\n")


class Callers(unittest.TestCase):
    def test_this_repository_runs_no_caller(self):
        """The owner's callers live in the private config repository only, so a second repository never deploys the same host."""
        self.assertEqual(CALLERS, [])

    def test_every_job_that_runs_steps_has_a_timeout(self):
        """Without one a hung job holds a runner for GitHub's 360 minutes; a job that calls a workflow cannot carry one."""
        for f in sorted(WF.glob("*.yml")):
            for name, j in workflow(f.name)["jobs"].items():
                if "uses" not in j:
                    with self.subTest(workflow=f.name, job=name):
                        self.assertIsInstance(j.get("timeout-minutes"), int)

    def test_no_checkout_leaves_the_token_in_the_clone(self):
        """A push here goes through scripts/push-rebase.sh with its own token; no later step may find one in .git/config."""
        for f in sorted(WF.glob("*.yml")):
            for name, j in workflow(f.name)["jobs"].items():
                for i, step in enumerate(j.get("steps", [])):
                    if str(step.get("uses", "")).startswith("actions/checkout@"):
                        with self.subTest(workflow=f.name, job=name, step=i):
                            self.assertIs(step.get("with", {}).get("persist-credentials"), False)

    def test_node_admins_summary_takes_the_action_from_the_environment(self):
        (step,) = [x for x in workflow("platform-node-admin.yml")["jobs"]["run"]["steps"] if x.get("name") == "Summary"]
        self.assertNotIn("${{", step["run"])
        self.assertEqual(step["env"], {"IN_ACTION": "${{ inputs.action }}"})

    def test_ci_cancels_only_a_pull_requests_previous_run(self):
        self.assertEqual(workflow("ci.yml")["concurrency"], CI_CONCURRENCY)

    def test_ci_calls_exactly_the_check_instance_workflow_on_the_example(self):
        """A local call, so it is the workflow of the commit under test; the inputs are the ones the example can pass."""
        calls = {f"{f}:{name}": job for f in sorted(OWN) for name, job in workflow(f)["jobs"].items() if "uses" in job}
        self.assertEqual(list(calls), ["ci.yml:check-instance"])
        (job,) = calls.values()
        self.assertEqual(job["uses"], "./.github/workflows/platform-check-instance.yml")
        self.assertEqual(job["with"], {"instance_path": "examples/instance", "start_images": False, "require_rules": False})
        self.assertEqual(set(job["with"]) - set(workflow("platform-check-instance.yml")[True]["workflow_call"]["inputs"]), set())
        self.assertFalse({"secrets", "permissions"} & set(job))
        r = run_callers(WF)
        self.assertEqual((r.returncode, r.stdout), (0, "1 caller(s) at this repository@${{ github.sha }}\n"), r.stderr)

    def test_reusable_workflows_run_at_the_commit_their_caller_pins(self):
        self.assertEqual(CALLED, [f"platform-{n}.yml" for n in ("backup-drill", "bump-platform", "bump-tenants", "check-instance", "deploy", "init-secrets", "node-admin", "scan-images",
                                                               "verify")])
        for name in CALLED:
            doc = workflow(name)
            with self.subTest(called=name):
                self.assertEqual(set(doc[True]), {"workflow_call"})
                inputs = doc[True]["workflow_call"]["inputs"]
                self.assertFalse({"platform_ref", "platform_repository"} & set(inputs))
                self.assertEqual((inputs["instance_path"]["type"], inputs["instance_path"]["default"]), ("string", "."))
                self.assertNotIn("secrets", doc[True]["workflow_call"])
                text = (WF / name).read_text()
                for banned in ("inputs.platform_ref", "inputs.platform_repository", "github.workflow_sha", "github.workflow_ref", "github.action_ref", "GITHUB_WORKSPACE", "github.workspace"):
                    self.assertNotIn(banned, text)

    def test_two_trees_are_checked_out(self):
        """Every job: the caller's tree at the root, the platform at platform/ at the commit the workflow file is at, run steps starting there."""
        for name in CALLED:
            for job_name, job in workflow(name)["jobs"].items():
                with self.subTest(called=name, job=job_name):
                    first, second = job["steps"][:2]
                    self.assertEqual(first["uses"], CHECKOUT)
                    newest = name == "platform-node-admin.yml"  # its jobs build on what earlier ones of a chain committed
                    self.assertLessEqual(set(first.get("with", {})), {"persist-credentials", "ref"} if newest else {"persist-credentials"})
                    self.assertEqual(first.get("with", {}).get("ref", "main"), "main")
                    self.assertEqual((second["uses"], second["with"]), (CHECKOUT, PLATFORM))
                    self.assertEqual([s.get("uses") for s in job["steps"]].count(CHECKOUT), 2)
                    self.assertEqual(job["defaults"], {"run": {"working-directory": "platform"}})
                    self.assertEqual(job["env"]["PLATFORM_INSTANCE_DIR"], "../${{ inputs.instance_path }}")
                    for s in job["steps"]:
                        self.assertNotIn("working-directory", s)
                        uses = str(s.get("uses", ""))
                        if uses.startswith("./"):
                            self.assertRegex(uses, r"^\./platform/\.github/actions/(setup|instance)$")
                            self.assertGreater(job["steps"].index(s), 1)

    def test_check_instance_workflow_contract(self):
        check = workflow("platform-check-instance.yml")
        self.assertEqual(check["permissions"], {"contents": "read"})
        self.assertFalse(reads_a_secret("platform-check-instance.yml"))
        run = check["jobs"]["check"]["steps"][-1]["run"]
        for flag in ("--require-docker", "--require-rules", "--start-images"):
            self.assertIn(flag, run)
        inputs = check[True]["workflow_call"]["inputs"]  # the owner's callers pass neither, so both stay on
        self.assertEqual((inputs["start_images"]["default"], inputs["require_rules"]["default"]), (True, True))

    def test_scan_images_workflow_contract(self):
        """No secret and read-only; Caddy is built as CI builds it; the scripts get the instance's accepted findings and the caller's gate."""
        scan = workflow("platform-scan-images.yml")
        self.assertEqual(scan["permissions"], {"contents": "read"})
        self.assertFalse(reads_a_secret("platform-scan-images.yml"))
        gate = dict(scan[True]["workflow_call"]["inputs"]["gate"])
        self.assertIsInstance(gate.pop("description"), str)
        self.assertEqual(gate, {"type": "boolean", "default": True})
        (job,) = scan["jobs"].values()
        self.assertFalse({"environment", "permissions", "continue-on-error"} & set(job))
        build, run, report = job["steps"][-3:]
        (ci_build,) = [s for s in workflow("ci.yml")["jobs"]["caddy-image"]["steps"] if "docker build" in s.get("run", "")]
        self.assertEqual((build["name"], build["run"]), (ci_build["name"], ci_build["run"]))
        self.assertEqual(run["run"].splitlines(), [
            ". scripts/instance.sh", 'python3 scripts/image_scan.py targets > "$RUNNER_TEMP/targets"',
            'IMAGE_SCAN_ACCEPTED="$EDGE_SCAN_ACCEPTED" scripts/image-scan.sh "$RUNNER_TEMP/image-scan" "caddy=$RUNNER_TEMP/edge-caddy.tar" '
            '< "$RUNNER_TEMP/targets"'])
        self.assertEqual(report["env"], {"GATE": "${{ inputs.gate }}"})
        self.assertEqual(report["run"], 'python3 scripts/image_scan.py report "$RUNNER_TEMP/image-scan/reports" --gate "$GATE" >> "$GITHUB_STEP_SUMMARY"')
        for step in (build, run, report):  # none is skipped or forgiven
            self.assertFalse({"if", "continue-on-error"} & set(step))
        text = (WF / "platform-scan-images.yml").read_text()
        for banned in ("docker.sock", "--privileged", "upload-artifact"):
            self.assertNotIn(banned, text)
        self.assertEqual(text.count("${{ inputs."), 2)  # the instance path and the gate, each through the environment


class AllowedRefs(unittest.TestCase):
    """Review focus: a run from a ref the caller's allowed_refs does not list stops before any secret is read."""

    MAIN = "refs/heads/main"
    # An instance's init-secrets also runs from its preparation branches: the widest list a caller passes today.
    WIDER = "refs/heads/main refs/heads/prepare/?* refs/heads/cutover/?* refs/heads/secrets/?*"
    WIDER_ALLOWED = ("refs/heads/main", "refs/heads/prepare/webhooks-mcp", "refs/heads/cutover/commsgun", "refs/heads/secrets/sso-renew")
    REFUSED = ("refs/heads/feature/x", "refs/heads/mainx", "refs/heads/main/x", "refs/tags/v1.0.0", "refs/pull/1/merge", "refs/heads/prepare",
               "refs/heads/prepare/", "refs/heads/cutover", "refs/heads/secrets", "refs/heads/bump/x", "", "main", "refs/heads/Main",
               " refs/heads/main", "refs/heads/main ", "refs/heads/main\n", "refs/heads/main\nrefs/heads/x", "xrefs/heads/main", "*",
               "refs/heads/main refs/heads/prepare/?*", WIDER)

    def test_every_workflow_that_reads_a_secret_takes_the_list_and_main_is_its_default(self):
        self.assertEqual(sorted(GUARDED), [name for name in CALLED if reads_a_secret(name)])
        # one runs on pull-request refs; the other holds nothing a ref could misuse
        self.assertEqual(sorted(set(CALLED) - set(GUARDED)), ["platform-check-instance.yml", "platform-scan-images.yml"])
        for name in CALLED:
            inputs = workflow(name)[True]["workflow_call"]["inputs"]
            with self.subTest(called=name):
                if name in GUARDED:
                    given = dict(inputs["allowed_refs"])
                    self.assertIsInstance(given.pop("description"), str)
                    self.assertEqual(given, {"type": "string", "default": self.MAIN})
                else:
                    self.assertNotIn("allowed_refs", inputs)
                    self.assertNotIn("allowed", (WF / name).read_text())

    def test_the_first_job_checks_the_ref_reads_no_secret_and_every_other_job_needs_it(self):
        for name, first in GUARDED.items():
            doc = workflow(name)
            jobs = doc["jobs"]
            job = jobs[first]
            with self.subTest(called=name):
                self.assertEqual(list(jobs)[0], first)
                self.assertFalse({"needs", "if", "environment", "uses", "continue-on-error"} & set(job))
                self.assertEqual(job["permissions"], {"contents": "read"})
                self.assertNotIn("secrets", yaml.safe_dump(job))
                self.assertNotIn("secrets", yaml.safe_dump(doc.get("env", {})))
                self.assertEqual(job["steps"][2], REF_GUARD)  # only the two checkouts, which change nothing, precede it
                named = [s for j in jobs.values() for s in j["steps"] if "allowed" in yaml.safe_dump(s) or "github.ref }}" in yaml.safe_dump(s)]
                self.assertEqual(named, [REF_GUARD])
                if first == "ref":  # a job of its own, where no confirmation job came first
                    self.assertEqual((len(job["steps"]), job["timeout-minutes"]), (3, 5))
                for other_name, other in jobs.items():
                    if other_name == first:
                        continue
                    needs = other.get("needs", [])
                    self.assertIn(first, [needs] if isinstance(needs, str) else needs, other_name)
                    self.assertNotIn("continue-on-error", other, other_name)
                    condition = str(other.get("if", ""))
                    if any(status in condition for status in ("always()", "cancelled()", "failure()")):  # it would run after a refusal
                        self.assertEqual((name, other_name), ("platform-verify.yml", "tailnet"))
                        self.assertEqual(condition, "${{ !cancelled() && needs.ref.result == 'success' && github.event_name == 'workflow_dispatch' }}")

    def check(self, ref, allowed):
        """The step's own script, started where the job's steps start: REF or ALLOWED_REFS is unset when None."""
        given = {k: v for k, v in (("REF", ref), ("ALLOWED_REFS", allowed)) if v is not None}
        return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", REF_GUARD["run"]], cwd=ROOT, env=child_env(given),
                              capture_output=True, text=True, check=False)

    def refused(self, ref, allowed):
        r = self.check(ref, allowed)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (1, "::error::this workflow runs only from a ref that allowed_refs lists "
                                                                 f"({allowed or ''}), not '{ref or ''}'; nothing ran.\n", ""))

    def passes(self, ref, allowed):
        r = self.check(ref, allowed)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))

    def test_the_default_allows_main_only(self):
        for name in GUARDED:
            default = workflow(name)[True]["workflow_call"]["inputs"]["allowed_refs"]["default"]
            self.passes(self.MAIN, default)
            for ref in (*self.REFUSED, *self.WIDER_ALLOWED[1:]):
                with self.subTest(called=name, ref=ref):
                    self.refused(ref, default)

    def test_a_wider_list_allows_what_its_patterns_match_and_nothing_else(self):
        for ref in self.WIDER_ALLOWED:
            self.passes(ref, self.WIDER)
        for ref in self.REFUSED:
            with self.subTest(ref=ref):
                self.refused(ref, self.WIDER)
        for allowed in ("refs/heads/main|refs/heads/x", "refs/heads/main,refs/heads/x", "'refs/heads/main'", "refs/heads/main;"):
            with self.subTest(allowed=allowed):  # one pattern each: nothing but spaces separates two
                self.refused(self.MAIN, allowed)

    def test_an_empty_ref_or_an_empty_list_never_passes(self):
        for allowed in ("", " ", "\t\n", None):
            for ref in (self.MAIN, "", None):
                with self.subTest(allowed=allowed, ref=ref):
                    self.refused(ref, allowed)
        for allowed in ("*", "refs/heads/main *", "?*", "refs/*", self.WIDER):
            for ref in ("", None):
                with self.subTest(allowed=allowed, ref=ref):
                    self.refused(ref, allowed)

    def test_a_pattern_is_matched_against_the_ref_and_never_against_the_files_where_the_step_runs(self):
        self.assertTrue(any(ROOT.glob("*")) and any(ROOT.glob("scripts/*")))
        for ref, allowed in (("refs/heads/x", "*"), ("refs/heads/x", "r*"), ("scripts/x", "scripts/*"), ("refs/heads/x", "refs/heads/main refs/heads/?")):
            with self.subTest(allowed=allowed):
                self.passes(ref, allowed)
        self.refused("refs/heads/xy", "refs/heads/main refs/heads/?")


class Confirm(unittest.TestCase):
    """Review focus: a wrong or empty confirmation stops the run before any secret is used."""

    def test_deploy_confirms_before_any_secret(self):
        jobs = workflow("platform-deploy.yml")["jobs"]
        job = jobs["confirm"]
        self.assertEqual(list(jobs)[0], "confirm")
        self.assertNotIn("environment", job)
        self.assertNotIn("needs", job)
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertNotIn("secrets", yaml.safe_dump(job))
        self.assertEqual([s.get("name", s.get("uses")) for s in job["steps"]], [CHECKOUT, CHECKOUT, REF_GUARD["name"], CONFIRM])
        self.assertTrue(all(s["with"]["persist-credentials"] is False for s in job["steps"][:2]))
        self.assertEqual(job["steps"][3]["env"], {"CONFIRM": "${{ inputs.confirm }}", "MODE": "${{ inputs.mode }}"})
        self.assertNotIn("${{", job["steps"][3]["run"])
        self.assertNotIn("if", job["steps"][3])
        for name, other in jobs.items():
            if name != "confirm":
                self.assertIn(other["needs"], ("confirm", ["confirm"]), name)
                self.assertNotIn("always()", str(other.get("if", "")), name)
                self.assertNotIn("cancelled()", str(other.get("if", "")), name)
                self.assertNotIn("failure()", str(other.get("if", "")), name)
        required = workflow("platform-deploy.yml")[True]["workflow_call"]["inputs"]["confirm"]
        self.assertEqual((required["type"], required["required"]), ("string", True))

    def confirm(self, where, typed, mode="tailnet"):
        script = workflow("platform-deploy.yml")["jobs"]["confirm"]["steps"][3]["run"]
        return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=ROOT,
                              env=child_env({"PLATFORM_INSTANCE_DIR": str(where), "CONFIRM": typed, "MODE": mode}),
                              capture_output=True, text=True, check=False)

    def test_only_the_edge_hosts_name_passes(self):
        example = instance.instance_dir()
        hosts = yaml.safe_load(instance.inventory_file(example).read_text())["all"]["children"]
        (edge,) = hosts["edge"]["hosts"]
        other = next(iter(hosts.get("database", {}).get("hosts", {"db": None})))  # any name but the edge host's
        for mode in MODES:
            r = self.confirm(example, edge, mode)
            self.assertEqual((r.returncode, r.stdout), (0, ""), (mode, r.stderr))
        for typed in ("", " ", edge + " ", " " + edge, edge.upper(), edge[:-1], other, "yes", "*", f"{edge}\n{edge}"):
            with self.subTest(typed=typed):
                r = self.confirm(example, typed)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual(r.stdout, "::error::confirm is not the edge host's name in the inventory; nothing ran.\n")
                self.assertNotIn(edge, r.stdout + r.stderr)
        r = self.confirm(example, edge, "destroy")
        self.assertEqual((r.returncode, r.stdout), (1, f"::error::mode is not {MODE_WORDS}; nothing ran.\n"), r.stderr)

    def test_an_inventory_without_exactly_one_edge_host_never_passes(self):
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d, "instance")
            shutil.copytree(instance.instance_dir(), copy)
            inventory = instance.inventory_file(copy)
            doc = yaml.safe_load(inventory.read_text())
            (edge,) = doc["all"]["children"]["edge"]["hosts"]
            doc["all"]["children"]["edge"]["hosts"]["edge-02"] = {}
            inventory.write_text(yaml.safe_dump(doc))
            for typed in (edge, "edge-02", ""):
                r = self.confirm(copy, typed)
                self.assertNotEqual(r.returncode, 0, typed)
                self.assertIn("more than one edge host", r.stderr)
            doc["all"]["children"]["edge"]["hosts"] = {}
            inventory.write_text(yaml.safe_dump(doc))
            self.assertNotEqual(self.confirm(copy, "").returncode, 0)
            inventory.unlink()
            self.assertNotEqual(self.confirm(copy, edge).returncode, 0)


class NodeAdminConfirm(unittest.TestCase):
    """Review focus: an unknown action, or a removal whose device was not typed twice, stops the run before any secret is used."""

    STEP = "The action is known, and a device that loses its key was typed twice"
    ACTIONS = ("list-devices", "approve-device", "set-tags", "force-reauth", "remove-device", "mint-ci-key", "mint-key", "pin-host-key",
               "diagnose-boot")
    DESTRUCTIVE = ("force-reauth", "remove-device")

    def test_node_admin_confirms_before_any_secret(self):
        doc = workflow("platform-node-admin.yml")
        jobs = doc["jobs"]
        job = jobs["confirm"]
        self.assertEqual(list(jobs), ["confirm", "run"])
        self.assertNotIn("environment", job)
        self.assertNotIn("needs", job)
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertNotIn("secrets", yaml.safe_dump(job))
        self.assertEqual([s.get("name", s.get("uses")) for s in job["steps"]], [CHECKOUT, CHECKOUT, REF_GUARD["name"], self.STEP])
        self.assertEqual(job["steps"][3]["env"], {"ACTION": "${{ inputs.action }}", "DEVICE": "${{ inputs.device }}",
                                                  "CONFIRM": "${{ inputs.confirm }}"})
        self.assertNotIn("${{", job["steps"][3]["run"])
        self.assertNotIn("if", job["steps"][3])
        self.assertEqual(jobs["run"]["needs"], "confirm")
        self.assertNotIn("if", jobs["run"])
        inputs = doc[True]["workflow_call"]["inputs"]  # optional: a caller that does not pass it keeps every other action
        self.assertEqual((inputs["confirm"]["type"], inputs["confirm"]["default"]), ("string", ""))
        self.assertNotIn("required", inputs["confirm"])
        self.assertEqual(inputs["action"]["description"], ", ".join(self.ACTIONS[:-1]) + " or " + self.ACTIONS[-1])
        play = yaml.safe_load((ROOT / "playbooks/node-admin.yml").read_text())[1]  # diagnose-boot is the workflow's own
        self.assertEqual([*play["vars"]["_actions"], "diagnose-boot"], list(self.ACTIONS))

    def confirm(self, action, device="", typed=""):
        script = workflow("platform-node-admin.yml")["jobs"]["confirm"]["steps"][3]["run"]
        return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=ROOT,
                              env=child_env({"ACTION": action, "DEVICE": device, "CONFIRM": typed}), capture_output=True, text=True, check=False)

    def test_only_a_device_typed_twice_loses_its_key(self):
        for action in self.DESTRUCTIVE:
            r = self.confirm(action, "phone", "phone")
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""), action)
            for device, typed in (("phone", ""), ("", ""), ("", "phone"), ("phone", "Phone"), ("phone", "phone "), ("phone", "*"),
                                  ("phone", "yes"), ("3", "phone"), ("phone", "phone\nphone")):
                with self.subTest(action=action, device=device, typed=typed):
                    r = self.confirm(action, device, typed)
                    self.assertEqual((r.returncode, r.stdout, r.stderr),
                                     (1, f"::error::{action} needs the device in 'device' and the same text in 'confirm'; nothing ran.\n", ""))

    def test_the_other_actions_need_no_confirmation_and_an_unknown_one_never_passes(self):
        for action in self.ACTIONS:
            if action not in self.DESTRUCTIVE:
                for device, typed in (("", ""), ("phone", ""), ("phone", "other")):
                    r = self.confirm(action, device, typed)
                    self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""), action)
        for action in ("", "destroy", "remove-device ", "REMOVE-DEVICE", "list-devices\nremove-device", "*"):
            with self.subTest(action=action):
                r = self.confirm(action, "phone", "phone")
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual(r.stdout, "::error::action is not one the action input's description lists; nothing ran.\n")


class Credentials(unittest.TestCase):
    """Review focus: a job that is missing a secret stops before a key file or GITHUB_ENV is written, naming the secret only."""

    STEPS = {"platform-deploy.yml": ["deploy", "plan"], "platform-verify.yml": ["tailnet"], "platform-node-admin.yml": ["run"],
             "platform-backup-drill.yml": ["drill"]}
    ENV = {"DEPLOY_SSH_KEY": "${{ secrets.DEPLOY_SSH_KEY }}", "SOPS_KEY": "${{ secrets.SOPS_AGE_SSH_PRIVATE_KEY }}"}

    def steps(self):
        found = {(name, job): [s for s in workflow(name)["jobs"][job]["steps"] if s.get("name", "").startswith("Credentials")]
                 for name, jobs in self.STEPS.items() for job in jobs}
        every = [(name, job) for name in CALLED for job, j in workflow(name)["jobs"].items()
                 if any(s.get("name", "").startswith("Credentials") for s in j["steps"])]
        self.assertEqual(sorted(found), sorted(every))
        for where, (step,) in found.items():
            yield where, step

    def run_step(self, step, **given):
        with tempfile.TemporaryDirectory() as d:
            home, temp, out = Path(d, "home"), Path(d, "temp"), Path(d, "env")
            for made in (home, temp):
                made.mkdir()
            r = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", step["run"]], cwd=d, capture_output=True, text=True, check=False,
                               env=child_env({"HOME": str(home), "RUNNER_TEMP": str(temp), "GITHUB_ENV": str(out), **given}))
            written = sorted(str(f.relative_to(d)) for f in Path(d).rglob("*") if f.is_file())
            modes = {str(f.relative_to(d)): f.stat().st_mode & 0o777 for f in (home / ".ssh/id_ed25519", temp / "sops_key") if f.exists()}
            return r, written, modes

    def test_a_missing_secret_is_named_and_nothing_is_written(self):
        for where, step in self.steps():
            self.assertEqual(step["env"], self.ENV, where)
            self.assertNotIn("${{", step["run"], where)
            self.assertNotIn("if", step, where)
            for ssh, sops, named in (("", "SOPS-VALUE", " DEPLOY_SSH_KEY"), ("SSH-VALUE", "", " SOPS_AGE_SSH_PRIVATE_KEY"),
                                     ("", "", " DEPLOY_SSH_KEY SOPS_AGE_SSH_PRIVATE_KEY")):
                with self.subTest(where=where, named=named):
                    r, written, _ = self.run_step(step, DEPLOY_SSH_KEY=ssh, SOPS_KEY=sops)
                    self.assertEqual((r.returncode, r.stdout, r.stderr), (1, f"::error::secret not set:{named}; nothing was written.\n", ""))
                    self.assertEqual(written, [])

    def test_with_both_set_the_files_are_private_and_no_value_is_printed(self):
        for where, step in self.steps():
            with self.subTest(where=where):
                r, written, modes = self.run_step(step, DEPLOY_SSH_KEY="SSH-VALUE", SOPS_KEY="SOPS-VALUE")
                self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
                self.assertEqual(written, ["env", "home/.ssh/id_ed25519", "temp/sops_key"])
                self.assertEqual(modes, {"home/.ssh/id_ed25519": 0o600, "temp/sops_key": 0o600})


class Verify(unittest.TestCase):
    """Verify leaves nothing behind, so a caller may run it after every deploy and on a schedule; the backup drill has its own workflow."""

    DRILL = "ansible-playbook playbooks/backup-now.yml -e edge_tailnet_address=${{ steps.ts.outputs.edge_ip }}"
    # Modules that write no file, unit or package on the host; command and shell lines are checked below.
    MODULES = {"ansible.builtin." + m for m in ("command", "shell", "script", "set_fact", "debug", "assert", "fail", "wait_for", "async_status")}
    WRITES = r"\b(systemctl|install|apt(-get)?|tee|mv|cp|rm|chmod|chown|sed -i|restart|up -d|compose [^\n]*\b(start|stop|down|kill))\b|(?<![0-9&])>(?!&)|[0-9]>(?!&|/dev/null)"

    def plays(self, name):
        return re.findall(r"ansible-playbook (playbooks/[\w.-]+)", (WF / name).read_text())

    def tasks(self, tasks):
        for t in tasks or []:
            yield t
            for part in ("block", "rescue", "always"):
                yield from self.tasks(t.get(part))

    def test_verify_holds_no_write_step(self):
        doc = workflow("platform-verify.yml")
        text = (WF / "platform-verify.yml").read_text()
        self.assertEqual(doc["permissions"], {"contents": "read"})
        self.assertEqual(list(doc["jobs"]), ["ref", "external", "tailnet"])
        for name, job in doc["jobs"].items():
            self.assertEqual(job.get("permissions", doc["permissions"]), {"contents": "read"}, name)
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", text)), {"DIGITALOCEAN_READ_TOKEN", "DEPLOY_SSH_KEY", "SOPS_AGE_SSH_PRIVATE_KEY"})
        for banned in ("secrets[", "github.token", "GITHUB_TOKEN", "DIGITALOCEAN_TOKEN", "PUSH_TOKEN", "state_token", "x-access-token",
                       "push-rebase", "upload-artifact", "backup", "systemctl", "--tags", "edge_connect"):
            self.assertNotIn(banned, yaml.safe_dump(doc))  # the parsed workflow: its header comment names the drill's workflow
        runs = "\n".join(s.get("run", "") for job in doc["jobs"].values() for s in job["steps"])
        self.assertNotRegex(runs, r"\bgit\b")
        self.assertNotRegex(runs, r"\b(add|commit|push|scp|rsync)\b")
        self.assertNotRegex(runs, r"curl[^\n|]*(-X|--request|-d|--data)\b(?![^\n]*api/firstfactor)")  # the one POST is the login limit's probe
        self.assertEqual(self.plays("platform-verify.yml"), ["playbooks/diag-stun.yml", "playbooks/verify-tailnet.yml"])

    def test_verifys_plays_write_nothing_on_the_edge_but_a_test_node_they_remove(self):
        changing = []
        for name in self.plays("platform-verify.yml"):
            first, play = yaml.safe_load((ROOT / name).read_text())
            self.assertEqual(first["ansible.builtin.import_playbook"], "instance-check.yml", name)
            self.assertFalse({"roles", "handlers", "pre_tasks", "post_tasks"} & set(play), name)
            for t in self.tasks(play["tasks"]):
                module = next((k for k in t if "." in k), None)
                if module is None:
                    self.assertTrue({"block"} <= set(t), (name, t.get("name")))
                    continue
                with self.subTest(play=name, task=t["name"]):
                    self.assertIn(module, self.MODULES)
                    self.assertNotIn("notify", t)
                    if module in ("ansible.builtin.command", "ansible.builtin.shell"):
                        line = t[module] if isinstance(t[module], str) else " ".join(map(str, t[module].get("argv", [])))
                        if t.get("changed_when") is not False:
                            changing.append((name, t["name"]))
                        elif "docker rm -f {{ _node }}" not in line:
                            self.assertNotRegex(line, self.WRITES)
        self.assertEqual(changing, [("playbooks/verify-tailnet.yml", n) for n in (
            "Mint single-use ephemeral tag:ci key (10 minutes)", "Start test node", "Take the node offline without logging out")])

    def test_the_drill_is_the_only_workflow_that_runs_the_backup(self):
        self.assertEqual([f.name for f in sorted(WF.glob("*.yml")) if "backup-now" in f.read_text()], ["platform-backup-drill.yml"])
        doc = workflow("platform-backup-drill.yml")
        self.assertEqual(doc["permissions"], {"contents": "read"})
        self.assertEqual(list(doc["jobs"]), ["ref", "drill"])
        job = doc["jobs"]["drill"]
        self.assertEqual(job["environment"], "${{ inputs.environment }}")
        self.assertNotIn("permissions", job)
        names = [s.get("name", s.get("uses", s.get("run"))) for s in job["steps"]]
        self.assertEqual(names, [CHECKOUT, CHECKOUT, "./platform/.github/actions/setup", "Credentials", "scripts/runner-tailnet.sh up",
                                 "Encrypted backup, push, and restore into a scratch container", "scripts/runner-tailnet.sh down"])
        self.assertEqual(job["steps"][5]["run"], self.DRILL)
        self.assertEqual(job["steps"][6]["if"], "always()")
        text = (WF / "platform-backup-drill.yml").read_text()
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", text)), {"DEPLOY_SSH_KEY", "SOPS_AGE_SSH_PRIVATE_KEY"})
        for banned in ("secrets[", "github.token", "GITHUB_TOKEN", "DIGITALOCEAN", "PUSH_TOKEN", "push-rebase"):
            self.assertNotIn(banned, text)
        self.assertEqual(self.plays("platform-backup-drill.yml"), ["playbooks/backup-now.yml"])


class Plan(unittest.TestCase):
    """Mode plan cannot change the droplet or a repository: check mode only, no token that could, nothing committed."""

    def setUp(self):
        self.jobs = workflow("platform-deploy.yml")["jobs"]
        self.job = self.jobs["plan"]

    def test_plan_changes_nothing_by_construction(self):
        job = self.job
        self.assertEqual((job["needs"], job["if"]), ("confirm", "inputs.mode == 'plan'"))
        self.assertEqual(self.jobs["deploy"]["if"], "inputs.mode != 'plan'")
        self.assertEqual(set(self.jobs), {"confirm", "deploy", "plan"})
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertEqual(job["environment"], "${{ inputs.environment }}")
        self.assertEqual(job["env"], {"PLATFORM_INSTANCE_DIR": "../${{ inputs.instance_path }}"})
        names = [s.get("name", s.get("uses")) for s in job["steps"]]
        self.assertEqual(names, [CHECKOUT, CHECKOUT, "./platform/.github/actions/setup", "Credentials (files only, never echoed)",
                                 "Join tailnet as ephemeral tag:deploy", PLAN, "Leave tailnet", PLAN_GUARD])
        self.assertTrue(all(s["with"]["persist-credentials"] is False for s in job["steps"][:2]))
        body = yaml.safe_dump(job)
        # The two secrets a check run needs: the SSH key to reach the edge, the SOPS key to read its variables and the tailnet key.
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", body)), {"DEPLOY_SSH_KEY", "SOPS_AGE_SSH_PRIVATE_KEY"})
        for banned in ("secrets[", "github.token", "GITHUB_TOKEN", "DIGITALOCEAN", "state_token", "x-access-token", "upload-artifact",
                       "GITHUB_OUTPUT\n", "provision.yml", "bootstrap-users.yml", "edge_connect"):
            self.assertNotIn(banned, body)
        runs = "\n".join(s.get("run", "") for s in job["steps"])
        self.assertNotRegex(runs, r"\bgit\b(?![^\n]*\bstatus --porcelain\b)")
        self.assertNotRegex(runs, r"\b(add|commit|push|curl|scp)\b")
        credentials = next(s for s in self.jobs["deploy"]["steps"] if s.get("name") == names[3])
        self.assertEqual(job["steps"][3], credentials)
        self.assertEqual(job["steps"][4], {"name": names[4], "id": "ts", "run": "scripts/runner-tailnet.sh up"})
        self.assertEqual(job["steps"][6], {"name": "Leave tailnet", "if": "always()", "run": "scripts/runner-tailnet.sh down"})

    def test_the_only_play_is_site_in_check_mode_and_its_output_goes_to_the_report(self):
        step = self.job["steps"][5]
        self.assertEqual(step["shell"], "bash")  # pipefail: a failed play fails the step whatever the report says
        self.assertNotIn("if", step)
        self.assertEqual(step["env"], {"ANSIBLE_STDOUT_CALLBACK": "ansible.posix.json", "EDGE_IP": "${{ steps.ts.outputs.edge_ip }}",
                                       "ROTATE": "${{ inputs.rotate_deploy_key }}"})
        self.assertEqual(step["run"], 'ansible-playbook playbooks/site.yml --check --diff -e "edge_tailnet_address=$EDGE_IP" '
                                      '-e "rotate_deploy_key=$ROTATE" \\\n'
                                      '  | python3 scripts/plan-report.py --allow plan-allow.txt | tee -a "$GITHUB_STEP_SUMMARY"\n')
        plays = [s for s in self.job["steps"] if "ansible-playbook" in s.get("run", "")]
        self.assertEqual(plays, [step])
        self.assertTrue((ROOT / "plan-allow.txt").is_file())
        check = (ROOT / "scripts/check-instance.sh").read_text()
        self.assertIn("check-mode-test.py Classification.test_site_is_check_safe", check)

    def guard(self, d, instance_path, write=None):
        """The guard's script in a caller's repository with the platform's beneath it; write is a path a step left behind."""
        ws = Path(d, "ws")
        for repo, tracked in ((ws, f"{instance.DEFAULT}/a.yml"), (ws / "platform", "scripts/x.sh")):
            (repo / tracked).parent.mkdir(parents=True)
            (repo / tracked).write_text("x\n")
            for args in (["init", "-q"], ["add", "-A", "--", tracked], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
                subprocess.run(["git", "-C", str(repo), *args], env=child_env(), check=True, capture_output=True)
        if write:
            (ws / write).parent.mkdir(parents=True, exist_ok=True)
            (ws / write).write_text("left behind\n")
        return subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", self.job["steps"][7]["run"]], cwd=ws / "platform",
                              env=child_env({"PLATFORM_INSTANCE_DIR": f"../{instance_path}"}), capture_output=True, text=True, check=False)

    def test_the_guard_fails_on_a_write_into_either_tree_and_names_only_the_path(self):
        self.assertEqual(self.job["steps"][7]["if"], "always()")
        for instance_path in (instance.DEFAULT, "."):
            with tempfile.TemporaryDirectory() as d:
                r = self.guard(d, instance_path)
                self.assertEqual((r.returncode, r.stdout), (0, ""), (instance_path, r.stderr))
            for write, shown in ((f"{instance.DEFAULT}/a.yml", f" M {instance.DEFAULT}/a.yml"),
                                 (f"{instance.DEFAULT}/new.retry", "?? "), ("platform/scripts/x.sh", " M scripts/x.sh"),
                                 ("platform/plan.json", "?? plan.json")):
                with self.subTest(instance_path=instance_path, write=write), tempfile.TemporaryDirectory() as d:
                    r = self.guard(d, instance_path, write)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn("::error::the plan wrote into a checkout; the paths follow\n", r.stdout)
                    self.assertIn(shown, r.stdout)
                    self.assertNotIn("left behind", r.stdout + r.stderr)


class Pins(unittest.TestCase):
    """Review focus: callers that name different platform commits fail check-instance, which names both."""

    def problems(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                Path(d, name).write_text(text)
            r = run_callers(d)
            return r.returncode, (r.stdout + r.stderr).strip()

    def test_the_rule(self):
        remote = "o/platform/.github/workflows/platform-{}.yml@{}"
        home = "o/home/.github/workflows/home-{}-host.yml@{}"

        def platform_at(sha):
            return {"platform_repository": "o/platform", "platform_ref": sha}

        self.assertEqual(self.problems({**{"deploy.yml": caller_text(remote.format("deploy", SHA_A))},
                                        "db-host.yml": caller_text(home.format("db", SHA_B), platform_at(SHA_A)),
                                        "app-host.yml": caller_text(home.format("app", SHA_B), platform_at(SHA_A))}),
                         (0, f"1 caller(s) at o/platform@{SHA_A}; 2 home caller(s) at o/home@{SHA_B}"))
        good = {"deploy.yml": caller_text(remote.format("deploy", SHA_A)),
                "verify.yml": caller_text(remote.format("verify", SHA_A))}
        self.assertEqual(self.problems(good), (0, f"2 caller(s) at o/platform@{SHA_A}"))
        self.assertEqual(self.problems({"check.yml": caller_text("./.github/workflows/platform-check-instance.yml")}),
                         (0, "1 caller(s) at this repository@${{ github.sha }}"))
        sha256 = "c" * 64  # a SHA-256 repository's commit
        self.assertEqual(self.problems({"deploy.yml": caller_text(remote.format("deploy", sha256))}), (0, f"1 caller(s) at o/platform@{sha256}"))
        self.assertEqual(self.problems({"deploy.yml": caller_text(remote.format("deploy", "c" * 50))})[0], 1)
        self.assertEqual(self.problems({"other.yml": yaml.safe_dump({"on": "push", "jobs": {"a": {"steps": []}}})}),
                         (3, "no caller workflows in this instance"))
        cases = {
            "two commits": ({**good, "verify.yml": caller_text(remote.format("verify", SHA_B))},
                            [f"o/platform@{SHA_A} (deploy.yml)", f"o/platform@{SHA_B} (verify.yml)", "more than one platform commit"]),
            "a stale platform_ref input": ({"deploy.yml": caller_text(remote.format("deploy", SHA_A), {"platform_ref": SHA_A})},
                                           ["deploy.yml: platform_ref is not an input of the called workflow"]),
            "a branch": ({"deploy.yml": caller_text(remote.format("deploy", "main"))}, ["o/platform@main, which is not a full commit SHA"]),
            "a tag": ({"deploy.yml": caller_text(remote.format("deploy", "v1"))}, ["o/platform@v1, which is not a full commit SHA"]),
            "a short SHA": ({"deploy.yml": caller_text(remote.format("deploy", "a" * 7))}, ["not a full commit SHA"]),
            "a stale platform_repository input": ({"deploy.yml": caller_text(remote.format("deploy", SHA_A), {"platform_repository": "o/fork"})},
                                                  ["deploy.yml: platform_repository is not an input of the called workflow"]),
            "two repositories": ({**good, "verify.yml": caller_text(f"p/platform/.github/workflows/platform-verify.yml@{SHA_A}")},
                                 ["more than one platform commit", "p/platform@"]),
            "a home caller on another platform commit": ({**good, "db-host.yml": caller_text(home.format("db", SHA_A), platform_at(SHA_B))},
                                                         [f"runs the platform at o/platform@{SHA_B}, not at o/platform@{SHA_A}"]),
            "a home caller on another platform repository": ({**good, "db-host.yml": caller_text(home.format("db", SHA_A), {**platform_at(SHA_A), "platform_repository": "p/platform"})},
                                                             ["runs the platform at p/platform@"]),
            "a home caller that names no platform": ({**good, "db-host.yml": caller_text(home.format("db", SHA_A), {"platform_ref": SHA_A})},
                                                     ["db-host.yml: a home caller passes platform_repository and platform_ref"]),
            "two home commits": ({**good, "db-host.yml": caller_text(home.format("db", SHA_A), platform_at(SHA_A)),
                                  "app-host.yml": caller_text(home.format("app", SHA_B), platform_at(SHA_A))},
                                 ["more than one home commit", f"o/home@{SHA_A} (db-host.yml)", f"o/home@{SHA_B} (app-host.yml)"]),
            "a home caller on a branch": ({**good, "db-host.yml": caller_text(home.format("db", "main"), platform_at(SHA_A))},
                                          ["o/home@main, which is not a full commit SHA"]),
        }
        for label, (files, wants) in cases.items():
            with self.subTest(case=label):
                rc, out = self.problems(files)
                self.assertEqual(rc, 1, out)
                for want in wants:
                    self.assertIn(want, out)

    def test_a_deploy_caller_that_verifies_in_a_second_job_and_a_drill_caller_pass(self):
        """The callers' shape since verify follows a tailnet deploy: both jobs of deploy.yml name the one platform commit."""
        remote = "o/platform/.github/workflows/platform-{}.yml@{}"
        deploy = {"name": "deploy", "on": {"workflow_dispatch": None}, "jobs": {
            "deploy": {"uses": remote.format("deploy", SHA_A), "with": {"mode": "${{ inputs.mode }}"}, "secrets": "inherit"},
            "verify": {"needs": "deploy", "if": "inputs.mode == 'tailnet'", "uses": remote.format("verify", SHA_A), "secrets": "inherit"}}}
        files = {"deploy.yml": yaml.safe_dump(deploy), "backup-drill.yml": caller_text(remote.format("backup-drill", SHA_A))}
        self.assertEqual(self.problems(files), (0, f"3 caller(s) at o/platform@{SHA_A}"))
        deploy["jobs"]["verify"]["uses"] = remote.format("verify", SHA_B)
        rc, out = self.problems({**files, "deploy.yml": yaml.safe_dump(deploy)})
        self.assertEqual(rc, 1, out)
        self.assertIn("more than one platform commit", out)

    def test_mismatched_pins_fail_check_instance(self):
        """Through scripts/check-instance.sh, on a copy of the example that calls the platform at two commits."""
        remote = "o/platform/.github/workflows/platform-{}.yml@{}"
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d, "instance")
            shutil.copytree(instance.instance_dir(), copy)
            workflows = copy / ".github/workflows"
            workflows.mkdir(parents=True)
            (workflows / "deploy.yml").write_text(caller_text(remote.format("deploy", SHA_A)))
            (workflows / "verify.yml").write_text(caller_text(remote.format("verify", SHA_B)))
            r = subprocess.run([str(ROOT / "scripts/check-instance.sh"), str(copy)], cwd=ROOT, env=child_env(), capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 1, r.stdout[-2000:])
            self.assertIn("FAIL: callers: every workflow that calls the platform names one commit", r.stdout)
            self.assertIn(f"o/platform@{SHA_A} (deploy.yml); o/platform@{SHA_B} (verify.yml)", r.stdout)
            (workflows / "verify.yml").write_text(caller_text(remote.format("verify", SHA_A)))
            r = subprocess.run([str(ROOT / "scripts/check-instance.sh"), str(copy)], cwd=ROOT, env=child_env(), capture_output=True, text=True, check=False)
            self.assertIn("PASS: callers: every workflow that calls the platform names one commit "
                          f"(2 caller(s) at o/platform@{SHA_A})", r.stdout)


FAKE_GALAXY = """#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case " $* " in
  *" requirements-git.yml "*) [ "$GIT" = fail ] && exit 1
    for pin in $GIT; do d="collections/ansible_collections/${pin%%=*}"; mkdir -p "$d"
      printf '{"collection_info": {"version": "%s"}}' "${pin##*=}" > "$d/MANIFEST.json"; done ;;
  *) [ "$GALAXY" = up ] ;;
esac
"""


class CollectionsWithoutGalaxy(unittest.TestCase):
    """scripts/install-collections.sh: Galaxy first; when it stays down, the same pins from git, checked against requirements.yml."""
    PINS = {c["name"]: c["version"] for c in yaml.safe_load((ROOT / "requirements.yml").read_text())["collections"]}
    DEPENDENCY = "community.library_inventory_filtering"  # no pin in requirements.yml: Galaxy resolves it

    def run_install(self, galaxy, git):
        """(rc, ansible-galaxy's calls, output) in a copy of the tree's three files with a fake ansible-galaxy on PATH."""
        with tempfile.TemporaryDirectory() as d:
            root = Path(d, "root")
            (root / "scripts").mkdir(parents=True)
            for name in ("requirements.yml", "requirements-git.yml", "scripts/install-collections.sh", "scripts/collections-installed.py"):
                shutil.copy(ROOT / name, root / name)
            fake = Path(d, "bin/ansible-galaxy")
            fake.parent.mkdir()
            fake.write_text(FAKE_GALAXY)
            fake.chmod(0o755)
            calls = Path(d, "calls")
            calls.write_text("")
            env = child_env({"CALLS": str(calls), "GALAXY": galaxy, "GIT": git, "GALAXY_RETRY_SECONDS": "0"})
            env["PATH"] = f"{fake.parent}:{env['PATH']}"
            r = subprocess.run(["bash", "scripts/install-collections.sh"], cwd=root, env=env, capture_output=True, text=True, check=False)
            return r.returncode, calls.read_text().splitlines(), r.stdout + r.stderr

    def pins(self, **other):
        return " ".join(f"{n.replace('.', '/')}={v}" for n, v in {**self.PINS, **other}.items())

    def test_the_git_file_names_every_pin_at_a_commit_and_only_the_one_dependency_besides(self):
        text = (ROOT / "requirements-git.yml").read_text()
        rows = re.findall(r"^  - name: https://github\.com/ansible-collections/([a-z_.]+)\.git\n    type: git\n"
                          r"    version: [0-9a-f]{40}  # ([0-9.]+)$", text, re.M)
        self.assertEqual(len(rows), len(yaml.safe_load(text)["collections"]))  # every entry has that shape
        named = dict(rows)
        self.assertRegex(named.pop(self.DEPENDENCY), r"^\d+\.\d+\.\d+$")
        self.assertEqual(named, self.PINS)

    def test_galaxy_answering_is_the_only_install(self):
        rc, calls, said = self.run_install("up", "fail")
        self.assertEqual((rc, calls), (0, ["collection install -r requirements.yml -p collections --clear-response-cache"]), said)

    def test_galaxy_down_three_times_installs_the_pins_from_git_without_resolving_dependencies(self):
        rc, calls, said = self.run_install("down", self.pins())
        self.assertEqual(rc, 0, said)
        self.assertEqual(calls, ["collection install -r requirements.yml -p collections --clear-response-cache"] * 3
                         + ["collection install -r requirements-git.yml -p collections --no-deps --force"])
        self.assertIn("::warning::ansible-galaxy could not reach Galaxy in 3 attempts", said)

    def test_a_git_install_that_leaves_another_version_or_none_fails_and_names_it(self):
        name = next(iter(self.PINS))
        for git, holds in ((self.pins(**{name: "0.0.1"}), "0.0.1"),
                           (self.pins().split(" ", 1)[1], "nothing"), ("fail", None)):
            with self.subTest(holds=holds):
                rc, calls, said = self.run_install("down", git)
                self.assertEqual((rc, len(calls)), (1, 4), said)
                self.assertIn("::error::the pinned collections could not be installed from Galaxy (3 attempts) or from git", said)
                if holds:
                    self.assertIn(f"::error::{name}: requirements.yml pins {self.PINS[name]}, collections/ holds {holds}", said)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Checks scripts/bump_image_pin.py (offline, injected registry), scripts/bump-tenant.sh, the reusable bump workflow that runs
them and the bump-tenants workflow that calls it."""
import contextlib
import functools
import http.client
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import bump_image_pin as bump  # noqa: E402
import instance  # noqa: E402
import tenant_model  # noqa: E402
import tenant_test_vars  # noqa: E402
import vendor_manifest  # noqa: E402
from child_env import child_env, isolate, caller_path, patched_environ  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

WF = ROOT / ".github/workflows/platform-bump-tenants.yml"
VAR = "ok_mcp_image"
IMAGE = "ghcr.io/example/ok-mcp"
OLD = "sha256:" + "09e1e5f2" + "0" * 56
NEW = "sha256:" + "37a12ff2" + "1" * 56
REV = "1115593c86e8f9c384745d2bb275d7c6501b3750"
VERSIONS = f'other_image: "x.test/o@sha256:{"a" * 64}"\n{VAR}: "{IMAGE}@{OLD}"\nnext: 1\n'
DOCS = (
    "| Component | Pin | Why |\n|---|---|---|\n"
    f"| other (`other_image`) | `x.test/o@sha256:aaaaaaaa…`, digest only (commit `1234567`, 2026-01-01) | keep |\n"
    f"| ok-mcp (`{VAR}`) | `{IMAGE}@sha256:09e1e5f2…`, digest only (commit `64c15cc`, 2026-11-11) | why. To bump: by hand. |\n"
)


class FakeRegistry:
    """Stands in for the network: maps (method, path) to (status, headers, body)."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, method, url, headers):
        self.calls.append((method, url, dict(headers)))
        key = (method, url)
        if key not in self.routes and ("GET", url) in self.routes and method == "HEAD":
            key = ("GET", url)
        status, hdrs, body = self.routes.get(key, (404, {}, b""))
        return bump.Response(status, hdrs, body if isinstance(body, bytes) else json.dumps(body).encode())


BASE = "https://ghcr.io"
M = f"{BASE}/v2/example/ok-mcp/manifests/"
B = f"{BASE}/v2/example/ok-mcp/blobs/"
TOKEN = (200, {}, {"token": "tok"})
TOKEN_URL = f"{BASE}/token?scope=repository:example/ok-mcp:pull"


def registry(tag_digest=NEW, label=REV, index=True, extra=None):
    cfg = {"config": {"Labels": {"org.opencontainers.image.revision": label} if label else {}}}
    manifest = {"config": {"digest": "sha256:cfg"}}
    routes = {
        ("GET", TOKEN_URL): TOKEN,
        ("HEAD", M + "main"): (200, {"Docker-Content-Digest": tag_digest}, b""),
        ("HEAD", M + NEW): (200, {"Docker-Content-Digest": NEW}, b""),
        ("GET", B + "sha256:cfg"): (200, {}, cfg),
    }
    if index:
        routes[("GET", M + tag_digest)] = (200, {}, {"manifests": [
            {"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}}]})
        routes[("GET", M + "sha256:amd")] = (200, {}, manifest)
    else:
        routes[("GET", M + tag_digest)] = (200, {}, manifest)
    routes[("GET", M + "main")] = routes[("GET", M + tag_digest)]
    routes.update(extra or {})
    return FakeRegistry(routes)


class Edits(unittest.TestCase):
    def test_pin_replacement_touches_only_that_line(self):
        out = bump.replace_pin(VERSIONS, VAR, IMAGE, NEW)
        self.assertEqual(out, VERSIONS.replace(OLD, NEW))
        self.assertEqual(bump.current_pin(out, VAR, IMAGE), NEW)

    def test_pin_errors(self):
        with self.assertRaises(bump.BumpError):
            bump.current_pin(VERSIONS, "missing_var", IMAGE)
        with self.assertRaises(bump.BumpError):
            bump.current_pin(VERSIONS, VAR, "ghcr.io/example/other")
        with self.assertRaises(bump.BumpError):
            bump.current_pin(VERSIONS + f'{VAR}: "{IMAGE}@{OLD}"\n', VAR, IMAGE)
        with self.assertRaises(bump.BumpError):
            bump.current_pin(VERSIONS.replace(OLD, "sha256:abc"), VAR, IMAGE)

    def test_docs_row_gets_short_digest_revision_and_date(self):
        out = bump.replace_docs_row(DOCS, VAR, IMAGE, NEW, REV, "2026-12-01")
        self.assertIn(f"`{IMAGE}@sha256:37a12ff2…`, digest only (commit `1115593`, 2026-12-01)", out)
        self.assertEqual(out.replace("37a12ff2…", "09e1e5f2…").replace("1115593", "64c15cc").replace("2026-12-01", "2026-11-11"), DOCS)

    def test_unknown_revision_is_written_as_unknown(self):
        out = bump.replace_docs_row(DOCS, VAR, IMAGE, NEW, "unknown", "2026-12-01")
        self.assertIn("(commit `unknown`, 2026-12-01)", out)
        again = bump.replace_docs_row(out, VAR, IMAGE, OLD, REV, "2026-12-02")
        self.assertIn("(commit `1115593`, 2026-12-02)", again)

    def test_docs_errors_when_row_or_pattern_is_not_exactly_once(self):
        with self.assertRaises(bump.BumpError):
            bump.replace_docs_row(DOCS.replace("ok_mcp_image", "x"), VAR, IMAGE, NEW, REV, "2026-12-01")
        with self.assertRaises(bump.BumpError):
            bump.replace_docs_row(DOCS.replace("digest only", "pinned"), VAR, IMAGE, NEW, REV, "2026-12-01")
        with self.assertRaises(bump.BumpError):
            bump.replace_docs_row(DOCS + DOCS.splitlines()[-1] + "\n", VAR, IMAGE, NEW, REV, "2026-12-01")


class RepoFiles(unittest.TestCase):
    def test_the_real_docs_and_versions_files_are_accepted_by_the_edits(self):
        docs = instance.tenant_versions_doc().read_text()
        versions = instance.tenant_versions().read_text()
        old = bump.current_pin(versions, VAR, IMAGE)
        self.assertNotEqual(bump.replace_docs_row(docs, VAR, IMAGE, NEW, REV, "2026-12-01"), docs)
        self.assertIn(NEW, bump.replace_pin(versions, VAR, IMAGE, NEW))
        self.assertNotIn(old, bump.replace_pin(versions, VAR, IMAGE, NEW))


class Lookups(unittest.TestCase):
    def test_tag_digest_comes_from_the_header_with_a_bearer_token(self):
        reg = registry()
        self.assertEqual(bump.Registry(IMAGE, reg).tag_digest("main"), NEW)
        method, url, headers = next(c for c in reg.calls if c[1] == M + "main")
        self.assertEqual((method, headers["Authorization"]), ("HEAD", "Bearer tok"))
        self.assertIn("application/vnd.oci.image.index.v1+json", headers["Accept"])

    def test_missing_tag_is_a_clear_error(self):
        reg = registry(extra={("HEAD", M + "main"): (404, {}, b"")})
        with self.assertRaisesRegex(bump.BumpError, r"tag 'main'.*not found"):
            bump.Registry(IMAGE, reg).tag_digest("main")

    def test_digest_must_be_well_formed_and_present_in_the_registry(self):
        r = bump.Registry(IMAGE, registry())
        self.assertEqual(r.verify_digest(NEW), NEW)
        with self.assertRaisesRegex(bump.BumpError, "sha256:"):
            r.verify_digest("sha256:abc")
        with self.assertRaisesRegex(bump.BumpError, "not in the registry"):
            r.verify_digest("sha256:" + "f" * 64)

    def test_revision_via_index_amd64_manifest_and_config_labels(self):
        reg = registry()
        self.assertEqual(bump.Registry(IMAGE, reg).revision(NEW), REV)
        self.assertIn(("GET", M + "sha256:amd"), [(c[0], c[1]) for c in reg.calls])
        self.assertNotIn(("GET", M + "sha256:arm"), [(c[0], c[1]) for c in reg.calls])

    def test_revision_from_a_plain_manifest(self):
        self.assertEqual(bump.Registry(IMAGE, registry(index=False)).revision(NEW), REV)

    def test_missing_or_malformed_label_is_unknown(self):
        self.assertEqual(bump.Registry(IMAGE, registry(label=None)).revision(NEW), "unknown")
        self.assertEqual(bump.Registry(IMAGE, registry(label="not a sha")).revision(NEW), "unknown")

    def test_a_sha256_repository_label_is_a_revision(self):
        self.assertEqual(bump.Registry(IMAGE, registry(label="b" * 64)).revision(NEW), "b" * 64)
        for bad in ("b" * 41, "b" * 63, "b" * 65, "B" * 64):
            self.assertEqual(bump.Registry(IMAGE, registry(label=bad)).revision(NEW), "unknown", bad)

    def test_redirects_must_stay_on_https(self):
        req = urllib.request.Request("https://ghcr.io/x", headers={"Authorization": "Bearer t"})
        with self.assertRaises(bump.BumpError):
            bump.SafeRedirect().redirect_request(req, None, 302, "Found", {}, "http://evil.test/x")

    def test_authorization_is_dropped_on_a_cross_host_redirect_and_kept_on_the_same_host(self):
        req = urllib.request.Request("https://ghcr.io/x", headers={"Authorization": "Bearer t"})
        h = bump.SafeRedirect()
        cross = h.redirect_request(req, None, 302, "Found", {}, "https://pkg-containers.example.test/y")
        self.assertNotIn("Authorization", cross.headers)
        same = h.redirect_request(req, None, 302, "Found", {}, "https://ghcr.io/z")
        self.assertEqual(same.headers["Authorization"], "Bearer t")

    def test_malformed_digest_headers_are_rejected(self):
        for bad in (NEW + "\n", "sha256:abc", "", "md5:" + "a" * 64):
            reg = registry(extra={("HEAD", M + "main"): (200, {"Docker-Content-Digest": bad}, b"")})
            with self.assertRaisesRegex(bump.BumpError, "Docker-Content-Digest"):
                bump.Registry(IMAGE, reg).tag_digest("main")

    def test_a_trailing_newline_does_not_pass_digest_validation(self):
        with self.assertRaises(bump.BumpError):
            bump.Registry(IMAGE, registry()).verify_digest(NEW + "\n")

    def test_index_without_linux_amd64_gives_unknown(self):
        idx = {"manifests": [{"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}}]}
        reg = registry(extra={("GET", M + NEW): (200, {}, idx)})
        self.assertEqual(bump.Registry(IMAGE, reg).revision(NEW), "unknown")

    def test_any_failure_reading_the_label_gives_unknown(self):
        cases = {
            "manifest without config": {("GET", M + "sha256:amd"): (200, {}, {})},
            "blob not json": {("GET", B + "sha256:cfg"): (200, {}, b"<html>")},
            "blob http 500": {("GET", B + "sha256:cfg"): (500, {}, b"")},
            "labels is a list": {("GET", B + "sha256:cfg"): (200, {}, {"config": {"Labels": []}})},
        }
        for name, extra in cases.items():
            self.assertEqual(bump.Registry(IMAGE, registry(extra=extra)).revision(NEW), "unknown", name)

    def test_token_problems_are_errors(self):
        for name, resp in {"not json": (200, {}, b"nope"), "no token": (200, {}, {}), "http 503": (503, {}, b"")}.items():
            reg = registry(extra={("GET", TOKEN_URL): resp})
            with self.assertRaises(bump.BumpError, msg=name):
                bump.Registry(IMAGE, reg).tag_digest("main")

    def test_manifest_that_is_not_json_gives_an_unknown_revision(self):
        reg = registry(extra={("GET", M + NEW): (200, {}, b"nope")})
        self.assertEqual(bump.Registry(IMAGE, reg).revision(NEW), "unknown")

    def test_network_failures_become_bump_errors_with_a_timeout_on_every_call(self):
        seen = []

        class Opener:
            def __init__(self, exc):
                self.exc = exc

            def open(self, request, timeout=None):
                seen.append(timeout)
                raise self.exc

        orig = urllib.request.build_opener
        try:
            for exc in (urllib.error.URLError("down"), TimeoutError("slow"), http.client.InvalidURL("bad"), ConnectionResetError("reset")):
                urllib.request.build_opener = lambda *a, e=exc: Opener(e)
                with self.assertRaises(bump.BumpError, msg=repr(exc)):
                    bump.http_fetch("GET", "https://ghcr.io/x", {})
        finally:
            urllib.request.build_opener = orig
        self.assertTrue(seen and all(t for t in seen))


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.v, self.d, self.out = self.tmp / "versions.yml", self.tmp / "versions.md", self.tmp / "out"
        self.v.write_text(VERSIONS)
        self.d.write_text(DOCS)

    def run_cli(self, *extra, reg=None, env=True):
        argv = ["--var", VAR, "--image", IMAGE, "--versions", str(self.v), "--docs", str(self.d), *extra]
        out, err = io.StringIO(), io.StringIO()
        with patched_environ({"GITHUB_OUTPUT": str(self.out)} if env else {}, unset=() if env else ("GITHUB_OUTPUT",)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):  # main runs in-process
            rc = bump.main(argv, fetch=reg or registry(), today="2026-12-01")
        return rc, out.getvalue(), err.getvalue()

    def outputs(self):
        return dict(l.split("=", 1) for l in self.out.read_text().splitlines()) if self.out.exists() else {}

    def test_the_defaults_are_the_instance_tenant_pin_file_and_its_docs(self):
        inst = self.tmp / "inst"
        for path, text in ((instance.tenant_versions(inst), VERSIONS), (instance.tenant_versions_doc(inst), DOCS)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        with patched_environ({"PLATFORM_INSTANCE_DIR": str(inst)}, unset=("GITHUB_OUTPUT",)), contextlib.redirect_stdout(io.StringIO()):
            rc = bump.main(["--var", VAR, "--image", IMAGE], fetch=registry(), today="2026-12-01")
        self.assertEqual(rc, 0)
        self.assertEqual(bump.current_pin(instance.tenant_versions(inst).read_text(), VAR, IMAGE), NEW)
        self.assertIn(f"`{IMAGE}@{NEW[:15]}…`", instance.tenant_versions_doc(inst).read_text())

    def test_a_tenant_bump_touches_only_the_instance_tenant_pin_files(self):
        """A tenant pin is bumped in the instance's tenant-versions.yml and its docs; the core pin files stay as they are."""
        inst = self.tmp / "inst"
        shutil.copytree(instance.instance_dir(), inst)
        core = {p: p.read_bytes() for p in (instance.core_versions(), ROOT / "docs/versions.md")}
        before = {p: p.read_bytes() for p in inst.rglob("*") if p.is_file()}
        with patched_environ({"PLATFORM_INSTANCE_DIR": str(inst)}, unset=("GITHUB_OUTPUT",)), contextlib.redirect_stdout(io.StringIO()):
            rc = bump.main(["--var", VAR, "--image", IMAGE], fetch=registry(), today="2026-12-01")
        self.assertEqual(rc, 0)
        self.assertEqual({p: p.read_bytes() for p in core}, core)
        self.assertEqual({p for p, b in before.items() if p.read_bytes() != b},
                         {instance.tenant_versions(inst), instance.tenant_versions_doc(inst)})

    def test_up_to_date_changes_nothing(self):
        self.v.write_text(VERSIONS.replace(OLD, NEW))
        before = (self.v.read_bytes(), self.d.read_bytes())
        rc, out, _ = self.run_cli()
        self.assertEqual(rc, 0)
        self.assertIn("up to date", out)
        self.assertEqual(self.outputs(), {"changed": "false"})
        self.assertEqual((self.v.read_bytes(), self.d.read_bytes()), before)

    def test_change_updates_both_files_and_writes_outputs(self):
        rc, _, err = self.run_cli()
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.v.read_text(), VERSIONS.replace(OLD, NEW))
        self.assertIn("(commit `1115593`, 2026-12-01)", self.d.read_text())
        self.assertEqual(self.outputs(), {"changed": "true", "digest": NEW, "short": NEW[7:19], "previous": OLD, "revision": REV})

    def test_works_without_github_output(self):
        rc, _, err = self.run_cli(env=False)
        self.assertEqual(rc, 0, err)

    def test_docs_failure_leaves_the_versions_file_unmodified(self):
        self.d.write_text(DOCS.replace("digest only", "pinned"))
        rc, _, err = self.run_cli()
        self.assertEqual(rc, 1)
        self.assertEqual(self.v.read_text(), VERSIONS)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertFalse(self.out.exists())

    def test_digest_flag_is_validated_and_checked_against_the_registry(self):
        rc, _, err = self.run_cli("--digest", "sha256:xyz")
        self.assertEqual((rc, self.v.read_text()), (1, VERSIONS))
        self.assertIn("sha256:", err)
        rc, _, err = self.run_cli("--digest", "sha256:" + "f" * 64)
        self.assertEqual((rc, self.v.read_text()), (1, VERSIONS))
        self.assertIn("not in the registry", err)
        rc, _, err = self.run_cli("--digest", NEW)
        self.assertEqual((rc, self.v.read_text()), (0, VERSIONS.replace(OLD, NEW)))

    def test_a_network_error_is_one_error_line_and_writes_nothing(self):
        def down(method, url, headers):
            raise bump.BumpError("cannot reach registry: down")

        rc, _, err = self.run_cli(reg=down)
        self.assertEqual((rc, self.v.read_text(), self.d.read_text()), (1, VERSIONS, DOCS))
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertFalse(self.out.exists())

    def test_a_failed_label_lookup_does_not_fail_the_bump(self):
        rc, _, err = self.run_cli(reg=registry(extra={("GET", B + "sha256:cfg"): (500, {}, b"")}))
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.outputs()["revision"], "unknown")
        self.assertIn("(commit `unknown`, 2026-12-01)", self.d.read_text())

    def test_unpublished_main_tag_exits_nonzero_with_a_clear_line(self):
        rc, _, err = self.run_cli(reg=registry(extra={("HEAD", M + "main"): (404, {}, b"")}))
        self.assertEqual(rc, 1)
        self.assertIn("main", err)
        self.assertIn("not found", err)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertEqual(self.v.read_text(), VERSIONS)


def load_wf():
    return yaml.safe_load(WF.read_text())


def jobs():
    return load_wf()["jobs"]


def bump_job():
    return jobs()["bump"]


def matrix_step():
    return next(s for s in jobs()["matrix"]["steps"] if "bump-matrix" in s.get("run", ""))


def script_step():
    return next(s for s in bump_job()["steps"] if "bump-tenant.sh" in s.get("run", ""))


class Workflow(unittest.TestCase):
    def test_permissions_are_read_by_default_and_write_only_in_bump(self):
        wf = load_wf()
        self.assertEqual(wf["permissions"], {"contents": "read"})
        self.assertEqual(list(wf["jobs"]), ["ref", "matrix", "bump"])
        self.assertNotIn("permissions", wf["jobs"]["matrix"])
        self.assertEqual(bump_job()["permissions"], {"contents": "write", "pull-requests": "write", "actions": "write"})

    def test_the_matrix_comes_from_the_tenant_model_and_does_not_fail_fast(self):
        m = jobs()["matrix"]
        self.assertEqual(m["outputs"], {"include": "${{ steps.matrix.outputs.include }}"})
        self.assertEqual(matrix_step()["id"], "matrix")
        self.assertIn('"$(python3 scripts/tenant_model.py bump-matrix)"', matrix_step()["run"])
        runs = [s.get("run") for s in m["steps"]]
        self.assertLess(runs.index("pip install --require-hashes -r requirements.txt"), runs.index(matrix_step()["run"]))
        self.assertEqual(bump_job()["needs"], ["ref", "matrix"])
        self.assertEqual(bump_job()["strategy"], {"fail-fast": False, "matrix": {"include": "${{ fromJSON(needs.matrix.outputs.include) }}"}})

    def test_concurrency_is_per_tenant(self):
        self.assertNotIn("concurrency", load_wf())
        self.assertNotIn("concurrency", jobs()["matrix"])
        self.assertEqual(bump_job()["concurrency"], {"group": "bump-${{ matrix.tenant }}", "cancel-in-progress": True})

    def test_no_environment_and_only_the_workflow_token_in_the_script_step(self):
        for name, job in jobs().items():
            self.assertNotIn("environment", job, name)
        text = WF.read_text()
        # TENANT_READ_TOKEN is optional and only reads a private tenant repository's platform-tenant.yml
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", text)), {"GITHUB_TOKEN", "TENANT_READ_TOKEN"})
        self.assertNotIn("PUSH_TOKEN", text)
        holders = [s for job in jobs().values() for s in job["steps"] if "secrets." in yaml.safe_dump(s)]
        self.assertEqual(holders, [script_step()])

    def test_every_job_runs_only_from_main_and_is_time_boxed(self):
        self.assertNotIn("if", jobs()["ref"])  # it runs from any ref, to refuse all but those allowed_refs lists (scripts/callers-test.py)
        self.assertEqual((jobs()["ref"]["timeout-minutes"], jobs()["ref"]["runs-on"]), (5, "ubuntu-24.04"))
        for name, job in jobs().items():
            if name != "ref":
                self.assertEqual(job["if"], "github.ref == 'refs/heads/main'", name)
                self.assertEqual(job["timeout-minutes"], 10, name)
                self.assertEqual(job["runs-on"], "ubuntu-24.04", name)

    def test_checkout_comes_first_and_keeps_no_credentials(self):
        for name, job in jobs().items():
            for checkout in job["steps"][:2]:  # the caller's tree, then the platform's
                self.assertTrue(str(checkout.get("uses", "")).startswith("actions/checkout@"), name)
                self.assertIs(checkout["with"]["persist-credentials"], False, name)

    def test_every_action_is_pinned_to_a_full_sha_with_its_version_as_in_ci(self):
        uses = re.findall(r"uses:\s*(\S+)\s+#\s*(\S+)", WF.read_text())
        local = re.findall(r"uses:\s*\./", WF.read_text())  # this repository's own actions carry no pin
        self.assertEqual(local, ["uses: ./"] * 2)
        self.assertEqual(len(uses) + len(local), len(re.findall(r"uses:", WF.read_text())))
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        for action, version in uses:
            self.assertRegex(action, r"^[\w./-]+@[0-9a-f]{40}$")
            self.assertRegex(version, r"^v\d+(\.\d+)*$")
            self.assertIn(f"{action}  # {version}", ci)

    def test_inputs_and_matrix_values_reach_shells_only_through_env(self):
        for job in jobs().values():
            for s in job["steps"]:
                self.assertNotIn("${{", s.get("run", ""))
        self.assertEqual(matrix_step()["env"], {"TENANT": "${{ inputs.tenant }}", "DIGESTS": "${{ inputs.digests }}"})
        self.assertEqual(script_step()["run"], "scripts/bump-tenant.sh")
        self.assertEqual(script_step()["env"], {"TENANT_JSON": "${{ toJSON(matrix) }}", "DIGESTS": "${{ inputs.digests }}",
                                                "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}", "GH_REPO": "${{ github.repository }}",
                                                "TENANT_READ_TOKEN": "${{ secrets.TENANT_READ_TOKEN }}"})
        ran = [s.get("name", s.get("uses", s.get("run"))) for s in bump_job()["steps"]][2:]
        self.assertEqual(ran, ["./platform/.github/actions/instance", script_step()["name"], "The platform's tree is unchanged"])
        self.assertIn("./platform/.github/actions/instance", [s.get("uses") for s in jobs()["matrix"]["steps"]])  # the instance, resolved once

    def test_every_run_step_sets_shell_bash_so_pipefail_holds(self):
        steps = [s for job in jobs().values() for s in job["steps"] if "run" in s]
        self.assertEqual(len(steps), 5)
        for s in steps:
            self.assertEqual(s.get("shell"), "bash", s["run"])

    def test_no_per_tenant_bump_workflow_remains(self):
        self.assertEqual(sorted(p.name for p in WF.parent.glob("*bump*")), ["platform-bump-platform.yml", "platform-bump-tenants.yml"])


def run_matrix_step(tenant="", digests=""):
    """The matrix job's step as Actions runs it, on the resolved instance's registry, with GITHUB_OUTPUT captured."""
    with tempfile.TemporaryDirectory() as d:
        Path(d, "python3").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        Path(d, "python3").chmod(0o755)
        out = Path(d, "out")
        out.write_text("")
        env = tenant_test_vars.instance_env({"PATH": f"{d}:{caller_path()}", "TENANT": tenant, "DIGESTS": digests,
                                             "GITHUB_OUTPUT": str(out)})
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", matrix_step()["run"]], cwd=ROOT, env=env,
                           capture_output=True, text=True, check=False)
        return r, out.read_text()


class MatrixStep(unittest.TestCase):
    def included(self, out):
        self.assertTrue(out.startswith("include=") and out.endswith("\n") and out.count("\n") == 1, out)
        return json.loads(out[len("include="):])

    def test_no_tenant_means_every_tenant_of_the_bump_matrix(self):
        r, out = run_matrix_step()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.included(out), list(matrix().values()))
        self.assertEqual(sorted(matrix()), ["ok", "ok-files", "ok-mcp"])

    def test_a_tenant_selects_exactly_that_tenant(self):
        for tenant, item in matrix().items():
            r, out = run_matrix_step(tenant)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(self.included(out), [item])
        r, out = run_matrix_step("ok", f"api={API_NEW},ui={UI_NEW}")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.included(out), [matrix()["ok"]])

    def test_anything_but_an_exact_tenant_name_fails_and_lists_none(self):
        for tenant in ("nosuch", "commsg", "gun", "ok-x", "bump-ok", "Commsgun", "ok ", " ok", "ok.*",
                       ".*", "^ok$", "ok|ok-mcp", "ok,ok-mcp", "ok\nok-mcp",
                       "x\n::warning::y", "$(touch pwned)", "*"):
            with self.subTest(tenant=tenant):
                r, out = run_matrix_step(tenant)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(out, "")
                self.assertRegex(r.stdout, r"^::error::[^\n]*nothing proposed\.\n$")
                self.assertFalse((ROOT / "pwned").exists())
        r, _ = run_matrix_step("nosuch")
        self.assertEqual(r.stdout, "::error::no tenant named nosuch in the bump matrix (ok, ok-mcp, ok-files); "
                                   "nothing proposed.\n")

    def test_digests_without_a_tenant_are_refused(self):
        r, out = run_matrix_step("", f"api={API_NEW}")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(out, "")
        self.assertEqual(r.stdout, "::error::digests names the images of one tenant: set tenant too; nothing proposed.\n")


FAKE = """#!/usr/bin/env python3
import json, os, sys
name = os.path.basename(sys.argv[0])
entry = {"cmd": name, "argv": sys.argv[1:]}
if "--body-file" in sys.argv:
    entry["body"] = open(sys.argv[sys.argv.index("--body-file") + 1]).read()
for a in sys.argv:
    if a.startswith("body=@"):
        entry["body"] = open(a[len("body=@"):]).read()
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(entry) + "\\n")
if name == "gh" and sys.argv[1:3] == ["pr", "list"]:
    print(os.environ.get("FAKE_PR_LIST", "[]"))
if name == "gh" and sys.argv[1:3] == ["run", "list"]:
    print(os.environ.get("FAKE_RUN_LIST", "[]"))
if name == "gh" and sys.argv[1:3] == ["pr", "create"]:
    print("https://github.com/owner/repo/pull/7")
if name == "gh" and sys.argv[1] == "api" and "/compare/" in sys.argv[2]:
    print(os.environ.get("FAKE_BEHIND_BY", "0"))
if name == os.environ.get("FAKE_FAIL_CMD") and os.environ.get("FAKE_FAIL_VERB") in sys.argv:
    sys.exit(1)
"""

SECRET = "ghs_SECRET_TOKEN_VALUE"
HEAD_SHA = "f" * 40
MAIN_SHA = "e" * 40
COMPARE = f"repos/owner/repo/compare/{MAIN_SHA}...{HEAD_SHA}"


def writes_by_gh_api(calls):
    """gh api calls other than the read-only compare of main with the PR head."""
    return [c for c in calls if c["cmd"] == "gh" and c["argv"][0] == "api" and c["argv"][1] != COMPARE]


def compares(calls):
    return [c["argv"] for c in calls if c["cmd"] == "gh" and c["argv"][:2] == ["api", COMPARE]]


def pr_json(state, number, title, fork=False):
    return {"state": state, "number": number, "url": f"https://github.com/owner/repo/pull/{number}", "title": title,
            "headRefOid": HEAD_SHA, "isCrossRepository": fork}


def dispatches(calls):
    return [c["argv"] for c in calls if c["cmd"] == "gh" and c["argv"][:2] == ["workflow", "run"]]


API_OLD, UI_OLD = "sha256:" + "a1" * 32, "sha256:" + "b2" * 32
API_NEW, UI_NEW = "sha256:" + "c3" * 32, "sha256:" + "d4" * 32


class App:
    def __init__(self, name, short):
        self.api_var, self.ui_var = f"{name}_api_image", f"{name}_ui_image"
        self.api_img, self.ui_img = f"ghcr.io/example/{name}-api", f"ghcr.io/example/{name}-ui"
        self.rev = short + "0" * 33


APPS = (App("ok", "145add0"),)  # the example's pair


class PairPins(unittest.TestCase):
    def test_each_pin_line_and_docs_row_has_the_shape_the_bump_script_edits(self):
        versions = instance.tenant_versions().read_text()
        docs = instance.tenant_versions_doc().read_text()
        for a in APPS:
            for var, img in ((a.api_var, a.api_img), (a.ui_var, a.ui_img)):
                self.assertEqual(len(re.findall(rf'^{var}: ".*@(sha256:[0-9a-f]{{64}})"$', versions, re.M)), 1, var)
                digest = bump.current_pin(versions, var, img)
                rows = [l for l in docs.splitlines() if f"`{var}`" in l]
                self.assertEqual(len(rows), 1, var)
                self.assertIn(f"`{img}@{digest[:15]}…`, digest only (commit `", rows[0])
                self.assertNotEqual(bump.replace_docs_row(docs, var, img, API_NEW, a.rev, "2026-12-01"), docs)


COMMIT, OTHER_COMMIT = "1a2b3c4" + "5" * 33, "9f8e7d6" + "5" * 33
SHA256_COMMIT = "7c6b5a4" + "3" * 57
OLDS, NEWS = (API_OLD, UI_OLD), (API_NEW, UI_NEW)
SHIM = """import importlib.util, json, os, sys
os.environ["EDGE_CHECK_INSTANCE"] = "1"  # only FakeRegistry is used, in a scratch repo with its own instance
spec = importlib.util.spec_from_file_location("bump_tests", os.environ["BUMP_TESTS"])
tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tests)
routes = {(m, u): (s, h, b.encode() if isinstance(b, str) else b) for m, u, s, h, b in json.load(open(os.environ["FAKE_ROUTES"]))}
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"cmd": "bump_image_pin.py", "argv": sys.argv[1:]}) + "\\n")
rc = tests.bump.main(sys.argv[1:], fetch=tests.FakeRegistry(routes), today="2026-12-02")
for key in ("revision", "previous"):
    forged = os.environ.get(f"FAKE_OUTPUT_{key.upper()}")
    if forged is not None and f"{key}=" in open(os.environ["GITHUB_OUTPUT"]).read():
        lines = open(os.environ["GITHUB_OUTPUT"]).read().splitlines()
        open(os.environ["GITHUB_OUTPUT"], "w").write("".join((f"{key}={forged}" if l.startswith(f"{key}=") else l) + "\\n" for l in lines))
sys.exit(rc)
"""


VENDOR_SHIM = """import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("vendor_manifest", os.environ["VENDOR_REAL"])
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


def fake(url, token):
    with open(os.environ["FAKE_LOG"], "a") as f:
        f.write(json.dumps({"cmd": "vendor_manifest.py", "argv": sys.argv[1:], "url": url, "token": token}) + "\\n")
    mode = os.environ["FAKE_MANIFEST_MODE"]
    if mode == "absent":
        return None
    return open(os.environ["FAKE_MANIFEST_FILE"], "rb").read() if mode == "present" else mode.encode()


sys.exit(vm.main(sys.argv[1:], fetch=fake))
"""


TENANTS = instance.tenants_dir(Path()).as_posix()


def manifest_text(tenant):
    """A manifest the platform's schema accepts: the example's own."""
    entry = next(e for e in yaml.safe_load(instance.registry_file().read_text())["edge_tenants"] if e["name"] == tenant)
    return (instance.instance_dir() / tenant_model.manifest_path(entry)).read_text()


@functools.cache
def matrix():
    out = subprocess.run([sys.executable, str(ROOT / "scripts/tenant_model.py"), "bump-matrix"], cwd=ROOT,
                         capture_output=True, text=True, check=True, env=tenant_test_vars.instance_env()).stdout
    return {t["tenant"]: t for t in json.loads(out)}


def tenant_routes(item, newest, labels):
    rows = []
    for n, i in enumerate(item["images"]):
        host, path = i["repository"].split("/", 1)
        m, b = f"https://{host}/v2/{path}/manifests/", f"https://{host}/v2/{path}/blobs/"
        rows += [["GET", f"https://{host}/token?scope=repository:{path}:pull", 200, {}, {"token": "tok"}],
                 ["HEAD", m + "main", 200, {"Docker-Content-Digest": newest[n]}, ""]]
        for digest in {OLDS[n], NEWS[n], newest[n]}:
            cfg = "sha256:cfg" + digest[7:15]
            rows += [["GET", m + digest, 200, {}, {"config": {"digest": cfg}}],
                     ["GET", b + cfg, 200, {}, {"config": {"Labels": {bump.REVISION_LABEL: labels[n]} if labels[n] else {}}}]]
    return rows


def title_for(item, digests):
    if len(item["images"]) == 1:
        return f"Bump {item['tenant']} to sha256:{digests[0][7:19]}…"
    return f"Bump {item['tenant']} to " + " / ".join(f"{i['name']} sha256:{d[7:19]}…" for i, d in zip(item["images"], digests))


INST = "inst"  # the instance in run_bump's temporary checkout


def new_paths(d):
    """Where scripts/bump-tenant.sh reads and stages the pins: the instance's tenant pin file and its docs."""
    inst = Path(d, INST)
    return instance.tenant_versions(inst), instance.tenant_versions_doc(inst)


def run_bump(tenant, item=None, newest=None, labels=None, docs_commits=None, prs=None, ci_runs=None, behind="0",
             digests=None, digests_raw=None, tenant_json=None, forged_revision=None,
             forged_previous=None, fail=None, extra_docs="", all_pins=False, manifest="present", read_token=None, vendored_before=False):
    """Runs scripts/bump-tenant.sh on a fake registry, git and gh."""
    item = item or matrix()[tenant]
    n = len(item["images"])
    newest = newest or NEWS[:n]
    labels = labels or [COMMIT] * n
    docs_commits = docs_commits or [COMMIT[:7]] * n
    others = [i for t in matrix().values() if t["tenant"] != item["tenant"] for i in t["images"]] if all_pins else []
    with tempfile.TemporaryDirectory() as d:
        versions, docs = new_paths(d)
        for p in (versions, docs):
            p.parent.mkdir(parents=True, exist_ok=True)
        Path(d, "scripts").mkdir()
        Path(d, "scripts/bump_image_pin.py").write_text(SHIM)
        Path(d, "scripts/vendor_manifest.py").write_text(VENDOR_SHIM)
        entry_path = f"{TENANTS}/{item['tenant']}/manifest.yml"
        Path(d, INST, entry_path).parent.mkdir(parents=True, exist_ok=True)
        Path(d, INST, entry_path).write_text("old: true\n")
        instance.registry_file(Path(d, INST)).write_text(
            f"---\n# kept\nedge_tenants:\n  - name: other\n    source: example/other\n    manifest: {TENANTS}/other/manifest.yml\n"
            f"  - name: {item['tenant']}\n    source: {item['source']}\n    manifest: {entry_path}\n    # kept too\n    subnet: 172.16.200.0/28\n")
        Path(d, "manifest.yml").write_text(manifest_text(item["tenant"]))
        if vendored_before:
            Path(d, INST, entry_path).write_text(manifest_text(item["tenant"]))
        versions.write_text(
            "".join(f'{i["pin"]}: "{i["repository"]}@{OLDS[k]}"\n' for k, i in enumerate(item["images"]))
            + "".join(other_pin_line(i) for i in others))
        docs.write_text("".join(
            f'| {i["name"]} (`{i["pin"]}`) | `{i["repository"]}@{OLDS[k][:15]}…`, digest only (commit `{docs_commits[k]}`, 2026-11-30) | x |\n'
            for k, i in enumerate(item["images"])) + extra_docs + "".join(other_docs_row(i) for i in others))
        Path(d, "bin").mkdir()
        Path(d, "tmp").mkdir()
        for name, text in (("git", FAKE), ("gh", FAKE), ("python3", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')):
            Path(d, "bin", name).write_text(text)
            Path(d, "bin", name).chmod(0o755)
        Path(d, "routes.json").write_text(json.dumps(tenant_routes(item, newest, labels)))
        log, summary = Path(d, "log"), Path(d, "summary")
        env = child_env({"PATH": f"{d}/bin:{caller_path()}", "FAKE_LOG": str(log), "FAKE_ROUTES": str(Path(d, "routes.json")),
                         "BUMP_TESTS": str(Path(__file__).resolve()), "FAKE_PR_LIST": json.dumps(prs or []),
                         "FAKE_RUN_LIST": json.dumps(ci_runs or []), "FAKE_BEHIND_BY": behind, "GH_TOKEN": SECRET,
                         "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": MAIN_SHA, "GITHUB_STEP_SUMMARY": str(summary),
                         "RUNNER_TEMP": str(Path(d, "tmp")), "PLATFORM_INSTANCE_DIR": str(Path(d, INST)),
                         "VENDOR_REAL": str(ROOT / "scripts/vendor_manifest.py"), "FAKE_MANIFEST_FILE": str(Path(d, "manifest.yml")),
                         "FAKE_MANIFEST_MODE": manifest})
        if read_token:
            env["TENANT_READ_TOKEN"] = read_token
        if forged_revision is not None:
            env["FAKE_OUTPUT_REVISION"] = forged_revision
        if forged_previous is not None:
            env["FAKE_OUTPUT_PREVIOUS"] = forged_previous
        if fail:
            env["FAKE_FAIL_CMD"], env["FAKE_FAIL_VERB"] = fail
        given = digests or [None] * n
        env["TENANT_JSON"] = json.dumps(item) if tenant_json is None else tenant_json
        raw = digests_raw if digests_raw is not None else ",".join(f"{i['name']}={g}" for i, g in zip(item["images"], given) if g)
        if raw:
            env["DIGESTS"] = raw
        r = subprocess.run(["bash", str(ROOT / "scripts/bump-tenant.sh")], cwd=d, env=env, capture_output=True, text=True, check=False)
        calls = [json.loads(l.replace(d, "<tmp>")) for l in log.read_text().splitlines()] if log.exists() else []
        for c in calls:  # every git command names the instance's repository; the argv the tests read starts after it
            if c["cmd"] == "git":
                c["in"], c["argv"] = (c["argv"][1], c["argv"][2:]) if c["argv"][:1] == ["-C"] else (None, c["argv"])
        return {"rc": r.returncode, "out": r.stdout + r.stderr, "summary": summary.read_text() if summary.exists() else "",
                "calls": calls,
                "versions": versions.read_text(), "docs": docs.read_text(), "pwned": Path(d, "pwned").exists(),
                "registry": instance.registry_file(Path(d, INST)).read_text(),
                "manifest": Path(d, INST, entry_path).read_text(), "manifest_expected": Path(d, "manifest.yml").read_text()}


def other_pin_line(image):
    return f'{image["pin"]}: "{image["repository"]}@sha256:{"9" * 64}"\n'


def other_docs_row(image):
    return f'| {image["name"]} (`{image["pin"]}`) | `{image["repository"]}@sha256:99999999…`, digest only (commit `9999999`, 2026-11-01) | x |\n'


def calls_of(run, cmd, verb=None):
    return [c for c in run["calls"] if c["cmd"] == cmd and (verb is None or verb in c["argv"])]


def created_pr(run):
    prs = calls_of(run, "gh", "create")
    return prs[0] if prs else None


class VendorRecord(unittest.TestCase):
    TEXT = "edge_tenants:\n  - name: a\n    manifest: m/a.yml\n  - name: b\n    manifest: {path: m/b.yml, source: o/b, commit: " + "1" * 40 + "}\n"

    def test_a_string_becomes_a_record_and_a_record_is_updated(self):
        out = vendor_manifest.with_record(self.TEXT, "a", "m/a.yml", "o/a", "2" * 40)
        self.assertIn("    manifest: {path: m/a.yml, source: o/a, commit: " + "2" * 40 + "}\n", out)
        self.assertIn("    manifest: {path: m/b.yml, source: o/b, commit: " + "1" * 40 + "}\n", out)
        out = vendor_manifest.with_record(out, "b", "m/b.yml", "o/b", "3" * 40)
        self.assertEqual(out.count("3" * 40), 1)
        self.assertEqual(out.count("1" * 40), 0)

    def test_an_unknown_tenant_or_a_block_manifest_is_refused(self):
        with self.assertRaises(vendor_manifest.Refused):
            vendor_manifest.with_record(self.TEXT, "c", "m/c.yml", "o/c", "2" * 40)
        with self.assertRaises(vendor_manifest.Refused):
            vendor_manifest.with_record("edge_tenants:\n  - name: a\n    manifest:\n      path: m/a.yml\n", "a", "m/a.yml", "o/a", "2" * 40)


class RegistrySchema(unittest.TestCase):
    def errors(self, manifest):
        from jsonschema import Draft202012Validator
        schema = json.loads((ROOT / "schemas/tenant-registry.schema.json").read_text())
        entry = {"name": "t", "manifest": manifest, "images": {}, "subnet": "172.16.200.0/28"}
        return list(Draft202012Validator({"$ref": "#/$defs/tenant", "$defs": schema["$defs"]}).iter_errors(entry))

    def test_a_path_and_a_record_are_both_a_manifest(self):
        self.assertEqual(self.errors(f"{TENANTS}/t/manifest.yml"), [])
        self.assertEqual(self.errors({"path": f"{TENANTS}/t/manifest.yml", "source": "o/t", "commit": "a" * 40}), [])

    def test_a_record_takes_a_sha256_commit(self):
        good = {"path": f"{TENANTS}/t/manifest.yml", "source": "o/t", "commit": "a" * 64}
        self.assertEqual(self.errors(good), [])
        for bad in ("a" * 41, "a" * 63, "a" * 65, "A" * 64):
            self.assertNotEqual(self.errors({**good, "commit": bad}), [], bad)

    def test_a_record_needs_its_three_fields_in_shape(self):
        good = {"path": f"{TENANTS}/t/manifest.yml", "source": "o/t", "commit": "a" * 40}
        for bad in ({**good, "commit": "a" * 7}, {**good, "commit": "A" * 40}, {**good, "path": "../x.yml"},
                    {k: v for k, v in good.items() if k != "source"}, {**good, "extra": 1}):
            self.assertNotEqual(self.errors(bad), [], bad)


class Tenant(unittest.TestCase):
    """scripts/bump-tenant.sh, one matrix item at a time, on the fake registry, git and gh."""

    def assert_nothing_written(self, run):
        for verb in ("checkout", "add", "commit", "push"):
            self.assertEqual(calls_of(run, "git", verb), [], verb)
        self.assertEqual(calls_of(run, "gh", "create"), [])
        self.assertEqual(writes_by_gh_api(run["calls"]), [])

    def assert_rebuilt(self, run, tenant):
        branch = f"bump/{tenant}"
        self.assertEqual(calls_of(run, "git", "checkout")[0]["argv"], ["checkout", "-B", branch])
        self.assertEqual({c["in"] for c in calls_of(run, "git")}, {f"<tmp>/{INST}"})  # never the directory the script runs in
        self.assertEqual([c["argv"] for c in calls_of(run, "git", "push")],
                         [["push", "--force", f"https://x-access-token:{SECRET}@github.com/owner/repo.git", f"HEAD:refs/heads/{branch}"]])
        self.assertEqual(dispatches(run["calls"]), [["workflow", "run", "ci.yml", "--ref", branch]])
        self.assertNotIn(SECRET, run["out"] + run["summary"])

    def test_single_image_title_and_body(self):
        run = run_bump("ok-mcp")
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertEqual([c["argv"] for c in calls_of(run, "bump_image_pin.py")],
                         [["--var", "ok_mcp_image", "--image", "ghcr.io/example/ok-mcp"]])
        self.assert_rebuilt(run, "ok-mcp")
        pr = created_pr(run)
        title = f"Bump ok-mcp to sha256:{API_NEW[7:19]}…"
        self.assertEqual(pr["argv"][pr["argv"].index("--title") + 1], title)
        commit = calls_of(run, "git", "commit")[0]["argv"]
        self.assertEqual(commit[commit.index("-m") + 1], title)
        self.assertTrue(pr["body"].startswith(f"Previous: `{API_OLD}`\nNew: `{API_NEW}`\n\n"), pr["body"])
        self.assertIn(f"https://github.com/example/ok-mcp/commit/{COMMIT}", pr["body"])
        self.assertIn(API_NEW, run["versions"])

    def test_pair_title_and_body(self):
        for tenant in ("ok",):
            run = run_bump(tenant)
            self.assertEqual(run["rc"], 0, run["out"])
            self.assertEqual([c["argv"][1] for c in calls_of(run, "bump_image_pin.py")], [f"{tenant}_api_image", f"{tenant}_ui_image"])
            self.assert_rebuilt(run, tenant)
            pr = created_pr(run)
            self.assertEqual(pr["argv"][pr["argv"].index("--title") + 1],
                             f"Bump {tenant} to api sha256:{API_NEW[7:19]}… / ui sha256:{UI_NEW[7:19]}…")
            self.assertTrue(pr["body"].startswith(f"API previous: `{API_OLD}`\nAPI new: `{API_NEW}`\n"
                                                  f"UI previous: `{UI_OLD}`\nUI new: `{UI_NEW}`\n\n"), pr["body"])
            self.assertIn(f"https://github.com/example/{tenant}/commit/{COMMIT}", pr["body"])

    def test_pair_from_different_commits_proposes_nothing(self):
        run = run_bump("ok", labels=[COMMIT, OTHER_COMMIT])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertIn(f"::warning::ok images are from different commits or unlabelled (api {COMMIT}, ui {OTHER_COMMIT}); nothing proposed.",
                      run["out"])
        self.assertEqual(run["summary"], f"ok images are from different commits or unlabelled (api `{COMMIT}`, ui `{OTHER_COMMIT}`); nothing proposed.\n")
        self.assert_nothing_written(run)
        self.assertEqual(calls_of(run, "gh"), [])

    def test_unchanged_sibling_commit_comes_from_the_docs_row(self):
        run = run_bump("ok", newest=[API_OLD, UI_NEW])
        self.assertEqual(run["rc"], 0, run["out"])
        pr = created_pr(run)
        self.assertEqual(pr["argv"][pr["argv"].index("--title") + 1], f"Bump ok to api sha256:{API_OLD[7:19]}… / ui sha256:{UI_NEW[7:19]}…")
        self.assertIn(f"API previous: `{API_OLD}`\nAPI new: `{API_OLD}` (unchanged)\nUI previous: `{UI_OLD}`\nUI new: `{UI_NEW}`\n", pr["body"])
        refused = run_bump("ok", newest=[API_OLD, UI_NEW], docs_commits=[OTHER_COMMIT[:7], COMMIT[:7]])
        self.assertIn(f"(api {OTHER_COMMIT[:7]}, ui {COMMIT}); nothing proposed.", refused["out"])
        self.assert_nothing_written(refused)
        prefix_only = run_bump("ok", newest=[API_OLD, UI_NEW], docs_commits=[COMMIT[:6], COMMIT[:7]])
        self.assert_nothing_written(prefix_only)

    def test_unlabelled_image_proposes_nothing(self):
        for labels in ([COMMIT, None], [None, COMMIT], [None, None]):
            run = run_bump("ok", labels=labels)
            self.assertEqual(run["rc"], 0, run["out"])
            self.assertIn("::warning::ok images are from different commits or unlabelled (api ", run["out"])
            self.assertIn("unknown", run["summary"])
            self.assert_nothing_written(run)
        single = run_bump("ok-mcp", labels=[None])
        self.assertEqual(single["rc"], 0, single["out"])
        self.assertIn("Source commit: unknown (this image has no org.opencontainers.image.revision label).", created_pr(single)["body"])

    def test_already_proposed_digests_only_start_ci_when_missing(self):
        for tenant, message in (("ok", "these digests are already proposed: https://github.com/owner/repo/pull/7"),
                                ("ok-mcp", f"{API_NEW} is already proposed: https://github.com/owner/repo/pull/7")):
            open_pr = [pr_json("OPEN", 7, title_for(matrix()[tenant], NEWS))]
            ran = run_bump(tenant, prs=open_pr, ci_runs=[{"headSha": HEAD_SHA}])
            self.assertEqual(ran["rc"], 0, ran["out"])
            self.assertIn(message, ran["out"])
            self.assertEqual(ran["summary"], message.replace(API_NEW, f"`{API_NEW}`") + "\n")
            self.assert_nothing_written(ran)
            self.assertEqual(dispatches(ran["calls"]), [])
            missing = run_bump(tenant, prs=open_pr, ci_runs=[{"headSha": "0" * 40}])
            self.assert_nothing_written(missing)
            self.assertEqual(missing["summary"], ran["summary"])
            self.assertIn(f"No ci run for its head {HEAD_SHA}; starting one.", missing["out"])
            self.assertEqual(dispatches(missing["calls"]), [["workflow", "run", "ci.yml", "--ref", f"bump/{tenant}"]])

    def test_open_pr_behind_main_is_rebuilt(self):
        title = title_for(matrix()["ok"], NEWS)
        run = run_bump("ok", prs=[pr_json("OPEN", 7, title)], ci_runs=[{"headSha": HEAD_SHA}], behind="2")
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertEqual(compares(run["calls"]), [["api", COMPARE, "--jq", ".behind_by"]])
        self.assert_rebuilt(run, "ok")
        self.assertEqual(calls_of(run, "gh", "create"), [])
        edits = writes_by_gh_api(run["calls"])
        self.assertEqual([e["argv"][:4] for e in edits], [["api", "-X", "PATCH", "repos/owner/repo/pulls/7"]])
        self.assertIn(f"title={title}", edits[0]["argv"])
        self.assertEqual(run["summary"], "Updated https://github.com/owner/repo/pull/7\n")
        self.assertIn("https://github.com/owner/repo/pull/7 is 2 commit(s) behind main; rebuilding its branch.\n", run["out"])

    def test_a_new_pr_is_one_bot_commit_on_main_with_the_whole_body(self):
        for tenant, item in matrix().items():
            run = run_bump(tenant)
            self.assertEqual(run["rc"], 0, run["out"])
            title = title_for(item, NEWS)
            self.assertEqual([c["argv"] for c in calls_of(run, "git", "commit")],
                             [["-c", "user.name=github-actions[bot]", "-c",
                               "user.email=41898282+github-actions[bot]@users.noreply.github.com", "commit", "-m", title]])
            pr = created_pr(run)
            self.assertEqual(pr["argv"], ["pr", "create", "--base", "main", "--head", f"bump/{tenant}", "--title", title,
                                          "--body-file", "<tmp>/tmp/bump-body.md"])
            if len(item["images"]) == 1:
                digests, newer = f"Previous: `{API_OLD}`\nNew: `{API_NEW}`\n", "a newer image is"
            else:
                digests = f"API previous: `{API_OLD}`\nAPI new: `{API_NEW}`\nUI previous: `{UI_OLD}`\nUI new: `{UI_NEW}`\n"
                newer = "newer images are"
            self.assertEqual(pr["body"], digests + (
                f"\nSource commit, as labelled by the image (not verified): https://github.com/{item['source']}/commit/{COMMIT}\n"
                f"Manifest: platform-tenant.yml at `{COMMIT}`, changed.\n"
                "\nMerging this deploys nothing: run deploy (tailnet) afterwards.\n"
                "CI for this PR was started by the bump-tenants workflow (PRs opened with the workflow token do not trigger it).\n"
                f"This branch is rebuilt by that workflow when {newer} published; commits added to it by hand are lost.\n"))
            self.assertEqual(run["summary"], "Opened https://github.com/owner/repo/pull/7\n")
            self.assertTrue(run["out"].endswith("\nOpened https://github.com/owner/repo/pull/7\n"), run["out"])
            self.assertEqual([(c["cmd"], c["argv"][0] if c["cmd"] == "gh" else next(a for a in c["argv"] if not a.startswith(("-", "user."))))
                              for c in run["calls"] if c["cmd"] in ("git", "gh")],
                             [("gh", "pr"), ("git", "checkout"), ("git", "add"), ("git", "commit"), ("git", "push"), ("gh", "pr"),
                              ("gh", "workflow")])

    def test_rejected_title_is_not_proposed_again(self):
        url = "https://github.com/owner/repo/pull/9"
        for tenant, message in (("ok", f"this bump was rejected (PR closed without merging: {url}); not proposed again."),
                                ("ok-mcp", f"{API_NEW} was rejected (PR closed without merging: {url}); not proposed again.")):
            run = run_bump(tenant, prs=[pr_json("CLOSED", 9, title_for(matrix()[tenant], NEWS))])
            self.assertEqual(run["rc"], 0, run["out"])
            self.assertIn("::warning::" + message, run["out"])
            self.assertEqual(run["summary"], message.replace(API_NEW, f"`{API_NEW}`") + "\n")
            self.assert_nothing_written(run)
            self.assertEqual(dispatches(run["calls"]), [])

    def test_fork_branches_of_the_same_name_are_ignored(self):
        title = title_for(matrix()["ok"], NEWS)
        run = run_bump("ok", prs=[pr_json("OPEN", 4, "Bump ok to x", fork=True), pr_json("CLOSED", 5, title, fork=True)])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertNotIn("::warning::", run["out"])
        self.assert_rebuilt(run, "ok")
        self.assertIsNotNone(created_pr(run))
        self.assertEqual(writes_by_gh_api(run["calls"]), [])

    def test_body_names_the_bump_tenants_workflow(self):
        for tenant in matrix():
            body = created_pr(run_bump(tenant))["body"]
            self.assertIn("CI for this PR was started by the bump-tenants workflow (PRs opened with the workflow token do not trigger it).\n", body)
            self.assertNotIn(f"bump-{tenant}", body)

    def test_up_to_date_pins_propose_nothing(self):
        for tenant, line in (("ok-mcp", "ok-mcp pin is up to date.\n"), ("ok", "ok pins are up to date.\n")):
            run = run_bump(tenant, newest=list(OLDS))
            self.assertEqual(run["rc"], 0, run["out"])
            self.assertEqual(run["summary"], line)
            self.assert_nothing_written(run)
            self.assertEqual(calls_of(run, "gh"), [])

    def test_chosen_digests_reach_only_their_image(self):
        run = run_bump("ok", newest=list(OLDS), digests=[None, UI_NEW])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertEqual([c["argv"] for c in calls_of(run, "bump_image_pin.py")],
                         [["--var", "ok_api_image", "--image", "ghcr.io/example/ok-api"],
                          ["--var", "ok_ui_image", "--image", "ghcr.io/example/ok-ui", "--digest", UI_NEW]])
        self.assertIn(f"UI new: `{UI_NEW}`\n", created_pr(run)["body"])

    def test_a_revision_that_is_not_a_commit_or_unknown_is_refused(self):
        for forged in ("[x](https://evil.test)", COMMIT.upper(), f"{COMMIT}\n**merged**", f"{COMMIT}\nrevision=abc", COMMIT[:7], ""):
            for tenant in ("ok-mcp", "ok"):
                with self.subTest(tenant=tenant, forged=forged):
                    run = run_bump(tenant, forged_revision=forged)
                    self.assertNotEqual(run["rc"], 0, run["out"])
                    self.assertIn(f"::error::{tenant} image ", run["out"])
                    self.assertIn("nothing proposed", run["out"])
                    self.assertEqual([c for c in run["calls"] if c["cmd"] in ("git", "gh")], [])
        for ok in ("unknown", COMMIT):
            self.assertEqual(run_bump("ok-mcp", forged_revision=ok)["rc"], 0, ok)

    def test_a_previous_pin_that_is_not_a_digest_is_refused(self):
        # bump_image_pin.py has no non-digest form: a missing or malformed pin fails it, and an unchanged image reports none.
        for forged in (f"{API_OLD}\n**merged**", f"{API_OLD}\nprevious=x", "[x](https://evil.test)", f"`{API_OLD}`",
                       API_OLD.upper(), API_OLD[:-1], "sha256:", "none", ""):
            for tenant in ("ok-mcp", "ok"):
                with self.subTest(tenant=tenant, forged=forged):
                    run = run_bump(tenant, forged_previous=forged)
                    self.assertNotEqual(run["rc"], 0, run["out"])
                    self.assertIn(f"::error::{tenant} image ", run["out"])
                    self.assertIn("nothing proposed", run["out"])
                    self.assertEqual([c for c in run["calls"] if c["cmd"] in ("git", "gh")], [])
        self.assertEqual(run_bump("ok-mcp", forged_previous=API_OLD)["rc"], 0)

    def test_a_failing_pr_lookup_stops_before_anything_is_written(self):
        for tenant in matrix():
            run = run_bump(tenant, fail=("gh", "list"))
            self.assertNotEqual(run["rc"], 0, tenant)
            self.assert_nothing_written(run)
            self.assertEqual(dispatches(run["calls"]), [])
            self.assertNotIn(SECRET, run["out"] + run["summary"])

    def test_a_failing_push_opens_no_pr_and_starts_no_ci(self):
        for tenant in matrix():
            run = run_bump(tenant, fail=("git", "push"))
            self.assertNotEqual(run["rc"], 0, tenant)
            for verb in ("create", "api", "workflow"):
                self.assertEqual(calls_of(run, "gh", verb), [], (tenant, verb))
            self.assertNotIn(SECRET, run["out"] + run["summary"])

    def test_more_than_one_docs_row_for_an_unchanged_image_is_refused(self):
        for second in (COMMIT[:7], "deadbee"):
            dup = f"| api again (`ok_api_image`) | `ghcr.io/example/ok-api@sha256:a1a1a1a1…`, digest only (commit `{second}`, 2026-11-30) | x |\n"
            run = run_bump("ok", newest=[API_OLD, UI_NEW], extra_docs=dup)
            self.assertEqual(run["rc"], 0, run["out"])
            self.assertIn("::warning::ok images are from different commits or unlabelled (api unknown, ", run["out"])
            self.assert_nothing_written(run)

    def test_an_open_pr_and_a_rejection_of_the_same_title(self):
        title = title_for(matrix()["ok-mcp"], NEWS)
        both = [pr_json("CLOSED", 1, title), pr_json("OPEN", 2, title)]
        run = run_bump("ok-mcp", prs=both, ci_runs=[{"headSha": HEAD_SHA}])
        self.assertNotIn("::warning::", run["out"])
        self.assert_nothing_written(run)
        run = run_bump("ok-mcp", prs=both, behind="1")
        self.assertNotIn("::warning::", run["out"])
        self.assert_rebuilt(run, "ok-mcp")
        run = run_bump("ok-mcp", prs=[pr_json("CLOSED", 9, title), pr_json("OPEN", 10, "Bump ok-mcp to sha256:cdcdcdcdcdcd…")])
        self.assertIn("::warning::", run["out"])
        self.assert_nothing_written(run)

    def test_each_tenant_bumps_on_its_own_branch_and_only_its_own_pins(self):
        for tenant, item in matrix().items():
            run = run_bump(tenant, all_pins=True)
            self.assertEqual(run["rc"], 0, run["out"])
            self.assert_rebuilt(run, tenant)
            self.assertEqual([c["argv"] for c in calls_of(run, "git", "add")],
                             [["add", *map(str, new_paths("<tmp>")), f"<tmp>/{INST}/{TENANTS}/{tenant}/manifest.yml", str(instance.registry_file(Path(f"<tmp>/{INST}")))]])
            for other in (i for t in matrix().values() if t["tenant"] != tenant for i in t["images"]):
                self.assertIn(other_pin_line(other), run["versions"])
                self.assertIn(other_docs_row(other), run["docs"])
            for k, i in enumerate(item["images"]):
                self.assertIn(f'{i["pin"]}: "{i["repository"]}@{NEWS[k]}"\n', run["versions"])

    def test_manifest_is_vendored_from_the_image_commit(self):
        run = run_bump("ok-mcp")
        self.assertEqual(run["rc"], 0, run["out"])
        (call,) = calls_of(run, "vendor_manifest.py")
        self.assertEqual(call["argv"], ["--tenant", "ok-mcp", "--source", "example/ok-mcp", "--commit", COMMIT])
        self.assertEqual(call["url"], f"https://raw.githubusercontent.com/example/ok-mcp/{COMMIT}/platform-tenant.yml")
        self.assertEqual(run["manifest"], run["manifest_expected"])
        record = f"    manifest: {{path: {TENANTS}/ok-mcp/manifest.yml, source: example/ok-mcp, commit: {COMMIT}}}\n"
        self.assertIn(record, run["registry"])
        self.assertIn("# kept\n", run["registry"])
        self.assertIn(f"    manifest: {TENANTS}/other/manifest.yml\n", run["registry"])  # another tenant's line is not touched
        self.assertIn("    # kept too\n    subnet: 172.16.200.0/28\n", run["registry"])

    def test_missing_manifest_proposes_nothing(self):
        run = run_bump("ok-mcp", manifest="absent")
        self.assertEqual(run["rc"], 0, run["out"])
        message = f"ok-mcp has no platform-tenant.yml at {COMMIT}; nothing proposed."
        self.assertIn(f"::warning::{message}", run["out"])
        self.assertEqual(run["summary"], f"ok-mcp has no platform-tenant.yml at `{COMMIT}`; nothing proposed.\n")
        self.assert_nothing_written(run)
        self.assertEqual(run["manifest"], "old: true\n")
        self.assertNotIn("commit:", run["registry"])

    def test_invalid_manifest_is_refused_and_nothing_proposed(self):
        run = run_bump("ok-mcp", manifest="not: a manifest\n")
        self.assertEqual(run["rc"], 1, run["out"])
        self.assertIn("does not match schemas/tenant-manifest.schema.json", run["out"])
        self.assertIn("ok-mcp: its platform-tenant.yml at", run["out"])
        self.assert_nothing_written(run)
        self.assertEqual(run["manifest"], "old: true\n")

    def test_manifest_change_appears_in_the_pr_diff(self):
        changed = run_bump("ok-mcp")
        self.assertIn("Manifest: platform-tenant.yml at `" + COMMIT + "`, changed.\n", created_pr(changed)["body"])
        same = run_bump("ok-mcp", vendored_before=True)
        self.assertEqual(same["rc"], 0, same["out"])
        self.assertIn("Manifest: platform-tenant.yml at `" + COMMIT + "`, unchanged.\n", created_pr(same)["body"])
        self.assertEqual([c["argv"][0] for c in calls_of(same, "git", "add")], ["add"])  # the record is staged even when the file is not new

    def test_private_source_uses_the_read_token(self):
        run = run_bump("ok-mcp", read_token="tok_PRIVATE")
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertEqual(calls_of(run, "vendor_manifest.py")[0]["token"], "tok_PRIVATE")
        self.assertNotIn("tok_PRIVATE", run["out"] + run["summary"] + created_pr(run)["body"])
        self.assertIsNone(calls_of(run_bump("ok-mcp"), "vendor_manifest.py")[0]["token"])

    def test_an_unlabelled_image_keeps_its_manifest(self):
        run = run_bump("ok-mcp", labels=[None])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertEqual(calls_of(run, "vendor_manifest.py"), [])
        self.assertIn("Manifest: not vendored (the images carry no source commit).\n", created_pr(run)["body"])
        self.assertEqual(run["manifest"], "old: true\n")

    def test_an_unanswered_compare_leaves_the_pr_as_is_and_fails(self):
        title = title_for(matrix()["ok-mcp"], NEWS)
        for fail, behind in ((("gh", "api"), "0"), (None, ""), (None, "null"), (None, "3\n4")):
            with self.subTest(fail=fail, behind=behind):
                run = run_bump("ok-mcp", prs=[pr_json("OPEN", 7, title)], fail=fail, behind=behind)
                self.assertNotEqual(run["rc"], 0)
                self.assert_nothing_written(run)
                self.assertEqual(dispatches(run["calls"]), [])
                self.assertIn("::error::could not tell whether https://github.com/owner/repo/pull/7 is behind main; it is left as is.",
                              run["out"])

    def test_a_closed_or_merged_pr_with_another_title_does_not_block_a_new_pr(self):
        other = "Bump ok-mcp to sha256:cdcdcdcdcdcd…"
        run = run_bump("ok-mcp", prs=[pr_json("MERGED", 8, other), pr_json("CLOSED", 9, other)])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertNotIn("::warning::", run["out"])
        self.assert_rebuilt(run, "ok-mcp")
        self.assertIsNotNone(created_pr(run))

    def test_pr_lookup_is_for_the_one_bump_branch_in_every_state(self):
        for tenant in matrix():
            argv = calls_of(run_bump(tenant), "gh", "list")[0]["argv"]
            self.assertEqual(argv, ["pr", "list", "--head", f"bump/{tenant}", "--state", "all", "--limit", "200",
                                    "--json", "state,number,url,title,headRefOid,isCrossRepository"])

    def test_open_pr_for_older_digests_is_updated_not_duplicated(self):
        for tenant in matrix():
            run = run_bump(tenant, prs=[pr_json("OPEN", 3, f"Bump {tenant} to older"), pr_json("MERGED", 2, "older")])
            self.assertEqual(run["rc"], 0, run["out"])
            self.assert_rebuilt(run, tenant)
            self.assertEqual(calls_of(run, "gh", "create"), [])
            edits = writes_by_gh_api(run["calls"])
            self.assertEqual(len(edits), 1)
            self.assertEqual(edits[0]["argv"][:4], ["api", "-X", "PATCH", "repos/owner/repo/pulls/3"])
            self.assertIn(f"title={title_for(matrix()[tenant], NEWS)}", edits[0]["argv"])
            self.assertRegex(edits[0]["body"], rf"(^|\n)(API )?[Nn]ew: `{API_NEW}`\n")
            self.assertIn("Updated https://github.com/owner/repo/pull/3", run["summary"])

    def test_a_sha256_source_is_bumped_and_vendored(self):
        for tenant in ("ok-mcp", "ok"):
            with self.subTest(tenant=tenant):
                n = len(matrix()[tenant]["images"])
                run = run_bump(tenant, labels=[SHA256_COMMIT] * n, docs_commits=[SHA256_COMMIT[:7]] * n)
                self.assertEqual(run["rc"], 0, run["out"])
                self.assertIn(f"https://github.com/example/{tenant}/commit/{SHA256_COMMIT}", created_pr(run)["body"])
                self.assertEqual(calls_of(run, "vendor_manifest.py")[0]["argv"][-1], SHA256_COMMIT)
                self.assertIn(f"commit: {SHA256_COMMIT}}}", run["registry"])
                self.assertIn(f"(commit `{SHA256_COMMIT[:7]}`, ", run["docs"])
        sibling = run_bump("ok", newest=[API_OLD, UI_NEW], labels=[SHA256_COMMIT] * 2, docs_commits=[SHA256_COMMIT[:7]] * 2)
        self.assertEqual(sibling["rc"], 0, sibling["out"])
        self.assertIsNotNone(created_pr(sibling))

    def test_a_sha1_and_a_sha256_revision_are_different_commits(self):
        run = run_bump("ok", labels=[COMMIT, SHA256_COMMIT])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertIn("::warning::ok images are from different commits or unlabelled", run["out"])
        self.assert_nothing_written(run)

    def test_two_full_revisions_sharing_a_short_prefix_are_refused(self):
        run = run_bump("ok", labels=[COMMIT, COMMIT[:7] + "9" * 33])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertIn("::warning::ok images are from different commits or unlabelled", run["out"])
        self.assert_nothing_written(run)

    def test_only_the_unchanged_image_docs_commit_is_read(self):
        # The changed ui's own docs row is stale ("unknown") and ignored; the unchanged api's row is what is compared.
        run = run_bump("ok", newest=[API_OLD, UI_NEW], docs_commits=[COMMIT[:7], "unknown"])
        self.assertEqual(run["rc"], 0, run["out"])
        self.assert_rebuilt(run, "ok")
        self.assertIn(f"/commit/{COMMIT}", created_pr(run)["body"])
        refused = run_bump("ok", newest=[API_OLD, UI_NEW], docs_commits=["unknown", COMMIT[:7]])
        self.assertIn("(api unknown, ui ", refused["out"])
        self.assert_nothing_written(refused)
        refused = run_bump("ok", newest=[API_NEW, UI_OLD], docs_commits=[COMMIT[:7], "unknown"])
        self.assertIn(f"(api {COMMIT}, ui unknown); nothing proposed.", refused["out"])
        self.assert_nothing_written(refused)

    def test_open_pr_for_this_digest_not_behind_main_is_checked_and_left_alone(self):
        run = run_bump("ok-mcp", prs=[pr_json("OPEN", 7, title_for(matrix()["ok-mcp"], NEWS))],
                       ci_runs=[{"headSha": HEAD_SHA}], behind="0")
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertEqual(compares(run["calls"]), [["api", COMPARE, "--jq", ".behind_by"]])
        self.assert_nothing_written(run)
        self.assertEqual(dispatches(run["calls"]), [])

    def test_a_failed_lookup_stops_before_git_and_gh(self):
        run = run_bump("ok", digests=["sha256:" + "f" * 64, None])
        self.assertNotEqual(run["rc"], 0)
        self.assertEqual(len(calls_of(run, "bump_image_pin.py")), 1)
        self.assertEqual([c for c in run["calls"] if c["cmd"] in ("git", "gh")], [])
        self.assertIn("not in the registry", run["out"])
        self.assertEqual(run["versions"].count(OLDS[0]), 1)

    def test_a_repository_off_ghcr_is_refused_naming_tenant_and_image(self):
        item = json.loads(json.dumps(matrix()["ok"]))
        item["images"][1]["repository"] = "registry.example.test/example/ok-ui"
        run = run_bump("ok", item=item)
        self.assertNotEqual(run["rc"], 0)
        self.assertIn("::error::ok image ui: registry.example.test/example/ok-ui is not on ghcr.io", run["out"])
        self.assertIn("nothing proposed", run["out"])
        self.assertEqual(run["calls"], [])

    def test_tenant_json_is_data_and_bad_values_are_refused(self):
        good = matrix()["ok"]

        def with_(path, value):
            item = json.loads(json.dumps(good))
            target = item
            for p in path[:-1]:
                target = target[p]
            target[path[-1]] = value
            return item

        bad = {
            "not json": "{", "two items": json.dumps(good) + json.dumps(good), "a list": json.dumps([good]), "empty": "",
            "no images": json.dumps(with_(["images"], [])),
            "tenant with a command": json.dumps(with_(["tenant"], "x$(touch pwned)")),
            "tenant with a newline": json.dumps(with_(["tenant"], "ok\n::warning::x")),
            "tenant leaving bump/": json.dumps(with_(["tenant"], "../main")),
            "tenant upper-case": json.dumps(with_(["tenant"], "Commsgun")),
            "empty tenant": json.dumps(with_(["tenant"], "")),
            "source with a path": json.dumps(with_(["source"], "example/ok/../x")),
            "source dot-dot": json.dumps(with_(["source"], "example/..")),
            "image name with a space": json.dumps(with_(["images", 0, "name"], "api ui")),
            "image name with a tab": json.dumps(with_(["images", 0, "name"], "api\tx")),
            "empty image name": json.dumps(with_(["images", 0, "name"], "")),
            "pin with a quote": json.dumps(with_(["images", 0, "pin"], 'ok_api_image"')),
            "pin with a dash": json.dumps(with_(["images", 0, "pin"], "ok-api-image")),
            "repository with a tag": json.dumps(with_(["images", 0, "repository"], "ghcr.io/example/ok-api:main")),
            "repository with a digest": json.dumps(with_(["images", 0, "repository"], f"ghcr.io/example/ok-api@{API_NEW}")),
            "repository without a path": json.dumps(with_(["images", 0, "repository"], "ghcr.io")),
            "duplicate image": json.dumps(with_(["images", 1, "name"], "api")),
            "duplicate pin": json.dumps(with_(["images", 1, "pin"], "ok_api_image")),
            "number as tenant": json.dumps(with_(["tenant"], 7)),
        }
        for name, raw in bad.items():
            with self.subTest(name):
                run = run_bump("ok", tenant_json=raw)
                self.assertNotEqual(run["rc"], 0, name)
                self.assertIn("nothing proposed", run["out"])
                self.assertEqual(run["calls"], [], name)
                self.assertFalse(run["pwned"])
                self.assertNotRegex(run["out"], r"(^|\n)::warning::x")

    def test_digests_are_exact_pairs_for_known_images(self):
        ok = f"api={API_NEW},ui={UI_NEW}"
        run = run_bump("ok", newest=list(OLDS), digests_raw=ok)
        self.assertEqual(run["rc"], 0, run["out"])
        self.assertEqual([c["argv"][-1] for c in calls_of(run, "bump_image_pin.py")], [API_NEW, UI_NEW])
        for raw in (f"api={API_NEW},", f",api={API_NEW}", "api=sha256:abc", f"api={API_NEW.upper()}", f"web={API_NEW}",
                    f"api={API_NEW},api={API_NEW}", f"api={API_NEW}\nui={UI_NEW}", f"api={API_NEW};touch pwned", f"api= {API_NEW}",
                    f"app={API_NEW}", f"api={API_NEW} ui={UI_NEW}", "=", "api"):
            with self.subTest(raw):
                run = run_bump("ok", digests_raw=raw)
                self.assertNotEqual(run["rc"], 0, raw)
                self.assertIn("nothing proposed", run["out"])
                self.assertEqual(run["calls"], [], raw)
                self.assertFalse(run["pwned"])
        single = run_bump("ok-mcp", newest=[API_OLD], digests_raw=f"app={API_NEW}")
        self.assertEqual(calls_of(single, "bump_image_pin.py")[0]["argv"][-2:], ["--digest", API_NEW])


class CiWorkflow(unittest.TestCase):
    def test_ci_can_be_dispatched_and_this_test_runs_in_unit(self):
        ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        self.assertIn("workflow_dispatch", ci[True])
        self.assertTrue(any("bump-image-pin-test.py" in s.get("run", "") for s in ci["jobs"]["unit"]["steps"]))


if __name__ == "__main__":
    unittest.main()

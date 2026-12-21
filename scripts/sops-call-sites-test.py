#!/usr/bin/env python3
"""The SOPS call sites outside init_secrets.py, run with real sops and ansible against a throwaway checkout whose instance
sits at the default place or outside it (scripts/scratch_checkout.py; throwaway key only): the community.sops encrypt of
roles/deploy_key and playbooks/node-admin.yml, the load_vars decrypt of the plays, and scripts/runner-tailnet.sh; and
scripts/example-secrets.py on a copy of the platform and the example; and check_instance.py's secret checks on a copy of the
example."""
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
import init_secrets  # noqa: E402
import instance  # noqa: E402
import tenant_test_vars  # noqa: E402
import scratch_checkout  # noqa: E402
from child_env import child_env, isolate, caller_path, flag  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

REQUIRE = flag("SOPS_CALL_SITES_TEST_REQUIRE")
READY = all(shutil.which(c) for c in ("sops", "ssh-keygen", "ansible-playbook"))
EXPIRY = 1893456000  # 2030-01-01


def all_tasks(tasks):
    for t in tasks or []:
        yield t
        yield from all_tasks(t.get("block"))


def task(path: str, name: str) -> dict:
    doc = yaml.safe_load((ROOT / path).read_text())
    plays = [p for p in doc if "hosts" in p] or [{"tasks": doc}]  # a playbook's plays, or a role's task list
    found = [t for p in plays for k in ("pre_tasks", "tasks") for t in all_tasks(p.get(k)) if t.get("name") == name]
    assert len(found) == 1, (path, name, len(found))
    return found[0]


@unittest.skipUnless(REQUIRE or READY, "sops, ssh-keygen and ansible-playbook are required")
class CallSites(unittest.TestCase):
    def checkouts(self):
        for outside in (False, True):
            with self.subTest(outside=outside), tempfile.TemporaryDirectory() as d:
                yield scratch_checkout.Checkout(Path(d), outside)

    def play(self, co, tasks, extra):
        """The tasks verbatim in a play on the edge host, after the instance check, run from the checkout's root."""
        probe = co.root / "playbooks/probe.yml"
        probe.write_text(yaml.safe_dump([
            {"name": "The inventory is the instance's", "ansible.builtin.import_playbook": "instance-check.yml"},
            {"name": "Probe", "hosts": "edge", "gather_facts": False, "become": False, "tasks": tasks}], sort_keys=False))
        (co.root / "extra.json").write_text(json.dumps(extra))
        r = subprocess.run(["ansible-playbook", str(probe), "-e", f"@{co.root / 'extra.json'}"], cwd=co.root, env=co.env(),
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout + r.stderr

    def key_output(self, key):
        return {"stdout": json.dumps({"key": key, "expiration": {"seconds": EXPIRY}})}

    def test_deploy_key_encrypts_into_the_instance_for_its_recipient(self):
        encrypt = task("roles/deploy_key/tasks/main.yml", "Encrypt into the instance (recipients come from its .sops.yaml)")
        for co in self.checkouts():
            self.play(co, [encrypt], {"_new_key": self.key_output("tskey-deploy-TEST")})
            self.assertEqual(co.read("deploy-authkey.sops.yaml"),
                             {"tailscale_deploy_authkey": "tskey-deploy-TEST", "expires_at": "2030-01-01T00:00:00Z"})
            self.assertEqual(co.recipients("deploy-authkey.sops.yaml"), [co.recipient])

    def test_node_admin_encrypts_the_ci_key_into_the_instance_for_its_recipient(self):
        encrypt = task("playbooks/node-admin.yml", "Encrypt")
        for co in self.checkouts():
            self.play(co, [encrypt], {"_ci_key": self.key_output("tskey-ci-TEST")})
            self.assertEqual(co.read("ci-authkey.sops.yaml")["tailscale_ci_authkey"], "tskey-ci-TEST")
            self.assertEqual(co.recipients("ci-authkey.sops.yaml"), [co.recipient])

    def test_each_play_loads_the_instance_secrets(self):
        for co in self.checkouts():
            co.write("platform.sops.yaml", {"probe_value": "decrypted-TEST"})
            for path in ("playbooks/site.yml", "playbooks/app.yml", "playbooks/db.yml", "playbooks/bootstrap-users.yml"):
                if not (ROOT / path).exists():
                    continue  # the home side's play, held by the home repo
                load = task(path, "Load secrets")
                check = {"name": "Decrypted", "ansible.builtin.assert": {"that": "edge_secrets.probe_value == 'decrypted-TEST'"}}
                self.play(co, [load, check], {})

    def load_check(self, co):
        load = task("playbooks/site.yml", "Load secrets")
        both = {"name": "Both", "ansible.builtin.assert": {"that": "edge_secrets.platform_value == 'p-TEST' and edge_secrets.home_value == 'h-TEST'"}}
        return load, both

    def test_the_core_files_are_merged_into_edge_secrets(self):
        for co in self.checkouts():
            co.write("platform.sops.yaml", {"platform_value": "p-TEST"})
            co.write("home.sops.yaml", {"home_value": "h-TEST"})
            self.play(co, list(self.load_check(co)), {})

    def test_a_platform_file_alone_is_enough(self):
        for co in self.checkouts():
            co.write("platform.sops.yaml", {"platform_value": "p-TEST", "home_value": "h-TEST"})
            self.play(co, list(self.load_check(co)), {})

    def test_a_missing_platform_file_stops_the_play(self):
        for co in self.checkouts():
            co.write("home.sops.yaml", {"home_value": "h-TEST"})
            probe = co.root / "playbooks/probe.yml"
            probe.write_text(yaml.safe_dump([
                {"name": "The inventory is the instance's", "ansible.builtin.import_playbook": "instance-check.yml"},
                {"name": "Probe", "hosts": "edge", "gather_facts": False, "become": False, "tasks": [task("playbooks/site.yml", "Load secrets")]}], sort_keys=False))
            r = subprocess.run(["ansible-playbook", str(probe)], cwd=co.root, env=co.env(), capture_output=True, text=True, check=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("holds no platform.sops.yaml", r.stdout + r.stderr)

    def test_the_edge_loads_every_nodes_heartbeat_file(self):
        names = ("Load secrets", "The nodes' secrets directory", "The nodes' heartbeat files", "Load the nodes' heartbeat tokens", "Add them to the core's secrets")
        load = [task("playbooks/site.yml", n) for n in names]
        for co in self.checkouts():
            co.write("platform.sops.yaml", {"platform_value": "p-TEST"})
            out = self.play(co, [*load, {"name": "Core only", "ansible.builtin.assert": {"that": "edge_secrets == {'platform_value': 'p-TEST'}"}}], {})
            self.assertNotIn(f"{co.secrets('nodes')}' path", out)  # today's instances hold no nodes/: no warning
            for site in ("a", "b"):
                co.secrets(f"nodes/{site}").mkdir(parents=True)
                co.write(f"nodes/{site}/heartbeat.sops.yaml", {f"hb_{site}": f"{site}-TEST"})
            co.write("nodes/a/ci-authkey.sops.yaml", {"tailscale_ci_authkey": "k-TEST"})  # a node's own: never the edge's
            want = {"platform_value": "p-TEST", "hb_a": "a-TEST", "hb_b": "b-TEST"}
            self.play(co, [*load, {"name": "Merged", "ansible.builtin.assert": {"that": f"edge_secrets == {want!r}"}}], {})

    def test_runner_tailnet_decrypts_the_instance_key(self):
        for co in self.checkouts():
            co.write("deploy-authkey.sops.yaml", {"tailscale_deploy_authkey": "tskey-deploy-RUNNER"})
            co.write("ci-authkey.sops.yaml", {"tailscale_ci_authkey": "tskey-ci-RUNNER"})
            node_key = co.secrets("nodes/x/ci-authkey.sops.yaml")  # as mint-key writes a node's CI key
            node_key.parent.mkdir(parents=True)
            co.write("nodes/x/ci-authkey.sops.yaml", {"tailscale_ci_authkey": "tskey-node-RUNNER"})
            bin_dir, log, out = co.root / "fakebin", co.root / "sudo.log", co.root / "github_output"
            bin_dir.mkdir()
            (bin_dir / "sudo").write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$FAKE_SUDO_LOG"\n'
                                          'case "$*" in "tailscale ip -4 "*) echo 100.64.0.9 ;; esac\n')
            (bin_dir / "sudo").chmod(0o755)
            domain = yaml.safe_load((instance.vars_dir(co.inst) / "main.yml").read_text())["domain"]
            node = ["up", "key", str(node_key.relative_to(co.inst)), "tailscale_ci_authkey", "x"]
            for args, key, name, peer in ((["up"], "tskey-deploy-RUNNER", "deploy", "edge"), (["up", "ci"], "tskey-ci-RUNNER", "ci", "db"),
                                          (node, "tskey-node-RUNNER", "key", "x")):
                out.unlink(missing_ok=True)
                log.unlink(missing_ok=True)
                env = co.env(PATH=f"{bin_dir}:{caller_path()}", FAKE_SUDO_LOG=str(log), GITHUB_OUTPUT=str(out),
                             RUNNER_TEMP=str(co.root), GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1")
                r = subprocess.run(["scripts/runner-tailnet.sh", *args], cwd=co.root, env=env, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                up = next(ln for ln in log.read_text().splitlines() if ln.startswith("tailscale up "))
                self.assertIn(f"--login-server https://hs.{domain} --auth-key {key} ", up)
                self.assertIn(f"--hostname gha-{name}-1-1 ", up)
                self.assertIn(f"{peer}_ip=100.64.0.9", out.read_text())



@unittest.skipUnless(REQUIRE or READY, "sops, ssh-keygen and ansible-playbook are required")
class ExampleSecrets(unittest.TestCase):
    """example-secrets.py decrypts and re-encrypts the example's files with the test key: an unchanged run writes nothing,
    a rotation changes that key only, and its output is one fixed outcome word per file, never a key name or value."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        for name in scratch_checkout.PLATFORM:
            src = ROOT / name
            (shutil.copytree if src.is_dir() else shutil.copy2)(src, self.root / name)
        shutil.copytree(tenant_test_vars.EXAMPLE, self.root / "examples/instance")
        self.secrets = instance.secrets_dir(self.root / "examples/instance")
        self.key = self.secrets / "test-age-key.txt"

    def run_it(self, *args):
        return subprocess.run([sys.executable, str(self.root / "scripts/example-secrets.py"), *args], capture_output=True,
                              text=True, env=child_env(), timeout=600)

    def decrypt(self, name):
        return yaml.safe_load(subprocess.run(["sops", "decrypt", "--output-type", "yaml", str(self.secrets / name)], check=True,
                                             capture_output=True, env=child_env({"SOPS_AGE_KEY_FILE": str(self.key)})).stdout)

    def flat(self):
        names = ("platform.sops.yaml", "home.sops.yaml", "tenants/ok.sops.yaml", "tenants/ok-files.sops.yaml")
        return {k: v for n in names if (self.secrets / n).exists() for k, v in init_secrets.flatten(n, self.decrypt(n)).items()}

    def test_an_unchanged_run_writes_nothing_and_a_rotation_rewrites_that_key_only(self):
        files = {str(p.relative_to(self.secrets)): p.read_bytes() for p in self.secrets.rglob("*") if p.is_file()}
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(r.stdout, "platform.sops.yaml: unchanged\nhome.sops.yaml: unchanged\ntenants/ok.sops.yaml: unchanged\ntenants/ok-files.sops.yaml: unchanged\nci-authkey.sops.yaml: unchanged\ndeploy-authkey.sops.yaml: unchanged\n")
        self.assertEqual({str(p.relative_to(self.secrets)): p.read_bytes() for p in self.secrets.rglob("*") if p.is_file()}, files)
        before = self.flat()
        r = self.run_it("--rotate", "ok_internal_api_token")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(r.stdout, "platform.sops.yaml: unchanged\nhome.sops.yaml: unchanged\ntenants/ok.sops.yaml: rewritten\ntenants/ok-files.sops.yaml: unchanged\nci-authkey.sops.yaml: unchanged\ndeploy-authkey.sops.yaml: unchanged\n")
        after = self.flat()
        self.assertEqual({k for k in after if after[k] != before[k]}, {"ok_internal_api_token"})
        for value in (*before.values(), *after.values(), "ok_internal_api_token"):
            self.assertNotIn(str(value), r.stdout + r.stderr)

    def home(self, source, database):
        """--home on a copy of source at the platform's examples/instance-home; database adds a `database` host to its inventory."""
        home = self.root / "examples/instance-home"
        shutil.copytree(source, home)
        if database:
            hosts = instance.inventory_file(home)
            doc = yaml.safe_load(hosts.read_text())
            doc["all"]["children"].setdefault("database", {"hosts": {"db": None}})
            hosts.write_text(yaml.safe_dump(doc, sort_keys=False))
        self.secrets = instance.secrets_dir(home)
        before = self.flat()
        r = self.run_it("--home")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return before, self.flat()

    def test_home_holds_the_database_hosts_keys_whose_role_is_not_the_platforms(self):
        before, after = self.home(tenant_test_vars.EXAMPLE, database=True)
        self.assertEqual({k: after[k] for k in before}, before)
        self.assertEqual(set(after) - set(before), {"db_role_admin_password", "db_role_superadmin_password", *init_secrets.DB_TLS_KEYS})

    @unittest.skipUnless(tenant_test_vars._external_example(), "needs PLATFORM_EXTERNAL_EXAMPLE: a home example")
    def test_home_on_the_home_example_drops_no_key_it_holds(self):
        before, after = self.home(tenant_test_vars._external_example(), database=False)
        self.assertEqual({k: after.get(k) for k in before}, before)


@unittest.skipUnless(REQUIRE or READY, "sops, ssh-keygen and ansible-playbook are required")
class CheckInstanceSecrets(unittest.TestCase):
    """check_instance.py secrets on a copy of the example: a bad value is named by its key, never printed."""

    CANARY = "CANARY-Not-A-Login"  # fails ok's admin_username pattern

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        self.inst = tmp / "instance"
        shutil.copytree(tenant_test_vars.EXAMPLE, self.inst)
        self.key = instance.secrets_dir(self.inst) / "test-age-key.txt"

    def py(self, *args):
        env = child_env({"PLATFORM_INSTANCE_DIR": str(self.inst), "SOPS_AGE_KEY_FILE": str(self.key)})
        return subprocess.run([sys.executable, str(ROOT / "scripts/check_instance.py"), *args], capture_output=True, text=True,
                              env=env, timeout=300, cwd=ROOT)

    def test_a_bad_secret_is_named_by_key_and_its_value_never_printed(self):
        path = instance.secrets_dir(self.inst) / "tenants" / "ok.sops.yaml"
        env = child_env({"SOPS_AGE_KEY_FILE": str(self.key)})
        doc = yaml.safe_load(subprocess.run(["sops", "decrypt", "--output-type", "yaml", str(path)], capture_output=True,
                                            check=True, env=env).stdout)
        doc["admin_login"] = self.CANARY
        path.write_bytes(subprocess.run(["sops", "encrypt", "--input-type", "yaml", "--output-type", "yaml", "--filename-override",
                                         str(path), "/dev/stdin"], input=yaml.safe_dump(doc).encode(), capture_output=True,
                                        check=True, env=env, cwd=path.parent).stdout)
        r = self.py("secrets", str(self.key))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("ok: a problem with ok_admin_login\n", r.stdout)
        self.assertNotIn(self.CANARY, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()

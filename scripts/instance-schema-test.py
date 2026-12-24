#!/usr/bin/env python3
"""schemas/instance.schema.json on the example and on copies of it: a missing value or one of the wrong type is named by key, a
value is never printed. check_instance.py's node rules on the example with scripts/tests/fixtures/node laid over it."""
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
import instance  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

SCHEMA = json.loads((ROOT / "schemas/instance.schema.json").read_text())
NODE_FIXTURE = ROOT / "scripts/tests/fixtures/node"  # one node, "example": its SOPS rules, heartbeat file, tags, owner key
OWNER, NODE, PRODUCTION, OTHER = "fixture-owner", "fixture-node-example", "fixture-production", "fixture-other"


class InstanceSchema(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        self.inst = tmp / "instance"
        shutil.copytree(tenant_test_vars.EXAMPLE, self.inst)
        self.main = instance.vars_dir(self.inst) / "main.yml"

    def check(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts/instance_schema.py")], capture_output=True, text=True,
                           env=child_env({"PLATFORM_INSTANCE_DIR": str(self.inst)}), timeout=120, cwd=ROOT)
        return r.returncode, r.stdout + r.stderr

    def edit(self, change):
        doc = yaml.safe_load(self.main.read_text())
        change(doc)
        self.main.write_text(yaml.safe_dump(doc, sort_keys=False))

    def test_the_schema_is_a_valid_draft_2020_12_document(self):
        from jsonschema import Draft202012Validator
        Draft202012Validator.check_schema(SCHEMA)

    def test_the_example_sets_every_required_value(self):
        self.assertEqual(self.check()[0], 0)
        # Optional: the hub's public key exists only once init-secrets has printed it; the usage report is a choice.
        optional = {"beszel_hub_public_key", "usage_report"}
        self.assertEqual(set(SCHEMA["required"]) | optional, set(yaml.safe_load(self.main.read_text())))
        self.assertFalse(optional & set(SCHEMA["required"]))

    def test_an_instance_without_the_hubs_public_key_yet_is_valid(self):
        self.edit(lambda d: d.pop("beszel_hub_public_key"))
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        r = subprocess.run([sys.executable, "-c", "import init_secrets, secret_keys; secret_keys.used_keys()"], capture_output=True,
                           text=True, env=child_env({"PLATFORM_INSTANCE_DIR": str(self.inst), "PYTHONPATH": str(ROOT / "scripts")}),
                           timeout=120, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_usage_report_is_optional_and_whole(self):
        self.edit(lambda d: d.pop("usage_report"))
        self.assertEqual(self.check()[0], 0, self.check()[1])
        report = yaml.safe_load((instance.vars_dir(tenant_test_vars.EXAMPLE) / "main.yml").read_text())["usage_report"]
        for key in ("url", "app", "key", "to"):
            with self.subTest(missing=key):
                self.edit(lambda d, k=key: d.update(usage_report={n: v for n, v in report.items() if n != k}))
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertIn(f"usage_report: '{key}' is a required property", out)
        self.edit(lambda d: d.update(usage_report={**report, "url": 9302}))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("usage_report.url: wrong type", out)
        self.edit(lambda d: d.update(usage_report={**report, "cc": "CANARY@example.com"}))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("usage_report: Additional properties are not allowed ('cc' was unexpected)", out)
        self.assertNotIn("CANARY", out)

    def test_a_missing_value_is_named(self):
        self.edit(lambda d: d.pop("do_region"))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("do_region", out)

    def test_a_wrong_type_is_named_and_its_value_never_printed(self):
        self.edit(lambda d: d.update(gatus_port="NOT-A-PORT-CANARY"))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("gatus_port: wrong type", out)
        self.assertNotIn("NOT-A-PORT-CANARY", out)

    def test_a_heartbeat_site_names_one_directory(self):
        beat = {"name": "n-heartbeat", "group": "home", "kind": "heartbeat", "key": "gatus_heartbeat_n_token", "env": "HEARTBEAT_N_TOKEN",
                "interval": "3m"}
        self.edit(lambda d: d.update(edge_monitors=[{**beat, "site": "pve-1"}]))
        self.assertEqual(self.check()[0], 0, self.check()[1])
        self.edit(lambda d: d.update(edge_monitors=[{**beat, "site": "../CANARY"}]))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("edge_monitors.0.site", out)
        self.assertNotIn("CANARY", out)

    def test_beszel_systems_valid(self):
        self.assertEqual(self.check()[0], 0, self.check()[1])
        doc = yaml.safe_load(self.main.read_text())
        self.assertEqual({"push", "pull"}, {s["mode"] for s in doc["beszel_systems"]})
        self.assertIn("edge-01", [s["name"] for s in doc["beszel_systems"]])

    def test_beszel_duplicate_name_refused(self):
        self.edit(lambda d: d["beszel_systems"].append({"name": d["beszel_systems"][0]["name"], "mode": "pull"}))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("beszel_systems: duplicate name", out)

    def test_beszel_mode_must_be_push_or_pull(self):
        self.edit(lambda d: d["beszel_systems"][0].update(mode="CANARY"))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("beszel_systems.0.mode", out)
        self.assertNotIn("CANARY", out)

    def test_beszel_pull_system_has_no_site(self):
        self.edit(lambda d: next(s for s in d["beszel_systems"] if s["mode"] == "pull").update(site="pve-1"))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("beszel_systems.", out)
        self.assertIn("pull system", out)

    def test_beszel_hub_public_key_is_ssh_ed25519(self):
        self.edit(lambda d: d.update(beszel_hub_public_key="ssh-rsa AAAACANARY"))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("beszel_hub_public_key", out)
        self.assertNotIn("CANARY", out)

    def test_beszel_hub_public_key_must_be_a_whole_ed25519_key(self):
        good = yaml.safe_load(self.main.read_text())["beszel_hub_public_key"]
        for bad in (good[:-1], good + "A", good[:-5] + "!!!!!", good.replace("AAAAC3NzaC1lZDI1NTE5", "AAAAC3NzaC1lZDI1NTE4")):
            with self.subTest(len(bad)):
                self.edit(lambda d, b=bad: d.update(beszel_hub_public_key=b))
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertIn("beszel_hub_public_key", out)
        self.edit(lambda d: d.update(beszel_hub_public_key=good + " hub"))
        self.assertEqual(self.check()[0], 0)


    def test_beszel_owner_is_an_lldap_user_id(self):
        """The owner is an lldap user id and the local part of <owner>@monitor.invalid, the hub's superuser email."""
        for good in ("ops_admin", "ops.admin", "o-1"):
            with self.subTest(good):
                self.edit(lambda d, g=good: d.update(beszel_owner=g))
                self.assertEqual(self.check()[0], 0, self.check()[1])
        for bad in ("ops admin", "ops@admin", "Ops", ".ops", "ops.", "ops..admin", "-ops", ""):
            with self.subTest(bad):
                self.edit(lambda d, b=bad: d.update(beszel_owner=b))
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertIn("beszel_owner", out)

class NodeRules(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        self.inst = tmp / "instance"
        shutil.copytree(tenant_test_vars.EXAMPLE, self.inst)
        self.example = tmp / "example"
        shutil.copytree(tenant_test_vars.EXAMPLE, self.example)
        shutil.copytree(NODE_FIXTURE, self.inst, dirs_exist_ok=True)
        self.heartbeat = instance.secrets_dir(self.inst) / "nodes/example/heartbeat.sops.yaml"

    def check(self, inst=None):
        r = subprocess.run([sys.executable, str(ROOT / "scripts/check_instance.py"), "nodes"], capture_output=True, text=True,
                           env=child_env({"PLATFORM_INSTANCE_DIR": str(inst or self.inst)}), timeout=120, cwd=ROOT)
        return r.returncode, r.stdout + r.stderr

    def rules(self, edit):
        doc = yaml.safe_load(instance.sops_config(self.inst).read_text())
        edit(doc["creation_rules"])
        instance.sops_config(self.inst).write_text(yaml.safe_dump(doc, sort_keys=False))

    def recipients(self, path, keys):
        doc = yaml.safe_load((path if path.exists() else self.heartbeat).read_text())
        doc["sops"]["age"] = [{"recipient": k, "enc": "stand-in"} for k in keys]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(doc, sort_keys=False))

    def test_node_rule_recipients(self):
        self.assertEqual(self.check(), (0, self.check()[1]))
        self.rules(lambda r: r[1].update(age=f"{OWNER},{NODE},{PRODUCTION}"))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("secrets/nodes/example/", out)
        self.assertIn(instance.sops_config(Path()).name, out)
        self.setUp()
        self.rules(lambda r: r[0].update(age=f"{OWNER},{NODE}"))  # the heartbeat file without production
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("secrets/nodes/example/heartbeat.sops.yaml", out)
        self.setUp()
        self.rules(lambda r: r[2].update(age=f"{OWNER},{PRODUCTION},{NODE}"))  # the node key in the default rule
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("the default rule", out)

    def test_node_file_recipients(self):
        joined = instance.secrets_dir(self.inst) / "nodes/example/join/guest.sops.yaml"
        self.recipients(joined, [OWNER, NODE])  # as mint-key writes a join key
        self.assertEqual(self.check()[0], 0, self.check()[1])
        self.recipients(joined, [OWNER, NODE, PRODUCTION])
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("secrets/nodes/example/join/guest.sops.yaml", out)
        self.setUp()
        self.recipients(self.heartbeat, [OWNER, NODE, PRODUCTION, OTHER])
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("secrets/nodes/example/heartbeat.sops.yaml", out)
        self.setUp()
        self.heartbeat.write_text("gatus_heartbeat_example_token: plaintext\n")
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("secrets/nodes/example/heartbeat.sops.yaml", out)
        self.assertNotIn("plaintext", out)

    def test_a_rule_of_its_own_for_a_node_file_must_be_the_nodes(self):
        own = {"path_regex": str(instance.secrets_dir(Path()) / "nodes/example/join/.*")}
        for keys, rc in (([OWNER, NODE], 0), ([OWNER, NODE, PRODUCTION], 1)):
            self.setUp()
            self.rules(lambda r: r.insert(1, {**own, "age": ",".join(keys)}))
            self.recipients(instance.secrets_dir(self.inst) / "nodes/example/join/guest.sops.yaml", keys)  # as sops writes it
            got, out = self.check()
            self.assertEqual(got, rc, out)
        self.assertIn("secrets/nodes/example/join/guest.sops.yaml", out)

    def test_owner_recipient_only_with_node_rules(self):
        self.assertEqual(self.check(self.example)[0], 0, self.check(self.example)[1])
        (instance.vars_dir(self.inst) / "node.yml").unlink()
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("sops_owner_recipient", out)
        shutil.copy(instance.vars_dir(NODE_FIXTURE) / "node.yml", instance.vars_dir(self.example))  # allowed, unused
        self.assertEqual(self.check(self.example)[0], 0)

    def test_node_rule_needs_tags(self):
        policy = instance.policy_file(self.inst)
        policy.write_text(policy.read_text().replace('"tag:ci-example": ["group:admins"],', ""))
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("tag:ci-example", out)


if __name__ == "__main__":
    unittest.main()

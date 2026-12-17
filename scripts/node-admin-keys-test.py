#!/usr/bin/env python3
"""node-admin's mint-key and pin-host-key (playbooks/node-admin.yml), run with real sops and ansible on a throwaway checkout
(scripts/scratch_checkout.py): the edge reached locally, headscale replaced by scripts/tests/fake-headscale first on PATH.
And the workflow's side: it checks out the newest main, and its tailnet join retries while headscale is unreachable."""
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
import instance  # noqa: E402
import scratch_checkout  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, isolate, caller_path, flag  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

REQUIRE = flag("NODE_ADMIN_KEYS_TEST_REQUIRE")
READY = all(shutil.which(c) for c in ("sops", "ssh-keygen", "ansible-playbook"))
FAKES = ROOT / "scripts/tests"
TEST_KEY = instance.secrets_dir() / "test-age-key.txt"  # the example's committed identity
WF = ROOT / ".github/workflows/platform-node-admin.yml"
SECRETS, INVENTORY = instance.secrets_dir(Path()), instance.inventory_dir(Path())  # instance-relative, as the play lists them
JOIN = f"{SECRETS}/nodes/pve/join/db.sops.yaml"
CI = str(SECRETS / "ci-authkey.sops.yaml")
GUESTS = str(INVENTORY / "known_hosts_guests")
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def stamp(age_hours):
    return time.strftime(STAMP, time.gmtime(time.time() - age_hours * 3600))


@unittest.skipUnless(REQUIRE or READY, "sops, ssh-keygen and ansible-playbook are required")
class Playbook(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.co = scratch_checkout.Checkout(self.tmp, False)
        self.hs = self.tmp / "hs"
        self.hs.mkdir()
        self.owner, self.owner_pub = self.keypair("owner")
        self.node, self.node_pub = self.keypair("node")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def keypair(self, name):
        key = self.tmp / name
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"{name}@example", "-f", str(key)], check=True, env=child_env())
        return key, Path(f"{key}.pub").read_text().strip()

    def play(self, action, **given):
        summary, paths = self.tmp / "summary.md", self.tmp / "paths.txt"
        for f in (summary, paths):
            f.unlink(missing_ok=True)
        extra = {"action": action, "edge_tailnet_address": "127.0.0.1", "summary_file": str(summary), "paths_file": str(paths),
                 "ansible_connection": "local", "ansible_become": False, "ansible_python_interpreter": sys.executable,
                 "_hs": "fake-headscale", "_hs_delay": 0, **given}
        (self.tmp / "vars.json").write_text(json.dumps(extra))
        r = subprocess.run(["ansible-playbook", "playbooks/node-admin.yml", "-e", f"@{self.tmp / 'vars.json'}"], cwd=self.co.root,
                           env=self.co.env(PATH=f"{FAKES}:{caller_path()}", FAKE_HS_DIR=str(self.hs)),
                           capture_output=True, text=True, check=False)
        self.summary = summary.read_text() if summary.exists() else ""
        self.paths = paths.read_text().splitlines() if paths.exists() else None
        return r

    def mint(self, **given):
        return self.play("mint-key", **{"tag": "db", "expiry_hours": "24", "recipients": f"{self.node_pub},{self.owner_pub}",
                                        "path": JOIN, **given})

    def calls(self):
        f = self.hs / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def minted(self):
        return (self.hs / "keys").read_text().splitlines()

    def decrypt(self, rel, **env):
        return subprocess.run(["sops", "decrypt", "--output-type", "yaml", str(self.co.inst / rel)], capture_output=True, text=True,
                              check=False, env=child_env(env))

    def recipients(self, rel):
        return [a["recipient"] for a in yaml.safe_load((self.co.inst / rel).read_text())["sops"]["age"]]

    def test_mint_key_requires_path_under_secrets(self):
        for bad in ("", f"{INVENTORY}/db.sops.yaml", f"{SECRETS}/../{INVENTORY}/db.sops.yaml", f"{SECRETS}/nodes/../../x.sops.yaml",
                    f"{self.co.inst}/{JOIN}", JOIN.removesuffix("sops.yaml") + "yaml", f"{JOIN}\nx"):
            with self.subTest(path=bad):
                r = self.mint(path=bad)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("mint-key needs 'path'", r.stdout)
                self.assertFalse(any(c.startswith("preauthkeys") for c in self.calls()), self.calls())
                self.assertFalse((self.co.inst / SECRETS / "nodes").exists())

    def test_mint_key_checks_its_other_inputs(self):
        for given, said in (({"tag": "DB"}, "mint-key needs 'tag'"), ({"expiry_hours": "0"}, "mint-key needs 'expiry_hours'"),
                            ({"expiry_hours": "x"}, "mint-key needs 'expiry_hours'"), ({"recipients": ""}, "mint-key needs 'recipients'"),
                            ({"recipients": "age1abc"}, "mint-key needs 'recipients'")):
            with self.subTest(given=given):
                r = self.mint(**given)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn(said, r.stdout)
                self.assertFalse(any(c.startswith("preauthkeys") for c in self.calls()), self.calls())

    def test_mint_key_encrypts_to_recipients_only(self):
        r = self.mint()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (key,) = self.minted()
        self.assertIn("preauthkeys create --tags tag:db --expiration 24h -o json", self.calls())
        self.assertEqual(self.recipients(JOIN), [" ".join(k.split()[:2]) for k in (self.node_pub, self.owner_pub)])
        for who in (self.node, self.owner):
            d = self.decrypt(JOIN, SOPS_AGE_SSH_PRIVATE_KEY_FILE=str(who))
            self.assertEqual((d.returncode, yaml.safe_load(d.stdout)), (0, {"tailscale_authkey": key}), d.stderr)
        for other in ({"SOPS_AGE_KEY_FILE": str(TEST_KEY)}, {"SOPS_AGE_SSH_PRIVATE_KEY_FILE": str(self.co.key)}):
            self.assertNotEqual(self.decrypt(JOIN, **other).returncode, 0, other)  # the instance's own recipient is not one
        self.assertNotIn(key, r.stdout + r.stderr + self.summary + (self.co.inst / JOIN).read_text())
        self.assertEqual(self.paths, [JOIN])
        self.assertFalse((self.co.inst / CI).exists())
        self.assertFalse(any("expire" in c for c in self.calls()), self.calls())  # it never expires an existing key
        self.assertIn(JOIN, self.summary)

    def test_mint_key_passes_reusable_and_ephemeral(self):
        r = self.mint(reusable="true", ephemeral="true", expiry_hours="2", tag="tag:ci-pve")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("preauthkeys create --tags tag:ci-pve --expiration 2h --reusable --ephemeral -o json", self.calls())

    def test_mint_key_prunes_old_join_files(self):
        s = self.co.inst / SECRETS / "nodes"
        old, fresh, other_node = s / "pve/join/app.sops.yaml", s / "pve/join/web.sops.yaml", s / "pve2/join/x.sops.yaml"
        heartbeat = s / "pve/heartbeat.sops.yaml"
        for f, age in ((old, 25), (fresh, 23), (other_node, 48), (heartbeat, 48)):
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(yaml.safe_dump({"tailscale_authkey": "ENC[x]", "sops": {"lastmodified": stamp(age)}}))
        r = self.mint()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((old.exists(), other_node.exists(), fresh.exists(), heartbeat.exists()), (False, False, True, True))
        self.assertEqual(sorted(self.paths), sorted([JOIN, f"{SECRETS}/nodes/pve/join/app.sops.yaml", f"{SECRETS}/nodes/pve2/join/x.sops.yaml"]))

    def test_skip_if_registered_still_mints_ci_key(self):
        for online in (True, False):
            with self.subTest(online=online):
                (self.hs / "nodes.json").write_text(json.dumps([{"id": 7, "given_name": "db", "online": online, "tags": ["tag:db"]}]))
                (self.hs / "calls").unlink(missing_ok=True)
                r = self.mint(skip_if_registered="db", also_ci_key="true")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertFalse((self.co.inst / JOIN).exists())
                creates = [c for c in self.calls() if c.startswith("preauthkeys create")]
                self.assertEqual(creates, ["preauthkeys create --tags tag:ci --reusable --ephemeral --expiration 24h -o json"])
                d = self.decrypt(CI, SOPS_AGE_SSH_PRIVATE_KEY_FILE=str(self.co.key))
                self.assertEqual(yaml.safe_load(d.stdout)["tailscale_ci_authkey"], self.minted()[-1], d.stderr)
                self.assertEqual(self.recipients(CI), [self.co.recipient])
                self.assertEqual(self.paths, [CI])
                self.assertIn(f"skipped {JOIN}: db is already registered in headscale", self.summary)

    def test_an_unregistered_name_mints_both(self):
        (self.hs / "nodes.json").write_text(json.dumps([{"id": 7, "given_name": "db-old", "online": True}]))
        r = self.mint(skip_if_registered="db", also_ci_key="true")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.paths), sorted([JOIN, CI]))
        self.assertEqual(len(self.minted()), 2)

    def test_retries_while_headscale_down(self):
        (self.hs / "fail").write_text("2")
        r = self.mint()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls()[:3], ["nodes list -o json"] * 3)
        self.assertEqual(self.paths, [JOIN])
        play = yaml.safe_load((ROOT / "playbooks/node-admin.yml").read_text())[1]
        self.assertEqual(play["vars"]["_hs_retries"] * play["vars"]["_hs_delay"], 600)  # ten minutes
        hs_tasks = [t for t in all_tasks(play["tasks"]) if "{{ _hs }}" in str(t.get("ansible.builtin.command", ""))]
        self.assertEqual(len(hs_tasks), 8)
        for t in hs_tasks:
            self.assertEqual((t["retries"], t["delay"], t["until"]), ("{{ _hs_retries }}", "{{ _hs_delay }}", f"{t['register']}.rc == 0"), t["name"])
        # The workflow's join, before any of it: the same ten minutes.
        self.assertEqual(join(2), (0, ["up", "down", "sleep 30", "up", "down", "sleep 30", "up"]))
        rc, log = join(99)
        self.assertEqual((rc, log.count("up"), log.count("sleep 30")), (1, 20, 19))

    def test_an_action_that_writes_no_file_succeeds_and_lists_no_path(self):
        """list-devices, remove-device and the like write nothing into the instance: no paths file, and the workflow's commit
        step stages only what a non-empty one lists."""
        r = self.play("list-devices")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIsNone(self.paths)
        self.assertIn('if [ -s "$RUNNER_TEMP/paths.txt" ]; then', WF.read_text())
        self.assertIn("Devices", self.summary)

    def test_pin_host_key_replaces_line(self):
        known = self.co.inst / GUESTS
        new = self.keypair("guest")[1]
        r = self.play("pin-host-key", host="edge-01", public_key=new)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(known.read_text(), f"edge-01 {' '.join(new.split()[:2])}\n")  # created
        self.assertEqual(self.paths, [GUESTS])
        known.write_text("other ssh-ed25519 AAAAother\nedge-01 ssh-ed25519 AAAAold\n")
        r = self.play("pin-host-key", host="edge-01", public_key=new)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(known.read_text(), f"other ssh-ed25519 AAAAother\nedge-01 {' '.join(new.split()[:2])}\n")
        before = known.stat().st_mtime_ns
        r = self.play("pin-host-key", host="edge-01", public_key=new)
        self.assertEqual((r.returncode, known.stat().st_mtime_ns), (0, before), r.stdout)
        self.assertIn("Unchanged: edge-01's host key", self.summary)

    def test_pin_host_key_checks_its_inputs(self):
        good = self.keypair("guest")[1]
        for host, key, said in (("nope", good, "pin-host-key needs 'host'"), ("", good, "pin-host-key needs 'host'"),
                                ("edge-01", "ssh-rsa AAAA", "pin-host-key needs 'public_key'"),
                                ("edge-01", f"{good}\n{good}", "pin-host-key needs 'public_key'")):
            with self.subTest(host=host, key=key):
                r = self.play("pin-host-key", host=host, public_key=key)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn(said, r.stdout)
                self.assertFalse((self.co.inst / GUESTS).exists())


def all_tasks(tasks):
    for t in tasks or []:
        yield t
        yield from all_tasks(t.get("block"))


def workflow():
    return yaml.safe_load(WF.read_text())


def join(fails):
    """The workflow's join step with a runner-tailnet.sh that fails `fails` times; sleep only records its argument."""
    ts = next(s for s in workflow()["jobs"]["run"]["steps"] if s.get("id") == "ts")
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "scripts").mkdir()
        (d / "bin").mkdir()
        log = d / "log"
        fake = d / "scripts/runner-tailnet.sh"
        fake.write_text('#!/bin/sh\necho "$*" >> "$LOG"\n[ "$1" = down ] && exit 0\n'
                        'n=$(grep -c "^up" "$LOG"); [ "$n" -gt "$FAILS" ] || exit 1\n')
        (d / "bin/sleep").write_text('#!/bin/sh\necho "sleep $*" >> "$LOG"\n')
        for f in (fake, d / "bin/sleep"):
            f.chmod(0o755)
        r = subprocess.run(["bash", "-e", "-c", scratch_checkout.step_script(ts)], cwd=d, capture_output=True, text=True,
                           check=False, env=child_env({"PATH": f"{d / 'bin'}:{caller_path()}", "LOG": str(log), "FAILS": str(fails)}))
        return r.returncode, log.read_text().splitlines()


class Workflow(unittest.TestCase):
    def test_checks_out_newest_main(self):
        steps = workflow()["jobs"]["run"]["steps"]
        self.assertEqual(steps[0]["with"], {"ref": "main", "persist-credentials": False})
        push = next(s for s in steps if "push-rebase.sh" in s.get("run", ""))
        self.assertIn("scripts/push-rebase.sh main\n", push["run"])  # where it checked out, whatever branch the run is on


class RequireTools(unittest.TestCase):
    @unittest.skipUnless(REQUIRE, "only enforced in CI")
    def test_ci_has_the_tools_so_the_tests_above_cannot_skip(self):
        self.assertTrue(READY)

if __name__ == "__main__":
    unittest.main()

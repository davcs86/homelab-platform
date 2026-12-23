#!/usr/bin/env python3
"""Renders the beszel_agent role's unit and env templates with the example's values and checks what the agent reads and may do."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

ROLE = ROOT / "roles/beszel_agent"
ENV = {
    "push": {"beszel_agent_mode": "push", "monitor_private_hostname": "monitor.example.test"},
    "pull": {"beszel_agent_mode": "pull", "beszel_agent_listen_address": "100.64.0.9"},
}


def role_defaults():
    return yaml.safe_load((ROLE / "defaults/main.yml").read_text())


def render(name, mode):
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    return env.from_string((ROLE / "templates" / name).read_text()).render(
        **{**role_defaults(), **ENV[mode], "ansible_managed": "test"})


def lines(text):
    return {ln for ln in text.splitlines() if ln and not ln.startswith("#")}


class Env(unittest.TestCase):
    def test_push_env_has_hub_url_and_disable_ssh(self):
        env = lines(render("beszel-agent.env.j2", "push"))
        self.assertIn("HUB_URL=https://monitor.example.test", env)
        self.assertIn("DISABLE_SSH=true", env)
        self.assertIn("TOKEN_FILE=/etc/beszel-agent/token", env)
        self.assertIn("KEY_FILE=/etc/beszel-agent/key", env)
        self.assertFalse([e for e in env if e.startswith(("LISTEN=", "PORT="))], env)

    def test_pull_env_listens_on_tailnet_ip_and_has_no_hub_url(self):
        env = lines(render("beszel-agent.env.j2", "pull"))
        self.assertIn("LISTEN=100.64.0.9:45876", env)
        self.assertIn("KEY_FILE=/etc/beszel-agent/key", env)
        self.assertFalse([e for e in env if e.startswith(("HUB_URL=", "TOKEN_FILE=", "DISABLE_SSH="))], env)

    def test_push_unit_reads_pinned_fingerprint(self):
        env = lines(render("beszel-agent.env.j2", "push"))
        self.assertIn("DATA_DIR=/var/lib/beszel-agent", env)
        unit = render("beszel-agent.service.j2", "push")
        self.assertIn("StateDirectory=beszel-agent", unit)
        self.assertIn("User=beszel", unit)
        tasks = (ROLE / "tasks/main.yml").read_text()
        fp = yaml.safe_load(tasks)
        task = next(t for t in fp if t.get("name") == "Pinned fingerprint")
        copy = task["ansible.builtin.copy"]
        self.assertEqual((copy["dest"], copy["mode"], copy["owner"]),
                         ("{{ beszel_agent_data_dir }}/fingerprint", "0400", "{{ beszel_agent_user }}"))
        self.assertTrue(task["no_log"])
        self.assertEqual(role_defaults()["beszel_agent_data_dir"], "/var/lib/beszel-agent")
        self.assertIn("push", str(task["when"]))

    def test_no_secret_in_unit_or_env(self):
        for mode in ("push", "pull"):
            text = render("beszel-agent.env.j2", mode) + render("beszel-agent.service.j2", mode)
            self.assertNotRegex(text, r"(?m)^(TOKEN|KEY|FINGERPRINT)=")
            self.assertNotRegex(text, r"ssh-ed25519|ENC\[")
        for tmpl in (ROLE / "templates").iterdir():
            self.assertNotRegex(tmpl.read_text(), r"beszel_agent_(token|fingerprint)|beszel_hub_public_key")

    def test_unit_has_upstream_sandboxing(self):
        unit = render("beszel-agent.service.j2", "push")
        for setting in ("NoNewPrivileges=yes", "KeyringMode=private", "LockPersonality=yes", "ProtectClock=yes",
                        "ProtectHome=read-only", "ProtectHostname=yes", "ProtectKernelLogs=yes", "ProtectSystem=strict",
                        "PrivateTmp=yes", "RemoveIPC=yes", "RestrictSUIDSGID=true", "Restart=on-failure",
                        "EnvironmentFile=/etc/beszel-agent/env", "ExecStart=/usr/local/bin/beszel-agent"):
            self.assertIn(setting, unit.splitlines())
        self.assertNotRegex(unit, r"update")

    def test_unit_keeps_retrying_until_the_listen_address_exists(self):
        # A pull agent exits while tailscaled has not assigned its LISTEN address yet: retry slowly, never give up.
        for mode in ("push", "pull"):
            sections, current = {}, None
            for ln in render("beszel-agent.service.j2", mode).splitlines():
                if ln.startswith("["):
                    current = sections.setdefault(ln, set())
                elif ln and not ln.startswith("#") and current is not None:
                    current.add(ln)
            self.assertIn("StartLimitIntervalSec=0", sections["[Unit]"])
            self.assertIn("Restart=on-failure", sections["[Service]"])
            self.assertIn("RestartSec=5", sections["[Service]"])
            self.assertFalse([s for s in sections["[Service]"] if s.startswith("StartLimit")])


class Asserts(unittest.TestCase):
    TASKS = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    ASSERTS = [t for t in TASKS if "ansible.builtin.assert" in t]
    VAR = re.compile(r"\b(beszel_[a-z0-9_]+|monitor_[a-z0-9_]+)\b")

    def test_each_asserts_message_names_every_variable_it_checks(self):
        """A failed assert names what to set: on a home host without beszel_hub_public_key the message must say so."""
        self.assertTrue(self.ASSERTS)
        for t in self.ASSERTS:
            a = t["ansible.builtin.assert"]
            checked = set(self.VAR.findall(" ".join(a["that"])))
            self.assertEqual(checked - set(self.VAR.findall(a["fail_msg"])), set(), t["name"])
        pins = next(t["ansible.builtin.assert"] for t in self.ASSERTS if "beszel_hub_public_key" in " ".join(t["ansible.builtin.assert"]["that"]))
        self.assertEqual(set(self.VAR.findall(" ".join(pins["that"]))), {"beszel_hub_public_key", "beszel_agent_version", "beszel_agent_sha256"})

    @unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook is required")
    def test_a_host_without_the_hub_public_key_is_told_to_set_it(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        values = {"beszel_agent_version": "0.0.0", "beszel_agent_sha256": "0" * 64, "beszel_agent_mode": "push",
                  "monitor_private_hostname": "monitor.example.test", "beszel_agent_token": "t", "beszel_agent_fingerprint": "f"}
        (d / "play.yml").write_text(yaml.safe_dump([{"hosts": "localhost", "gather_facts": False, "vars": {**role_defaults(), **values},
                                                      "tasks": self.ASSERTS}]))
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "play.yml")], cwd=d,
                           capture_output=True, text=True, env=child_env(), timeout=300)
        self.assertNotEqual(r.returncode, 0)
        failed = [json.loads(ln.split(" => ", 1)[1]) for ln in r.stdout.splitlines() if ln.startswith("fatal: [localhost]: FAILED! => ")]
        self.assertEqual(len(failed), 1, r.stdout[-2000:])
        self.assertIn("beszel_hub_public_key", failed[0]["msg"])


class HubAddress(unittest.TestCase):
    TASKS = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    TEMPLATE = "/etc/cloud/templates/hosts.debian.tmpl"

    @unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook is required")
    def test_the_hub_address_is_in_cloud_inits_template_too(self):
        """cloud-init rewrites /etc/hosts from its template on every boot; a host without the template gets /etc/hosts alone."""
        want = "100.64.0.1 monitor.example.test"
        picked = [t for t in self.TASKS if "hosts" in t["name"] or t["name"].startswith("The hub's private name")]
        self.assertEqual(len(picked), 2)
        for cloud_init, address in ((True, "100.64.0.1"), (False, "100.64.0.1"), (True, "")):
            with self.subTest(cloud_init=cloud_init, address=address):
                d = Path(tempfile.mkdtemp())
                self.addCleanup(shutil.rmtree, d)
                hosts, template = d / "hosts", d / "hosts.debian.tmpl"
                hosts.write_text("127.0.0.1 localhost\n")
                if cloud_init:
                    template.write_text("## template:jinja\n127.0.1.1 {{fqdn}} {{hostname}}\n127.0.0.1 localhost\n")
                tasks = json.loads(json.dumps(picked).replace(self.TEMPLATE, str(template)).replace("/etc/hosts'", f"{hosts}'"))
                (d / "play.yml").write_text(yaml.safe_dump([{
                    "hosts": "localhost", "gather_facts": False, "tasks": tasks,
                    "vars": {"beszel_agent_hub_address": address, "monitor_private_hostname": "monitor.example.test"}}]))
                for _ in range(2):  # the second run must not add the line again
                    r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "play.yml")], cwd=d,
                                       capture_output=True, text=True, env=child_env(), timeout=300)
                    self.assertEqual(r.returncode, 0, r.stdout[-2000:])
                self.assertEqual(hosts.read_text().splitlines().count(want), 1 if address else 0)
                self.assertEqual(template.exists(), cloud_init)
                if cloud_init:
                    self.assertEqual(template.read_text().splitlines().count(want), 1 if address else 0)
                    self.assertIn("{{fqdn}}", template.read_text())


if __name__ == "__main__":
    unittest.main()

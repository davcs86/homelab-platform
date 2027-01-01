#!/usr/bin/env python3
"""Renders the Beszel hub's config.yml, env file and compose service from the instance's group_vars plus fake secrets, and
checks them and the stack tasks that write them against the plan (Task 4): systems, owner, env, hub key, secret reads."""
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
import core_secret_keys  # noqa: E402
import instance  # noqa: E402
import secret_keys  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

TEMPLATES = ROOT / "roles/stack/templates"
TASKS = yaml.safe_load((ROOT / "roles/stack/tasks/main.yml").read_text())
AGENT_PORT = 45876  # upstream's default (internal/hub/config/config.go), the agents' LISTEN port
PULL_IP = "100.64.0.7"


def load_vars():
    raw = {}
    for f in instance.edge_vars_files():
        raw.update(yaml.safe_load(f.read_text()) or {})
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    resolved = dict(raw)
    for _ in range(10):  # values reference each other ("monitor.{{ public_zone }}")
        nxt = {k: env.from_string(v).render(**resolved) if isinstance(v, str) and "{{" in v and "_secrets" not in v else v
               for k, v in resolved.items()}
        if nxt == resolved:
            break
        resolved = nxt
    return resolved


class Secrets(dict):
    """edge_secrets that records each key a template reads and answers <key>-FAKE; it holds every key but `absent`."""

    def __init__(self, absent=()):
        super().__init__()
        self.read, self.absent = set(), set(absent)

    def __contains__(self, key):
        return key not in self.absent

    def __missing__(self, key):
        self.read.add(key)
        return f"{key}-FAKE"

    def __getitem__(self, key):
        self.read.add(key)
        return super().__getitem__(key)


V = load_vars()
# trim_blocks as Ansible's template module; to_json as Ansible's filter.
ENV = jinja2.Environment(undefined=jinja2.StrictUndefined, trim_blocks=True)
ENV.filters["to_json"] = lambda v: __import__("json").dumps(v)
PULL = [s["name"] for s in V["beszel_systems"] if s["mode"] == "pull"]
PUSH = [s["name"] for s in V["beszel_systems"] if s["mode"] == "push"]
OWNER_EMAIL = f"{V['beszel_owner']}@monitor.invalid"


def render(name, addresses=None, secrets=None):
    s = Secrets() if secrets is None else secrets
    ctx = {**V, "edge_secrets": s, "ansible_managed": "test",
           "beszel_pull_addresses": {n: PULL_IP for n in PULL} if addresses is None else addresses}
    return ENV.from_string((TEMPLATES / name).read_text()).render(**ctx)


def systems(addresses=None, secrets=None):
    return yaml.safe_load(render("beszel-config.yml.j2", addresses, secrets))["systems"]


def env_lines(secrets=None):
    return [line for line in render("beszel.env.j2", secrets=secrets).splitlines() if line and not line.startswith("#")]


def task(name):
    def walk(ts):
        for t in ts:
            yield t
            yield from walk(t.get("block", []))
    return next(t for t in walk(TASKS) if t.get("name") == name)


class Config(unittest.TestCase):
    def test_the_example_has_both_kinds(self):
        self.assertTrue(PUSH and PULL)

    def test_config_lists_every_system_once(self):
        names = [s["name"] for s in systems()]
        self.assertEqual(names, [s["name"] for s in V["beszel_systems"]])
        self.assertEqual(len(names), len(set(names)))

    def test_push_system_has_token_and_no_host_ip(self):
        by_name = {s["name"]: s for s in systems()}
        for name in PUSH:
            with self.subTest(name):
                self.assertEqual(by_name[name], {"name": name, "host": name, "port": AGENT_PORT,
                                                 "token": f"beszel_token_{name.replace('-', '_')}-FAKE", "users": [OWNER_EMAIL]})

    def test_pull_system_host_is_its_tailnet_ip(self):
        by_name = {s["name"]: s for s in systems()}
        for name in PULL:
            with self.subTest(name):
                self.assertEqual(by_name[name], {"name": name, "host": PULL_IP, "port": AGENT_PORT, "users": [OWNER_EMAIL]})

    def test_pull_system_without_an_address_is_left_out(self):
        self.assertEqual([s["name"] for s in systems({})], PUSH)

    def test_push_system_without_a_loaded_token_is_listed_without_one(self):
        """A site's token is in its node file, which the edge loads only when the instance holds it (EDGE-06's shape).
        The hub keeps an existing system's token when its entry has none, and gives a new one a random token
        (SyncSystems, internal/hub/config/config.go): listed, the system and its history survive; left out, the hub deletes them."""
        missing = PUSH[1]
        s = Secrets(absent={f"beszel_token_{missing.replace('-', '_')}"})
        by_name = {x["name"]: x for x in systems(secrets=s)}
        self.assertEqual(list(by_name), [x["name"] for x in V["beszel_systems"]])
        self.assertEqual(by_name[missing], {"name": missing, "host": missing, "port": AGENT_PORT, "users": [OWNER_EMAIL]})
        self.assertNotIn(f"beszel_token_{missing.replace('-', '_')}", s.read)
        say = task("Say why Beszel lists a push system without its token")
        self.assertEqual(say["when"], "('beszel_token_' ~ item | replace('-', '_')) not in edge_secrets")
        self.assertIn("without a token", say["ansible.builtin.debug"]["msg"])
        self.assertNotIn("leaves it out", say["ansible.builtin.debug"]["msg"])

    def test_an_unread_node_list_leaves_config_yml_as_it_is(self):
        """headscale down or its exec failing is no missing peer: rewriting would drop the pull systems and their history."""
        expr = task("Did headscale list its nodes for Beszel")["ansible.builtin.set_fact"]["_beszel_nodes_read"]
        env = jinja2.Environment()
        env.tests["match"] = lambda value, pattern: re.match(pattern, value) is not None  # Ansible's `match` test
        read = lambda rc, out: env.from_string(expr).render(_hs_nodes_beszel={"rc": rc, "stdout": out}) == "True"  # noqa: E731
        nodes = '[\n  {"given_name": "llm-1", "ip_addresses": ["100.64.0.7"]}\n]'
        self.assertEqual([read(0, nodes), read(0, "[]"), read(1, nodes), read(0, ""), read(0, "Error: dial unix"), read(1, "")],
                         [True, True, False, False, False, False])
        guard = "_beszel_nodes_read or beszel_systems | selectattr('mode', 'equalto', 'pull') | list | length == 0"
        self.assertEqual(task("Beszel systems")["when"], guard)
        for name in ("Tailnet addresses of the Beszel pull systems", "Say why Beszel cannot watch a pull system yet"):
            self.assertEqual(task(name)["when"], "_beszel_nodes_read")
        self.assertEqual(task("Say why the Beszel systems are left as they are")["when"], "not _beszel_nodes_read and _beszel_pull | length > 0")

    NODES = "Headscale nodes, for the Beszel pull systems"

    def test_the_systems_are_written_once_headscale_is_up(self):
        """A first or rebuilt edge has no headscale before the stack starts: query it, and write config.yml, after."""
        names = [t.get("name") for t in TASKS]
        order = ["Start the stack", "Flush handlers so config changes apply before verification", self.NODES,
                 "Did headscale list its nodes for Beszel", "Say why the Beszel systems are left as they are",
                 "No Beszel pull system resolved yet", "Tailnet addresses of the Beszel pull systems",
                 "Say why Beszel cannot watch a pull system yet", "Say why Beszel lists a push system without its token",
                 "Beszel systems", "Beszel key and systems, on disk and as applied", "Restart Beszel on a key or systems change"]
        self.assertEqual([n for n in names if n in order], order)
        self.assertLess(names.index("Create the Beszel container and its volume"), names.index("Beszel hub key"))
        self.assertLess(names.index("Beszel hub key"), names.index("Start the stack"))
        q = task(self.NODES)
        self.assertEqual(q["ansible.builtin.command"],
                         "docker compose -f {{ edge_root }}/compose.yml exec -T headscale headscale nodes list -o json")
        self.assertEqual((q["register"], q["changed_when"], q["failed_when"], q["check_mode"]), ("_hs_nodes_beszel", False, False, False))
        self.assertIn("_hs_nodes_beszel.stdout", task("Tailnet addresses of the Beszel pull systems")["vars"]["_ipv4"])
        self.assertNotIn("_hs_nodes_caddy", (ROOT / "roles/stack/tasks/main.yml").read_text().split(self.NODES)[1])

    @unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook is required")
    def test_the_query_waits_out_a_restarting_headscale_then_gives_up_without_failing_the_play(self):
        """The "Restart headscale" handler runs just before: a bounded retry, and an exhausted one leaves config.yml alone."""
        q = task(self.NODES)
        self.assertEqual((q["until"], q["retries"], q["delay"]), ("_hs_nodes_beszel.rc == 0", 10, 3))
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)

        def play(fails):
            """The real task, its command a headscale that fails `fails` times then lists no node; delay 0."""
            (d / "count").write_text("0")
            (d / "hs").write_text(f"#!/bin/sh\nn=$(($(cat {d}/count) + 1)); echo $n > {d}/count\n"
                                  f"[ $n -gt {fails} ] && echo '[]' && exit 0\necho 'Error: dial unix' >&2; exit 1\n")
            (d / "hs").chmod(0o755)
            report = {"name": "Report", "ansible.builtin.copy": {"dest": str(d / "out.json"), "mode": "0600",
                      "content": "{{ {'rc': _hs_nodes_beszel.rc, 'read': _beszel_nodes_read} | to_json }}"}}
            tasks = [{**q, "ansible.builtin.command": str(d / "hs"), "delay": 0}, task("Did headscale list its nodes for Beszel"), report]
            (d / "play.yml").write_text(yaml.safe_dump([{"hosts": "localhost", "gather_facts": False, "tasks": tasks}]))
            r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "play.yml")], cwd=d,
                               capture_output=True, text=True, env=child_env(), timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
            return json.loads((d / "out.json").read_text()), int((d / "count").read_text())

        self.assertEqual(play(fails=4), ({"rc": 0, "read": True}, 5))
        self.assertEqual(play(fails=99), ({"rc": 1, "read": False}, 11))  # 1 + 10 retries, then the fail-safe

    def test_users_is_owner_invalid_email(self):
        self.assertEqual({tuple(s["users"]) for s in systems()}, {(OWNER_EMAIL,)})


class Env(unittest.TestCase):
    def test_env_disables_password_auth_and_user_creation_absent(self):
        self.assertEqual(env_lines(), [
            f"APP_URL=https://{V['monitor_public_hostname']}", "DISABLE_PASSWORD_AUTH=true", f"USER_EMAIL={OWNER_EMAIL}",
            "USER_PASSWORD='beszel_user_password-FAKE'", "CHECK_UPDATES=false", "CONTAINER_DETAILS=false",
            "OAUTH_DISABLE_POPUP=true"])
        self.assertNotIn("USER_CREATION", render("beszel.env.j2"))

    def test_env_has_no_secret_but_user_password(self):
        s = Secrets()
        lines = env_lines(s)
        self.assertEqual(s.read, {"beszel_user_password"})
        self.assertEqual([line.split("=")[0] for line in lines if "-FAKE" in line], ["USER_PASSWORD"])

    def test_the_password_check_shows_its_message(self):
        t = task("The Beszel owner password fits a single-quoted env line")
        self.assertNotIn("no_log", t)  # quiet: the failure prints fail_msg (a key name), never the value
        self.assertFalse([b["name"] for b in TASKS if b.get("no_log") and t in b.get("block", [])])  # nor its block's
        self.assertIs(t["ansible.builtin.assert"]["quiet"], True)
        self.assertNotIn("{{", t["ansible.builtin.assert"]["fail_msg"])

    def test_env_file_is_written_without_a_handler(self):
        t = task("Beszel environment")
        self.assertEqual(t["ansible.builtin.template"]["src"], "beszel.env.j2")
        self.assertNotIn("notify", t)
        self.assertIs(t["no_log"], True)


class Service(unittest.TestCase):
    def test_compose_service_shape(self):
        env = jinja2.Environment(undefined=jinja2.ChainableUndefined, trim_blocks=True)
        compose = yaml.safe_load(env.from_string((TEMPLATES / "compose.yml.j2").read_text()).render(
            edge_tenant_model={"links": []}, beszel_port=V["beszel_port"], beszel_hub_image="hub@sha256:x",
            authelia_public_hostname=V["authelia_public_hostname"]))
        svc = compose["services"]["beszel"]
        self.assertEqual(svc["network_mode"], "host")
        # The OIDC token and userinfo calls must not depend on the edge's own reserved IP.
        self.assertEqual(svc["extra_hosts"], [f"{V['authelia_public_hostname']}:127.0.0.1"])
        self.assertEqual(svc["command"], ["serve", "--http", f"127.0.0.1:{V['beszel_port']}"])
        self.assertEqual(svc["healthcheck"]["test"], ["CMD", "/beszel", "health", "--url", f"http://127.0.0.1:{V['beszel_port']}"])
        self.assertEqual((svc["user"], svc["read_only"], svc["env_file"]), ("10001:10001", True, ["./beszel/beszel.env"]))
        self.assertEqual(svc["volumes"], ["beszel-data:/beszel_data"])
        self.assertNotIn("ports", svc)
        self.assertEqual((svc["cap_drop"], svc["security_opt"]), (["ALL"], ["no-new-privileges:true"]))  # *hardening
        self.assertIn("beszel-data", compose["volumes"])

    def test_hub_key_reaches_ssh_keygen_on_stdin_only(self):
        t = task("Public half of the Beszel hub key")
        self.assertEqual(t["ansible.builtin.command"]["argv"], ["ssh-keygen", "-y", "-f", "/dev/stdin"])
        self.assertEqual(t["ansible.builtin.command"]["stdin"], "{{ edge_secrets.beszel_hub_key }}")
        self.assertIs(t["no_log"], True)
        check = task("The Beszel hub key is the inventory's public key")
        names = [t.get("name") for t in TASKS]
        defined = task("The inventory holds the Beszel hub's public key")["ansible.builtin.assert"]
        self.assertLess(names.index("The inventory holds the Beszel hub's public key"), names.index("Public half of the Beszel hub key"))
        self.assertEqual(defined["that"], ["beszel_hub_public_key is defined"])
        self.assertIn("commit the public line init-secrets printed as beszel_hub_public_key", defined["fail_msg"])
        self.assertNotIn("{{", defined["fail_msg"])
        self.assertIn("beszel_hub_public_key", " ".join(check["ansible.builtin.assert"]["that"]))
        self.assertIn("init-secrets", check["ansible.builtin.assert"]["fail_msg"])

    def test_the_restart_is_the_hash_compare_not_a_handler(self):
        for name in ("Beszel hub key", "Beszel systems"):
            self.assertNotIn("notify", task(name))
        restart = task("Restart Beszel")
        self.assertEqual(restart["ansible.builtin.command"], "docker compose -f {{ edge_root }}/compose.yml restart beszel")
        self.assertIs(restart["changed_when"], True)
        self.assertIn("_beszel_hash.stdout_lines[0] != _beszel_hash.stdout_lines[1]", task("Restart Beszel on a key or systems change")["when"])


class SetupWiring(unittest.TestCase):
    """The deploy runs edge-sso-sync sub, then edge-beszel-setup, after the hub is healthy (plan Task 5)."""

    PROBE, SETUP = "The Beszel owner's SSO subject", "Beszel's OIDC provider and the owner's subject link"

    def test_order_after_the_healthy_hub(self):
        names = [t.get("name") for t in TASKS]
        order = ["Restart Beszel on a key or systems change", "Beszel setup script", self.PROBE, "Beszel owner subject summary",
                 "Stop on a failed Beszel owner subject read", self.SETUP, "Beszel setup summary", "Stop on a failed Beszel setup",
                 "Say why nobody can log in to Beszel yet"]
        self.assertEqual([n for n in names if n in order], order)
        self.assertLess(names.index("Start the stack"), names.index(self.PROBE))
        self.assertEqual(task("Beszel setup script")["ansible.builtin.copy"],
                         {"src": "{{ playbook_dir }}/../scripts/beszel_setup.py", "dest": "/usr/local/sbin/edge-beszel-setup",
                          "owner": "root", "group": "root", "mode": "0700"})

    def test_failures_print_a_summary_then_stop(self):
        """no_log censors a failing task completely: the run never fails, its summary prints, then a fail task stops."""
        for run, reg, summary, stop, shown in (
                (self.PROBE, "_beszel_owner_sub", "Beszel owner subject summary", "Stop on a failed Beszel owner subject read",
                 ["stderr_lines"]),
                (self.SETUP, "_beszel_setup", "Beszel setup summary", "Stop on a failed Beszel setup", ["stdout_lines", "stderr_lines"])):
            with self.subTest(run):
                t = task(run)
                self.assertEqual((t["no_log"], t["failed_when"], t["register"], t["when"]), (True, False, reg, "not ansible_check_mode"))
                self.assertNotIn("environment", t)
                self.assertNotIn("edge_secrets", __import__("json").dumps(t["ansible.builtin.command"]["argv"]))
                msg = task(summary)["ansible.builtin.debug"]["msg"]
                self.assertEqual(re.findall(reg + r"\.(\w+)", msg), shown)  # never the probe's stdout: it is the sub
                self.assertNotIn("no_log", task(summary))
                fail = task(stop)
                self.assertIn("ansible.builtin.fail", fail)
                self.assertEqual(fail["when"], f"{reg}.rc | default(1) not in [0, 3] and not ansible_check_mode")
                for rc, stops in ((0, False), (3, False), (1, True), (2, True)):
                    self.assertIs(ENV.compile_expression(fail["when"])(**{reg: {"rc": rc}}, ansible_check_mode=False), stops)
                self.assertFalse(ENV.compile_expression(fail["when"])(**{reg: {}}, ansible_check_mode=True))

    CLIENT = "The Beszel OIDC client is registered with a group"

    def test_the_setup_client_is_registered_before_the_setup(self):
        """The setup's stdin names clientId 'beszel' and authelia_client_secret_beszel: Authelia must have that client."""
        names = [t.get("name") for t in TASKS]
        self.assertLess(names.index(self.CLIENT), names.index("Start the stack"))
        self.assertLess(names.index(self.CLIENT), names.index(self.SETUP))
        a = task(self.CLIENT)["ansible.builtin.assert"]
        self.assertIn("authelia_oidc_clients", a["fail_msg"])
        self.assertIn("id: beszel", a["fail_msg"])
        self.assertNotIn("{{", a["fail_msg"])
        env = jinja2.Environment()
        ok = lambda clients: all(env.compile_expression(c)(authelia_oidc_clients=clients) for c in a["that"])  # noqa: E731
        good = {"id": "beszel", "kind": "web", "group": "monitor"}
        self.assertTrue(ok(V["authelia_oidc_clients"]))
        self.assertTrue(ok([{"id": "other", "group": "x"}, good]))
        for bad in ([], [{"id": "other", "group": "monitor"}], [{"id": "beszel", "kind": "web"}],
                    [{**good, "group": ""}], [{**good, "group": None}], [good, good]):
            with self.subTest(bad=bad):
                self.assertFalse(ok(bad))

    def test_the_setup_input(self):
        t = task(self.SETUP)
        self.assertEqual(t["ansible.builtin.command"]["argv"], ["python3", "/usr/local/sbin/edge-beszel-setup"])
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        env.filters["to_json"] = ENV.filters["to_json"]
        auth = f"https://{V['authelia_public_hostname']}/api/oidc"
        for probe, sub in (({"rc": 0, "stdout": "sub-FAKE\n"}, "sub-FAKE"), ({"rc": 3, "stdout": ""}, None)):
            doc = __import__("json").loads(env.from_string(t["ansible.builtin.command"]["stdin"]).render(
                **V, edge_secrets=Secrets(), _beszel_owner_sub=probe))
            self.assertEqual(doc, {
                "url": f"http://127.0.0.1:{V['beszel_port']}", "superuser_email": OWNER_EMAIL,
                "superuser_password": "beszel_user_password-FAKE", "owner_email": OWNER_EMAIL, "owner_sub": sub,
                "provider": {"clientId": "beszel", "clientSecret": "authelia_client_secret_beszel-FAKE",
                             "authURL": f"{auth}/authorization", "tokenURL": f"{auth}/token", "userInfoURL": f"{auth}/userinfo",
                             "displayName": "SSO"}})
        tests = jinja2.Environment()
        tests.tests["search"] = lambda value, pattern: re.search(pattern, value) is not None  # Ansible's `search` test
        changed = tests.compile_expression(t["changed_when"])
        for rc, out, want in ((0, "provider: unchanged; proxy: unchanged; links: kept, deleted 0", False),
                              (0, "provider: unchanged; proxy: updated; links: kept, deleted 0", True),
                              (3, "provider: unchanged; proxy: unchanged; links: deleted 10", True),
                              (0, "provider: unchanged; proxy: unchanged; links: created, deleted 0", True), (1, "", False)):
            self.assertIs(bool(changed(_beszel_setup={"rc": rc, "stdout": out})), want, out)
        say = task("Say why nobody can log in to Beszel yet")
        self.assertEqual(say["ansible.builtin.debug"]["msg"],
                         "no SSO subject for the Beszel owner yet: log in to any SSO app once, then deploy again")


class SecretReads(unittest.TestCase):
    """The drift guard: the keys the hub's templates and tasks read are the ones secret_keys and core_secret_keys model."""

    def test_the_hubs_secret_reads_are_the_modelled_ones(self):
        s = Secrets()
        render("beszel-config.yml.j2", secrets=s)
        render("beszel.env.j2", secrets=s)
        text = (ROOT / "roles/stack/tasks/main.yml").read_text()
        static = set(secret_keys.DOTTED.findall(text)) | set(secret_keys.SUBSCRIPT.findall(text))
        read = {k for k in s.read | static if k.startswith("beszel_")}
        hub = set(core_secret_keys.beszel_hub_keys(V))
        self.assertEqual(read, hub)
        self.assertEqual(hub, {"beszel_hub_key", "beszel_user_password", *(f"beszel_token_{n.replace('-', '_')}" for n in PUSH)})
        # secret_keys counts a site's token only while the instance holds its node file, as the edge loads it.
        unloaded = {f"beszel_token_{s['name'].replace('-', '_')}" for s in V["beszel_systems"]
                    if s.get("site") and not (instance.secrets_dir() / f"nodes/{s['site']}/heartbeat.sops.yaml").is_file()}
        self.assertEqual(unloaded, {"beszel_token_pve_1"})  # the example has no node directory
        self.assertLessEqual(hub - unloaded, secret_keys.used_keys())
        self.assertFalse(unloaded & secret_keys.used_keys())


if __name__ == "__main__":
    unittest.main()

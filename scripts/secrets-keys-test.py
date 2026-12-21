#!/usr/bin/env python3
"""Fails when the roles read a key that the instance's committed SOPS files do not hold (the cause of deploy #11)."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import instance  # noqa: E402
import tenant_test_vars  # noqa: E402
import core_secret_keys  # noqa: E402
import secret_keys  # noqa: E402
from child_env import caller_path, child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

# Paths inside a throwaway instance, relative to its root (the trees below are platform and instance in one).
VARS = instance.vars_dir(Path())
INVENTORY = instance.inventory_dir(Path())


def tree(files):
    d = Path(tempfile.mkdtemp())
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return d


class Extraction(unittest.TestCase):
    def test_dotted_subscript_and_loop_forms(self):
        d = tree({
            "roles/a/tasks/main.yml": "x: '{{ edge_secrets.alpha_token }}'\ny: \"{{ edge_secrets['beta_key'] }}\"\nz: {{ edge_secrets[ \"gamma\" ] }}\n",
            "roles/b/tasks/main.yml": "c: '{{ edge_secrets[item.key] }}'\nloop:\n  - {name: ca.crt, key: pki_ca_crt, mode: '0644'}\n  - {name: s.key, key: pki_server_key}\n",
            "playbooks/p.yml": "- community.sops.load_vars:\n    name: edge_secrets\n",
            "roles/c/templates/t.j2": "{{ edge_secrets.from_template }}",
        })
        self.assertEqual(secret_keys.used_keys(d, d), {"alpha_token", "beta_key", "gamma", "pki_ca_crt", "pki_server_key", "from_template"})

    def test_reads_of_a_tenants_own_file_name_its_flat_keys(self):
        d = tree({f"{VARS}/main.yml": "s:\n  a: \"{{ tenant_secrets['ok-files'].app_key_a }}\"\n  b: '{{ tenant_secrets.hub.senders.x.default_sender }}'\n"})
        self.assertTrue({"ok_files_app_key_a", "hub_senders"} <= secret_keys.used_keys(d, d))

    def test_password_keys_named_in_group_vars_and_roles(self):
        d = tree({
            f"{VARS}/main.yml": "w:\n  - {role: a, password_key: db_role_a_password}\n",
            "roles/x/tasks/main.yml": "l: \"{{ [{'role': 'admin', 'password_key': 'db_role_admin_password'}] }}\"\n",
        })
        self.assertEqual(secret_keys.used_keys(d, d), {"db_role_a_password", "db_role_admin_password"})

    def test_gate_keys_named_in_the_inventory(self):
        d = tree({f"{INVENTORY}/hosts.yml": "h:\n  gate_sops_key: app_gate_x_staging_public_key\n"})
        self.assertEqual(secret_keys.used_keys(d, d), {"app_gate_x_staging_public_key"})

    def test_registry_keys_read_by_a_template_loop(self):
        d = tree({
            f"{VARS}/main.yml": "reg:\n  - {id: a, key: reg_key_a}\n  - id: b\n    key: reg_key_b\nother:\n  - {key: not_read}\n",
            "roles/a/templates/c.j2": "{%- for app in reg %}{{ edge_secrets[app.key] | tojson }}{% endfor %}",
        })
        self.assertEqual(secret_keys.used_keys(d, d), {"reg_key_a", "reg_key_b"})

    def test_a_heartbeat_key_is_read_when_the_inventory_lists_it_and_the_pgbackrest_one_only_while_the_switch_is_on(self):
        stack = "roles/stack/tasks/main.yml"
        loop = "{% for m in edge_monitors if m.kind | default('') == 'heartbeat' %}{{ edge_secrets[m.key] }}{% endfor %}"
        base = "edge_monitors:\n  - {name: p, kind: heartbeat, key: hb_p, env: P, interval: 3m}\n"
        for on, want in ((True, {"hb_p", "gatus_heartbeat_pgbackrest_token"}), (False, {"hb_p"})):
            d = tree({f"{VARS}/main.yml": base + f"pgbackrest_repo_enabled: {str(on).lower()}\n",
                      stack: loop + " {{ edge_secrets.gatus_heartbeat_pgbackrest_token }}"})
            self.assertEqual(secret_keys.used_keys(d, d), want)

    def test_same_named_registries_in_several_inventory_files_are_united(self):
        d = tree({
            f"{VARS}/main.yml": "reg:\n  - {id: a, key: reg_key_a}\n",
            str(INVENTORY / "group_vars" / "apps" / "main.yaml"): "reg:\n  - {id: b, key: reg_key_b}\n",
            f"{INVENTORY}/group_vars/zz/main.yml": "reg:\n  - {id: c, key: reg_key_c}\n",
            "roles/a/templates/c.j2": "{% for app in reg %}{{ edge_secrets[app.key] }}{% endfor %}",
        })
        self.assertEqual(secret_keys.used_keys(d, d), {"reg_key_a", "reg_key_b", "reg_key_c"})

    def test_a_registry_no_template_loops_over_is_ignored(self):
        d = tree({
            f"{VARS}/main.yml": "reg:\n  - {id: a, key: reg_key_a}\n",
            "roles/a/templates/c.j2": "{% for app in other %}{{ edge_secrets[app.key] }}{% endfor %}{{ reg }}",
        })
        self.assertEqual(secret_keys.used_keys(d, d), set())

    def test_key_entries_in_files_that_do_not_index_by_item_key_are_ignored(self):
        d = tree({"roles/a/tasks/main.yml": "- {name: x, key: unrelated_thing}\nvalue: '{{ edge_secrets.real }}'\n"})
        self.assertEqual(secret_keys.used_keys(d, d), {"real"})

    def test_tenant_keys_are_counted(self):
        example, fixtures = tenant_test_vars.EXAMPLE, tenant_test_vars.FIXTURES_DIR
        platform = ("public_zone: public.example.com\nprivate_zone: private.example.com\n"
                    "gatus_port: 8081\nauthelia_port: 9091\nlldap_ui_port: 17170\nbeszel_port: 8090\n"
                    "ratelimit: {login: {events: 5, window: 1m}, login_hourly: {events: 30, window: 1h}, mcp: {events: 120, window: 1m}}\n"
                    "authelia_public_hostname: auth.public.example.com\nheadscale_hostname: hs.example.com\n"
                    "status_private_hostname: status.private.example.com\nntfy_private_hostname: ntfy.private.example.com\n"
                    "lldap_ui_private_hostname: lldap.private.example.com\n"
                    "monitor_public_hostname: monitor.public.example.com\nmonitor_private_hostname: monitor.private.example.com\nedge_sites: []\nedge_monitors: []\nauthelia_oidc_clients: []\nsso_groups: []\n"
                    "lldap_base_dn: dc=example,dc=test\nauthelia_ldap_bind_user: authelia\n")
        d = tree({f"{VARS}/platform.yml": platform,
                  f"{VARS}/tenant-versions.yml": instance.tenant_versions(example).read_text(),
                  str(instance.registry_file(Path())): instance.registry_file(example).read_text(),
                  **{str(instance.tenants_dir(Path()) / n / "manifest.yml"): (instance.tenants_dir(example) / n / "manifest.yml").read_text()
                     for n in ("ok", "ok-mcp", "ok-files")}})
        used = secret_keys.used_keys(d, d)
        self.assertIn("ok_internal_api_token", used)
        self.assertTrue({"ok_admin_login", "authelia_client_secret_ok_pbkdf2", "ok_files_smtp_tls_ca_crt"} <= used)
        self.assertFalse({k for k in used if k.startswith("lldap_")})  # the directory's keys only with an LDAP tenant
        ldap = yaml.safe_load((fixtures / "registry-ldap.yml").read_text())
        reg = yaml.safe_load(instance.registry_file(example).read_text())
        reg = {**reg, **ldap, **{k: reg[k] + ldap[k] for k in ("edge_tenants", "edge_links")}}
        (d / instance.registry_file(Path())).write_text(yaml.safe_dump(reg))
        (instance.tenants_dir(d) / "ok-ldap").mkdir()
        (instance.tenants_dir(d) / "ok-ldap" / "manifest.yml").write_text((fixtures / "ok-ldap/manifest.yml").read_text())
        self.assertTrue({"lldap_bind_password_ok_ldap", "lldap_ldaps_ca_crt", "lldap_ldaps_server_crt", "lldap_ldaps_server_key"}
                        <= secret_keys.used_keys(d, d))

    def test_other_file_types_are_ignored(self):
        d = tree({"roles/a/README.md": "edge_secrets.documented_only", "roles/a/tasks/main.yml": "x: 1\n"})
        self.assertEqual(secret_keys.used_keys(d, d), set())


def repo_switch(on):
    """The pgBackRest repository's keys are read only with the switch on; the two examples differ, so a test sets it."""
    overlay = Path(tempfile.mkdtemp()) / "switch.yml"
    overlay.write_text(f"pgbackrest_repo_enabled: {'true' if on else 'false'}\n")
    return mock.patch.object(instance, "extra_vars_file", return_value=overlay)


def repo_on():
    return repo_switch(True)


class Placement(unittest.TestCase):
    OWNED = {"hub_ca_crt": ("hub", "ca_crt"), "ok_files_key": ("ok-files", "key")}

    def test_a_tenants_key_is_read_from_its_file_only(self):
        texts = {"a.yml": "{{ edge_secrets.hub_ca_crt }} {{ edge_secrets['ok_files_key'] }} {{ edge_secrets.core_key }}"}
        self.assertEqual(secret_keys.misplaced_reads(texts, self.OWNED), [
            "a.yml: edge_secrets.hub_ca_crt is in tenants/hub.sops.yaml; read tenant_secrets['hub'].ca_crt",
            "a.yml: edge_secrets.ok_files_key is in tenants/ok-files.sops.yaml; read tenant_secrets['ok-files'].key"])
        ok = {"a.yml": "{{ tenant_secrets.hub.ca_crt }} {{ tenant_secrets['ok-files'].key }} {{ edge_secrets.core_key }}"}
        self.assertEqual(secret_keys.misplaced_reads(ok, self.OWNED), [])

    def test_a_tenant_read_names_a_key_of_that_tenants_file(self):
        texts = {"a.yml": "{{ tenant_secrets.hub.key }} {{ tenant_secrets.other.ca_crt }}"}
        self.assertEqual(secret_keys.misplaced_reads(texts, self.OWNED), [
            "a.yml: tenant_secrets['hub'].key is no key of tenants/hub.sops.yaml",
            "a.yml: tenant_secrets['other'].ca_crt is no key of tenants/other.sops.yaml"])


class Repository(unittest.TestCase):
    def test_the_pgbackrest_keys_are_used_only_while_the_repository_is_on(self):
        pgbackrest = set(core_secret_keys.PKI_KEYS + core_secret_keys.PGBACKREST_DB_KEYS + core_secret_keys.PGBACKREST_REPO_KEYS)
        with repo_switch(False):
            self.assertEqual(secret_keys.used_keys() & pgbackrest, set())
        with repo_on():  # the CA key only signs; no role reads it
            unread = {"pgbackrest_tls_ca_key"} | (set() if (Path(__file__).resolve().parent.parent / "roles/db_host").is_dir() else {  # the DB host, the home side's, reads these
                "pgbackrest_db_server_crt", "pgbackrest_db_server_key", "pgbackrest_tls_client_crt", "pgbackrest_tls_client_key"})
            self.assertEqual(secret_keys.used_keys() & pgbackrest, pgbackrest - unread)

    def test_the_extractor_still_sees_every_form_in_the_real_roles(self):
        with repo_on():
            used = secret_keys.used_keys()
        self.assertIn("gatus_heartbeat_backup_token", used)   # dotted
        self.assertTrue({"pgbackrest_tls_ca_crt", "pgbackrest_tls_server_crt", "pgbackrest_tls_server_key"} <= used)  # edge_secrets[item.key]
        self.assertTrue({"ok_internal_api_token", "ok_files_app_key_a", "ok_files_senders"} <= used)  # model

    @tenant_test_vars.home_only
    def test_the_extractor_still_sees_every_form_in_the_home_peers_values(self):
        with repo_on():
            used = secret_keys.used_keys()
        self.assertIn("db_role_app_production_password", used)  # password_key in group_vars
        self.assertIn("app_gate_app_staging_public_key", used)  # gate_sops_key in hosts.yml
        # {% for client in authelia_oidc_clients %}…edge_secrets[client.key]: the registry-loop form's one reader
        self.assertTrue({"authelia_client_secret_app_web_pbkdf2", "authelia_client_secret_app_staging_web_pbkdf2"} <= used)

    def test_every_key_the_roles_read_is_in_the_committed_file(self):
        missing = secret_keys.used_keys() - secret_keys.file_keys()
        self.assertEqual(missing, set(),
                         f"the core SOPS files lack {sorted(missing)}: run Actions -> init-secrets with fill_missing "
                         "(generated credentials) or add the operator value by hand; see the README beside the instance's SOPS files")

    def test_the_edges_beszel_keys_are_read_and_held_and_other_hosts_fingerprints_are_not(self):
        """The hub reads each push system's token it can load (home.sops.yaml's too; a site's only when the instance holds its
        node file); the edge agent its own pair. The instance's own systems and inventory decide which keys those are."""
        used, held = secret_keys.used_keys(), secret_keys.file_keys()
        v = yaml.safe_load((instance.vars_dir() / "main.yml").read_text())
        where = core_secret_keys.beszel_keys(v, yaml.safe_load(instance.inventory_file().read_text()))
        unloaded = {k for k, site in where["node"].items() if not (instance.secrets_dir() / f"nodes/{site}/heartbeat.sops.yaml").is_file()}
        self.assertTrue(where["edge"] and where["home"], where)  # an edge pair and a home token: neither check below is empty
        edge = (set(core_secret_keys.beszel_hub_keys(v)) - unloaded) | set(where["edge"])
        self.assertEqual({k for k in used if k.startswith("beszel_")}, edge)
        self.assertLessEqual(edge, held)
        # Held where init-secrets writes them: the hub's two and the edge's pair in the platform file, the rest at home or in a
        # held node file.
        files = {"platform.sops.yaml": {*core_secret_keys.BESZEL_FIXED_KEYS, *where["edge"]}, "home.sops.yaml": set(where["home"])}
        for k, site in where["node"].items():
            files.setdefault(f"nodes/{site}/heartbeat.sops.yaml", set()).add(k)
        for name, keys in files.items():
            f = instance.secrets_dir() / name
            got = {k for k in secret_keys.file_keys(f) if k.startswith("beszel_")} if f.is_file() else set()
            self.assertEqual(got, keys - unloaded, name)

    def test_a_renamed_or_dropped_beszel_read_leaves_the_edges_key_unused(self):
        systems = "beszel_systems:\n  - {name: edge-01, mode: push}\n"
        hosts = "all:\n  children:\n    edge:\n      hosts:\n        edge-01: {}\n"
        read = "t: \"{{ edge_secrets['beszel_%s_' ~ inventory_hostname | replace('-', '_')] }}\"\n"
        def used(playbook):
            d = tree({f"{VARS}/main.yml": systems, instance.inventory_file(Path()).as_posix(): hosts, "playbooks/site.yml": playbook})
            return {k for k in secret_keys.used_keys(d, d) if k.endswith("edge_01")}
        self.assertEqual(used(read % "token" + read % "fingerprint"), {"beszel_token_edge_01", "beszel_fingerprint_edge_01"})
        self.assertEqual(used(read % "token" + read % "fingerprint_renamed"), {"beszel_token_edge_01"})
        self.assertEqual(used("x: 1\n"), {"beszel_token_edge_01"})  # the hub still reads every push token

    def test_the_instance_reads_each_key_from_the_file_that_holds_it(self):
        """The cause of a failed deploy: sso_smtp read a tenant's keys from the platform's files."""
        self.assertEqual(secret_keys.instance_misplaced_reads(), [])

    def test_a_file_without_a_token_the_roles_read_is_reported(self):
        """The failure this check exists for: a file from before a key was added."""
        old = tree({"platform.sops.yaml": "".join(f"{k}: ENC[x]\n" for k in sorted(secret_keys.file_keys() - {"gatus_heartbeat_backup_token"})) + "sops: {}\n"})
        self.assertIn("gatus_heartbeat_backup_token", secret_keys.used_keys() - secret_keys.file_keys(old / "platform.sops.yaml"))


# Stands in for sops in the role's load_vars: prints a test file without its sops stanza (no key needed in the lint job).
FAKE_SOPS = f"""#!{sys.executable}
import sys, yaml
if "--version" in sys.argv:
    print("sops 3.13.3")
    sys.exit(0)
doc = yaml.safe_load(open(sys.argv[-1]))
doc.pop("sops", None)
print(yaml.safe_dump(doc))
"""


class SecretsLoad(unittest.TestCase):
    """roles/secrets_load as a play includes it: the core's files by default, or exactly the files secrets_load_files names."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.secrets = self.d / "secrets"
        (self.d / "bin").mkdir()
        (self.d / "bin/sops").write_text(FAKE_SOPS)
        (self.d / "bin/sops").chmod(0o755)

    def put(self, files):
        shutil.rmtree(self.secrets, ignore_errors=True)
        for rel, doc in files.items():
            (self.secrets / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.secrets / rel).write_text(yaml.safe_dump({**doc, "sops": {"age": []}}))

    def load(self, files=None):
        out = self.d / "loaded.json"
        out.unlink(missing_ok=True)
        play = [{"name": "Load", "hosts": "localhost", "gather_facts": False, "tasks": [
            {"name": "Load secrets", "ansible.builtin.include_role": {"name": "secrets_load"}},
            {"name": "Record", "ansible.builtin.copy": {"dest": str(out), "mode": "0600",
             "content": "{{ {'edge': edge_secrets, 'tenants': tenant_secrets | default(None)} | to_json }}"}}]}]
        (self.d / "play.yml").write_text(yaml.safe_dump(play, sort_keys=False))
        extra = {"instance_secrets_dir": str(self.secrets), "ansible_python_interpreter": sys.executable,
                 **({} if files is None else {"secrets_load_files": files})}
        (self.d / "vars.json").write_text(json.dumps(extra))
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(self.d / "play.yml"), "-e", f"@{self.d / 'vars.json'}"],
                           capture_output=True, text=True, cwd=secret_keys.ROOT, timeout=300, env=child_env({
                               "PATH": f"{self.d / 'bin'}:{caller_path()}", "ANSIBLE_CONFIG": str(secret_keys.ROOT / "ansible.cfg"),
                               "ANSIBLE_ROLES_PATH": str(secret_keys.ROOT / "roles"),
                               "ANSIBLE_COLLECTIONS_PATH": str(secret_keys.ROOT / "collections"),
                               "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "false"}))
        return r.returncode, r.stdout + r.stderr, (json.loads(out.read_text()) if out.exists() else None)

    def test_the_core_files_include_each_nodes_heartbeat_file_as_the_edge_loads_it(self):
        self.put({"platform.sops.yaml": {}, "nodes/x/heartbeat.sops.yaml": {}, "nodes/x/ci-authkey.sops.yaml": {}})
        self.assertEqual([str(f.relative_to(self.secrets)) for f in instance.secret_files(self.d)],
                         ["platform.sops.yaml", "nodes/x/heartbeat.sops.yaml"])

    def test_secrets_load_files_list(self):
        core = {"platform.sops.yaml": {"p": "p-TEST", "both": "platform"}, "home.sops.yaml": {"h": "h-TEST", "both": "home"},
                "tenants/ok.sops.yaml": {"t": "t-TEST"}}
        node = {"nodes/x/heartbeat.sops.yaml": {"hb": "hb-TEST"}, "nodes/x/join/g.sops.yaml": {"j": "j-TEST"}}
        self.put({**core, **node})
        rc, out, got = self.load()
        self.assertEqual(rc, 0, out)
        self.assertEqual(got, {"edge": {"p": "p-TEST", "h": "h-TEST", "both": "home"}, "tenants": {"ok": {"t": "t-TEST"}}})
        rc, out, got = self.load(list(node))
        self.assertEqual(rc, 0, out)
        self.assertEqual(got, {"edge": {"hb": "hb-TEST", "j": "j-TEST"}, "tenants": None})  # no tenant's file, no platform assert
        rc, out, got = self.load(["nodes/x/heartbeat.sops.yaml", "nodes/y/heartbeat.sops.yaml"])
        self.assertNotEqual(rc, 0)
        self.assertIn("holds no nodes/y/heartbeat.sops.yaml", out)
        self.assertNotIn("hb-TEST", out)
        self.put({"home.sops.yaml": core["home.sops.yaml"]})  # the default still requires the platform's file
        rc, out, got = self.load()
        self.assertNotEqual(rc, 0)
        self.assertIn("holds no platform.sops.yaml", out)
        self.put({"platform.sops.yaml": core["platform.sops.yaml"]})  # and still takes it alone
        rc, out, got = self.load()
        self.assertEqual(rc, 0, out)
        self.assertEqual(got["edge"], core["platform.sops.yaml"])


if __name__ == "__main__":
    unittest.main()

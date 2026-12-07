#!/usr/bin/env python3
"""Fails when the roles read a key that the instance's committed edge.sops.yaml does not hold (the cause of deploy #11)."""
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
from child_env import isolate  # noqa: E402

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
                    "gatus_port: 8081\nauthelia_port: 9091\nlldap_ui_port: 17170\n"
                    "ratelimit: {login: {events: 5, window: 1m}, login_hourly: {events: 30, window: 1h}, mcp: {events: 120, window: 1m}}\n"
                    "authelia_public_hostname: auth.public.example.com\nheadscale_hostname: hs.example.com\n"
                    "status_private_hostname: status.private.example.com\nntfy_private_hostname: ntfy.private.example.com\n"
                    "lldap_ui_private_hostname: lldap.private.example.com\nedge_sites: []\nedge_monitors: []\nauthelia_oidc_clients: []\nsso_groups: []\n"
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

    def test_once_split_a_tenants_key_is_read_from_its_file_only(self):
        texts = {"a.yml": "{{ edge_secrets.hub_ca_crt }} {{ edge_secrets['ok_files_key'] }} {{ edge_secrets.core_key }}"}
        self.assertEqual(secret_keys.misplaced_reads(texts, self.OWNED, True), [
            "a.yml: edge_secrets.hub_ca_crt is in tenants/hub.sops.yaml; read tenant_secrets['hub'].ca_crt",
            "a.yml: edge_secrets.ok_files_key is in tenants/ok-files.sops.yaml; read tenant_secrets['ok-files'].key"])
        ok = {"a.yml": "{{ tenant_secrets.hub.ca_crt }} {{ tenant_secrets['ok-files'].key }} {{ edge_secrets.core_key }}"}
        self.assertEqual(secret_keys.misplaced_reads(ok, self.OWNED, True), [])

    def test_a_tenant_read_names_a_key_of_that_tenants_file(self):
        texts = {"a.yml": "{{ tenant_secrets.hub.key }} {{ tenant_secrets.other.ca_crt }}"}
        self.assertEqual(secret_keys.misplaced_reads(texts, self.OWNED, True), [
            "a.yml: tenant_secrets['hub'].key is no key of tenants/hub.sops.yaml",
            "a.yml: tenant_secrets['other'].ca_crt is no key of tenants/other.sops.yaml"])

    def test_before_the_split_every_key_is_read_from_edge_secrets(self):
        self.assertEqual(secret_keys.misplaced_reads({"a.yml": "{{ edge_secrets.hub_ca_crt }}"}, self.OWNED, False), [])
        self.assertEqual(secret_keys.misplaced_reads({"a.yml": "{{ tenant_secrets.hub.ca_crt }}"}, self.OWNED, False),
                         ["a.yml: tenant_secrets['hub'].ca_crt before the split; read edge_secrets"])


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
        held = secret_keys.file_keys()
        # A stored key under its old name satisfies the new one until the SOPS split renames it, and the old name is
        # read only as the new one's fallback.
        legacy = core_secret_keys.LEGACY_KEYS
        missing = {k for k in secret_keys.used_keys() - held if legacy.get(k) not in held and k not in {o for n, o in legacy.items() if n in held}}
        self.assertEqual(missing, set(),
                         f"the core SOPS files lack {sorted(missing)}: run Actions -> init-secrets with fill_missing "
                         "(generated credentials) or add the operator value by hand; see the README beside the instance's SOPS files")

    def test_the_instance_reads_each_key_from_the_file_that_holds_it(self):
        """The cause of the deploy that followed the split: sso_smtp read a tenant's keys from the platform's files."""
        self.assertEqual(secret_keys.instance_misplaced_reads(), [])

    def test_a_file_without_a_token_the_roles_read_is_reported(self):
        """The failure this check exists for: a file from before a key was added."""
        old = tree({"edge.sops.yaml": "".join(f"{k}: ENC[x]\n" for k in sorted(secret_keys.file_keys() - {"gatus_heartbeat_backup_token"})) + "sops: {}\n"})
        self.assertIn("gatus_heartbeat_backup_token", secret_keys.used_keys() - secret_keys.file_keys(old / "edge.sops.yaml"))


if __name__ == "__main__":
    unittest.main()

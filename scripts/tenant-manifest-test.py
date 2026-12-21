#!/usr/bin/env python3
"""Validates and builds the fixture tenants with scripts/tenant_model.py: schema, forbidden fields, names, subnets,
ports, references, and the env values render() writes; then the real registry's tenants and what each must keep."""
import copy
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import jinja2
import yaml
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
import instance  # noqa: E402
from child_env import child_env, isolate  # noqa: E402
import secret_keys  # noqa: E402
import tenant_model  # noqa: E402
import tenant_test_vars  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = tenant_test_vars.fixture_tree()  # the example instance's tenants beside ok-ldap, as one model root
PLATFORM = {
    "gatus_port": 8081, "authelia_port": 9091, "lldap_ui_port": 17170, "beszel_port": 8090,
    "public_zone": "public.example.com",
    "private_zone": "private.example.com",
    "authelia_public_hostname": "auth.public.example.com",
    # What else the model compares tenants with (tenant_model.CORE_INPUT_VARS), in the inventory's shape.
    "headscale_hostname": "hs.example.com", "status_private_hostname": "status.private.example.com",
    "ntfy_private_hostname": "ntfy.private.example.com", "lldap_ui_private_hostname": "lldap.private.example.com",
    "monitor_public_hostname": "monitor.public.example.com", "monitor_private_hostname": "monitor.private.example.com",
    "edge_sites": [{"name": "portal", "kind": "app", "hostname": "app.public.example.com", "zone": "public"}],
    "edge_monitors": [{"name": "proxmox-host", "group": "machines", "url": "tcp://pve.example.test:8006", "interval": "1m",
                       "client": "tailnet", "conditions": ["[CONNECTED] == true"]}],
    "authelia_oidc_clients": [{"id": "portal-web", "kind": "web", "group": "portal", "key": "authelia_client_secret_core_portal_web_pbkdf2"}],
    "db_workloads": [{"password_key": "db_role_portal_password"}],
    "sso_groups": ["sso_people", "portal"],
    "lldap_base_dn": "dc=example,dc=test", "authelia_ldap_bind_user": "authelia",
    "ratelimit": {"login": {"events": 5, "window": "1m"}, "login_hourly": {"events": 30, "window": "1h"},
                  "mcp": {"events": 120, "window": "1m"}, "general": {"events": 3000, "window": "1m"}},
}
VARS = {**PLATFORM, **tenant_test_vars.registry_vars(tenant_test_vars.FIXTURE_REGISTRY)}
_LDAP = tenant_test_vars.registry_vars(tenant_test_vars.LDAP_FIXTURE_REGISTRY)
# The fixtures plus the LDAP tenant ok-ldap and its directory link (scripts/tenant-fixtures/registry-ldap.yml).
LDAP_VARS = {**VARS, **_LDAP, **{k: VARS[k] + _LDAP[k] for k in ("edge_tenants", "edge_links")}}
M = None  # built in FixtureModel.setUpClass, so a build failure fails tests, not the import
PEM = "-----BEGIN X-----\nAAAA\n-----END X-----\n"
SECRETS = {
    "ok_admin_login": "owner.name", "ok_internal_api_token": "t" * 40, "authelia_client_secret_ok": "c" * 40,
    "ok_vapid_private_key": "v" * 43,
    "ok_files_app_key_a": "key-a", "ok_files_senders": {"a": {"senders": ["A <a@example.com>", "it's \\ me"]}},
    **{f"ok_files_smtp_tls_{n}_{k}": PEM for n in ("ca", "server") for k in ("crt", "key")},
}


def tenant(name):
    return next(t for t in M["tenants"] if t["name"] == name)


def route(t, name):
    return next(r for r in M["routes"] if r["tenant"] == t and r["name"] == name)


def build_with(tenant_name="ok", service_extra=None, manifest_edit=None, registry_edit=None, model=tenant_model.build, vars=None):
    """Builds (or runs `model`) from a temporary copy of the fixtures after editing one manifest and/or the registry."""
    d = Path(tempfile.mkdtemp())
    try:
        shutil.copytree(FIXTURES, d, dirs_exist_ok=True)
        path = instance.tenants_dir(d) / tenant_name / "manifest.yml"
        manifest = yaml.safe_load(path.read_text())
        if service_extra:
            next(iter(manifest["services"].values())).update(service_extra)
        if manifest_edit:
            manifest_edit(manifest)
        path.write_text(yaml.safe_dump(manifest))
        v = copy.deepcopy(VARS if vars is None else vars)
        if registry_edit:
            registry_edit(v)
        return model(v, d)
    finally:
        shutil.rmtree(d)


def render_with(name="ok", **overrides):
    return tenant_model.render(tenant(name), {**SECRETS, **overrides}, VARS)


class FixtureModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global M
        M = tenant_model.build(VARS, FIXTURES)


class Model(FixtureModel):
    def test_builds_the_fixture_model(self):
        m = tenant_model.build(VARS, FIXTURES)
        self.assertEqual([t["name"] for t in m["tenants"]], ["ok", "ok-mcp", "ok-files"])
        self.assertEqual(m["tenants"][0]["services"][0]["name"], "ok-api")
        self.assertEqual(m["tenants"][0]["ip_range"], "172.16.201.0/29")

    def test_ports_images_and_volumes(self):
        ui = tenant("ok")["services"][1]
        self.assertEqual(ui["ports"], [{"host_port": 9312, "container_port": 9212}])
        self.assertEqual(ui["image"], VARS["ok_ui_image"])
        self.assertEqual(ui["depends_on"], ["ok-api"])
        self.assertEqual(tenant("ok")["volumes"], [{"key": "data", "name": "edge_ok-data", "external": True}])
        self.assertEqual(tenant("ok-mcp")["volumes"], [{"key": "data", "name": "ok-mcp_data", "external": False}])
        self.assertEqual(M["backups"], [{"tenant": "ok", "volume": "edge_ok-data", "file": "ok.db", "uid": 10001},
                                        {"tenant": "ok-files", "volume": "ok-files_data", "file": "ok-files.db", "uid": 10001}])

    def test_zone_names_carry_the_tenant(self):  # EDGE-12
        self.assertEqual([z["zone"] for z in route("ok", "ui")["rate_limits"]], ["ok_login", "ok_login_hourly"])
        self.assertEqual(route("ok-mcp", "mcp")["rate_limits"], [{"zone": "ok-mcp_mcp", "like": "mcp", "methods": [], "paths": []}])

    def test_routes(self):
        r = route("ok-mcp", "mcp")
        self.assertEqual((r["hostname"], r["kind"], r["path"], r["body_limit"], r["flush"], r["staging_vm"]),
                         ("ok-mcp.public.example.com", "mcp", "/mcp", "1MB", True, "deny"))
        self.assertEqual(route("ok-mcp", "ingest")["staging_vm"], "allow")
        self.assertTrue(route("ok", "ui")["strip_sso_cookie"])
        self.assertEqual(M["private_names"], ["hooks.private.example.com", "files.private.example.com"])

    def test_probe_and_client_names(self):
        self.assertIn("ok-ui-public", {p["name"] for p in M["probes"]})
        self.assertEqual({c["id"] for c in M["oidc_clients"]}, {"ok", "ok-mcp-claude", "ok-mcp-claude-roles"})

    def test_probes(self):
        p = {x["name"]: x for x in M["probes"]}
        self.assertEqual(p["ok-ui-public"], {"name": "ok-ui-public", "group": "public", "kind": "http", "method": "GET",
                                             "url": "https://ok.public.example.com/healthz", "interval": "1m",
                                             "status": 200, "certificate_hours": 336})
        self.assertEqual((p["ok-mcp-portal-requires-auth"]["method"], p["ok-mcp-portal-requires-auth"]["status"]), ("POST", 401))
        self.assertEqual(p["ok-mcp-ingest-private"]["group"], "edge")
        self.assertEqual(p["ok-files-smtp"], {"name": "ok-files-smtp", "group": "edge", "kind": "starttls", "method": None,
                                              "url": "starttls://172.16.201.58:9203", "interval": "1m", "status": None,
                                              "certificate_hours": 720})

    def test_oidc_clients_groups_and_lifespans(self):
        c = {x["id"]: x for x in M["oidc_clients"]}
        self.assertEqual(c["ok"], {"id": "ok", "kind": "web", "group": "ok", "redirect_uri": "https://ok.public.example.com/auth/callback",
                                   "key": "authelia_client_secret_ok_pbkdf2", "groups": True})
        self.assertEqual(c["ok-mcp-claude"], {"id": "ok-mcp-claude", "kind": "mcp", "group": "ok-mcp",
                                              "audience": "https://ok-mcp.public.example.com/mcp", "groups": False,
                                              "scopes": ["ok-mcp", "offline_access"], "lifespan": "ok-mcp-claude"})
        self.assertEqual(c["ok-mcp-claude-roles"], {"id": "ok-mcp-claude-roles", "kind": "mcp", "group": "ok-mcp",
                                                    "audience": "https://ok-mcp.public.example.com/mcp", "groups": True,
                                                    "scopes": ["ok-mcp", "offline_access"]})
        self.assertEqual(M["sso_groups"], ["ok", "ok-mcp"])
        self.assertEqual(M["lifespans"], {"ok-mcp-claude": {"access_token": "5m", "refresh_token": "720h"}})

    def test_secret_key_defaults_and_overrides(self):
        self.assertEqual(tenant("ok")["secret_keys"]["internal_api_token"], "ok_internal_api_token")
        self.assertEqual(tenant("ok")["secret_keys"]["admin_username"], "ok_admin_login")
        self.assertEqual(tenant("ok-files")["secret_keys"]["smtp_tls.server_key"], "ok_files_smtp_tls_server_key")
        self.assertEqual(M["owner_secrets"], ["ok_admin_login", "ok_files_senders"])
        self.assertEqual(M["oidc_pairs"], ["authelia_client_secret_ok"])
        self.assertIn({"key": "ok_files_smtp_tls", "kind": "tls_set", "params": {"server_name": "smtp.ok-files.invalid"}},
                      M["generated_secrets"])
        self.assertIn({"key": "ok_internal_api_token", "kind": "token", "params": {"length": 48}}, M["generated_secrets"])
        keys = tenant_model.secret_keys(FIXTURES, VARS)
        for k in ("ok_internal_api_token", "ok_admin_login", "authelia_client_secret_ok", "authelia_client_secret_ok_pbkdf2",
                  "ok_files_smtp_tls_ca_key", "ok_files_senders"):
            self.assertIn(k, keys)
        self.assertNotIn("ok_admin_username", keys)

    def test_links(self):
        self.assertEqual(M["links"], [{"name": "core-smtp", "network": "edge_core-smtp", "subnet": "172.16.201.48/28",
                                       "ip_range": "172.16.201.48/29", "core_service": "authelia", "tenant": "ok-files",
                                       "service": "ok-files-api", "address": "172.16.201.58"}])
        api = tenant("ok-files")["services"][0]
        self.assertEqual(api["links"], [{"name": "core-smtp", "network": "edge_core-smtp", "address": "172.16.201.58"}])
        self.assertEqual(api["addresses"], {"default": "172.16.201.42", "smtp": "172.16.201.58"})
        self.assertEqual(api["gw_priority"], 1)
        self.assertIsNone(tenant("ok")["services"][0]["gw_priority"])

    def test_files_and_profile(self):
        api, admin = tenant("ok-files")["services"]
        self.assertEqual(api["files"][0], {"path": "/smtp-tls/server.crt", "source": "files/api/server.crt",
                                           "secret": "smtp_tls.server_crt", "uid": 10001, "mode": "0444"})
        self.assertEqual((admin["name"], admin["profile"], admin["ports"]), ("ok-files-admin", "admin", []))

    def test_a_volume_is_a_path_or_a_read_only_path(self):
        self.assertEqual(tenant("ok")["services"][0]["volumes"], [{"key": "data", "name": "edge_ok-data", "target": "/data", "read_only": False}])
        m = build_with(service_extra={"volumes": {"data": "/data", "legacy": {"path": "/legacy", "read_only": True}}})
        self.assertEqual(m["tenants"][0]["services"][0]["volumes"],
                         [{"key": "data", "name": "edge_ok-data", "target": "/data", "read_only": False},
                          {"key": "legacy", "name": "ok_legacy", "target": "/legacy", "read_only": True}])
        for bad in ({"path": "/legacy", "read_only": False}, {"path": "/legacy"}, {"path": "/legacy", "read_only": True, "x": 1},
                    {"path": "legacy", "read_only": True}):
            with self.subTest(bad), self.assertRaises(tenant_model.TenantError):
                build_with(service_extra={"volumes": {"data": "/data", "legacy": bad}})

    def test_an_import_mounts_an_adopted_read_only_legacy_volume_at_its_path_beside_another_data_volume(self):
        good = {"env": {"IMPORT_FROM": "/legacy"}, "volumes": {"data": "/data", "legacy": {"path": "/legacy", "read_only": True}}}
        adopt = lambda data="edge_ok-data-2", legacy="edge_ok-data": lambda v: v["edge_tenants"][0].update(  # noqa: E731
            {"adopt_volumes": {"data": data, "legacy": legacy}})
        m = build_with(service_extra=good, registry_edit=adopt())
        self.assertEqual([v["name"] for v in m["tenants"][0]["volumes"]], ["edge_ok-data-2", "edge_ok-data"])
        only_data = lambda v: v["edge_tenants"][0].update({"adopt_volumes": {"data": "edge_ok-data"}})  # noqa: E731
        refusals = (
            ({"env": {"IMPORT_FROM": "/legacy"}}, only_data, "IMPORT_FROM /legacy needs a read-only volume legacy mounted at /legacy"),
            ({**good, "volumes": {"data": "/data", "legacy": "/legacy"}}, adopt(), "needs a read-only volume legacy"),
            ({**good, "env": {"IMPORT_FROM": "/old"}}, adopt(), "IMPORT_FROM /old needs a read-only volume legacy mounted at /old"),
            (good, only_data, "IMPORT_FROM needs adopt_volumes.legacy"),
            (good, adopt(data="edge_ok-data"), "IMPORT_FROM needs data and legacy to be different volumes; both are edge_ok-data"),
        )
        for extra, registry_edit, message in refusals:
            with self.subTest(message), self.assertRaisesRegex(tenant_model.TenantError, f"^ok: service api: .*{re.escape(message)}"):
                build_with(service_extra=extra, registry_edit=registry_edit)

    def test_the_migrations_one_time_keys_are_refused(self):
        for key, value in (("retire_networks", ["edge_ok"]), ("retire_paths", ["ok"])):
            with self.subTest(key), self.assertRaisesRegex(tenant_model.TenantError, f"^registry: edge_tenants\\.0: .*'{key}' was unexpected"):
                build_with(registry_edit=lambda v, key=key, value=value: v["edge_tenants"][0].update({key: value}))
        self.assertNotIn("retire_forbidden", list(M))

    def test_the_tenant_name_pattern_is_the_schemas(self):  # the retire tasks check departed directory names with it
        schema = json.loads((ROOT / "schemas/tenant-registry.schema.json").read_text())["$defs"]["tenant_name"]["pattern"]
        self.assertEqual(tenant_model.TENANT_NAME_PATTERN, schema)
        self.assertEqual(M["tenant_name_pattern"], tenant_model.python_pattern(schema))
        for name, ok in (("ok", True), ("ok-mcp", True), ("ok\n", False), ("OK", False), ("ok.bak", False), ("ok-", False)):
            with self.subTest(repr(name)):  # Ansible's `match` test is re.match
                self.assertEqual(re.match(M["tenant_name_pattern"], name) is not None, ok)

    def test_the_tenant_name_is_the_same_in_both_schemas(self):  # each schema stands alone; this keeps them equal
        manifest = json.loads((ROOT / "schemas/tenant-manifest.schema.json").read_text())
        registry = json.loads((ROOT / "schemas/tenant-registry.schema.json").read_text())
        self.assertEqual(manifest["properties"]["name"], {"$ref": "#/$defs/tenant_name"})
        self.assertEqual(manifest["$defs"]["tenant_name"], registry["$defs"]["tenant_name"])
        self.assertEqual({k: manifest["$defs"]["tenant_name"][k] for k in ("pattern", "maxLength")},
                         {"pattern": tenant_model.TENANT_NAME_PATTERN, "maxLength": 32})

    def test_the_manifest_schema_stands_alone(self):  # tenant repositories vendor this one file
        schema = json.loads((ROOT / "schemas/tenant-manifest.schema.json").read_text())
        validator = Draft202012Validator(schema)  # stock validator, no registry of other schemas
        for path in sorted(instance.tenants_dir().glob("*/manifest.yml")) + sorted(instance.tenants_dir(FIXTURES).glob("*/manifest.yml")):
            with self.subTest(str(path)):
                self.assertEqual([e.message for e in validator.iter_errors(yaml.safe_load(path.read_text()))], [])

    def test_python_pattern_ends_at_the_string_end_as_ecma_262_does(self):
        for pattern, text, ok in (("^a$", "a", True), ("^a$", "a\n", False), ("^a\\$$", "a$", True), ("^[$]a$", "$a", True),
                                  ("^[a$]+$", "a$a", True), ("^[a$]+$", "a$a\n", False), ("a", "xa\n", True),
                                  # ECMA-262: `[]` matches nothing and `[^]` any one character, a line break included
                                  ("[]", "", False), ("^a[]$", "a", False), ("[]a]", "a]", False),
                                  ("^[^]$", "\n", True), ("^[^]$", "", False), ("^[^]a]$", "xa]", True), ("^[^]a]$", "x", False)):
            with self.subTest((pattern, text)):
                self.assertEqual(re.search(tenant_model.python_pattern(pattern), text) is not None, ok)


def without_roles_or_groups(m):
    m.pop("roles", None)
    for c in m.get("oidc", []):
        c.pop("groups", None)


class RoleGroups(FixtureModel):
    """`roles` becomes one directory group per role, `<tenant>-<role>`; `oidc[].groups` asks for the `groups` claim."""

    def test_each_role_is_a_directory_group_of_its_tenant(self):
        self.assertEqual(M["role_groups"], [{"name": "ok-admin", "tenant": "ok", "role": "admin"},
                                            {"name": "ok-member", "tenant": "ok", "role": "member"},
                                            {"name": "ok-mcp-reader", "tenant": "ok-mcp", "role": "reader"}])
        self.assertEqual(M["sso_groups"], ["ok", "ok-mcp"])  # role groups are no access group: no authorization policy

    def test_without_roles_or_groups_there_is_no_role_group_and_no_client_asks(self):
        m = tenant_test_vars.with_edited_fixtures(VARS, {"ok": without_roles_or_groups, "ok-mcp": without_roles_or_groups})
        self.assertEqual(m["edge_tenant_model"]["role_groups"], [])
        self.assertEqual({c["id"]: c["groups"] for c in m["edge_tenant_model"]["oidc_clients"]},
                         {"ok": False, "ok-mcp-claude": False, "ok-mcp-claude-roles": False})

    def test_the_role_pattern_is_the_tenant_names_and_every_group_fits_lldap(self):
        schema = json.loads((ROOT / "schemas/tenant-manifest.schema.json").read_text())
        self.assertEqual(schema["properties"]["roles"], {"type": "array", "uniqueItems": True, "items": {"$ref": "#/$defs/role"}})
        self.assertEqual(schema["$defs"]["role"], schema["$defs"]["tenant_name"])  # [a-z0-9-]: no DN escaping, no lldap_* clash
        longest = schema["$defs"]["tenant_name"]["maxLength"] + 1 + schema["$defs"]["role"]["maxLength"]
        self.assertEqual(tenant_model.LLDAP_GROUP_NAME_MAX, 255)  # lldap v0.6.3: groups.display_name is a string_len(255)
        self.assertLessEqual(longest, tenant_model.LLDAP_GROUP_NAME_MAX)

    def test_a_role_group_longer_than_lldap_accepts_is_refused_by_tenant(self):
        saved = tenant_model.LLDAP_GROUP_NAME_MAX
        tenant_model.LLDAP_GROUP_NAME_MAX = len("ok-admin")
        try:
            with self.assertRaisesRegex(tenant_model.TenantError, r"^ok: role member: group ok-member is longer than lldap's 8"):
                build_with()
        finally:
            tenant_model.LLDAP_GROUP_NAME_MAX = saved

    def test_a_role_outside_the_pattern_is_refused_by_tenant_and_field(self):
        for roles, field in ((["Admin"], "roles.0"), (["admin", "a_b"], "roles.1"), (["admin-"], "roles.0"), (["admin\n"], "roles.0"),
                             (["a" * 33], "roles.0"), ([""], "roles.0"), (["admin", "admin"], "roles"), ("admin", "roles")):
            with self.subTest(roles), self.assertRaisesRegex(tenant_model.TenantError, rf"^ok: {re.escape(field)}: "):
                build_with(manifest_edit=lambda m: m.update(roles=roles))

    def test_groups_is_a_boolean_on_either_client(self):
        for name, i in (("ok", 0), ("ok-mcp", 1)):
            with self.subTest(name), self.assertRaisesRegex(tenant_model.TenantError, rf"^{name}: oidc\.{i}"):
                build_with(name, manifest_edit=lambda m: m["oidc"][i].update(groups="yes"))

    def test_an_mcp_client_asks_for_groups_only_through_groups(self):
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-mcp: oidc\.0"):
            build_with("ok-mcp", manifest_edit=lambda m: m["oidc"][0]["scopes"].append("groups"))

    def test_a_group_two_sources_would_produce_is_refused_naming_both(self):
        def ok_roles(*roles):
            return lambda m: m.update(roles=list(roles))
        cases = (  # (manifest edit of ok, registry edit, message)
            (ok_roles("mcp"), None, r"^ok-mcp: group ok-mcp is the access group of tenant ok-mcp and role mcp of tenant ok"),
            (ok_roles("mcp-reader"), None, r"^ok-mcp: group ok-mcp-reader is role reader of tenant ok-mcp and role mcp-reader of tenant ok"),
            (None, lambda v: v.update(sso_groups=["sso_people", "ok-member"]),
             r"^ok: group ok-member is role member of tenant ok and core group ok-member \(sso_groups\)"),
            (None, lambda v: v.update(sso_groups=["sso_people", "OK-Admin"]),
             r"^ok: group ok-admin is role admin of tenant ok and core group OK-Admin \(sso_groups\)"),  # lldap: case-insensitive
            (None, lambda v: v.update(sso_groups=["sso_people", "ok-mcp"]),
             r"^ok-mcp: group ok-mcp is the access group of tenant ok-mcp and core group ok-mcp \(sso_groups\)"))
        for edit, registry, message in cases:
            with self.subTest(message), self.assertRaisesRegex(tenant_model.TenantError, message):
                build_with(manifest_edit=edit, registry_edit=registry)


class Refusals(unittest.TestCase):
    def test_a_trailing_newline_never_satisfies_a_pattern(self):
        """The schemas' patterns are ECMA-262, where `$` is the string's end; Python's `$` also matches before a final LF."""
        def registry_name(v):
            v["edge_tenants"][0]["name"] = "ok\n"
        cases = [("registry name", {"registry_edit": registry_name}, r"^registry: .*does not match"),
                 ("manifest service key", {"manifest_edit": lambda m: m["services"].update({"api\n": m["services"].pop("api")})},
                  r"does not match"),
                 ("route label", {"registry_edit": lambda v: v["edge_tenants"][0]["routes"]["ui"].update(label="ok\n")},
                  r"^registry: .*does not match"),
                 ("setting pattern", {"manifest_edit": lambda m: m["settings"].update(mode={"type": "string", "pattern": "^[a-z]+$"}),
                                      "registry_edit": lambda v: v["edge_tenants"][0]["settings"].update(mode="oidc\n")},
                  r"^ok: setting mode does not match its pattern")]
        for label, edits, message in cases:
            with self.subTest(label), self.assertRaisesRegex(tenant_model.TenantError, message):
                build_with(**edits)

    def test_a_pattern_python_cannot_check_is_refused_by_tenant_and_field(self):
        def setting(m):
            m["settings"]["mode"] = {"type": "string", "pattern": "^(?<n>a)$"}
        def secret(m):
            m["secrets"]["admin_username"]["pattern"] = "^(?<n>a)$"
        def schema(m):
            m["settings"]["config"]["schema"]["properties"]["apps"]["items"] = {"type": "string", "pattern": "^(?<n>a)$"}
        def overflow(m):
            m["settings"]["mode"] = {"type": "string", "pattern": "a{99999999999}"}  # OverflowError, not re.error
        cases = (("ok", setting, r"^ok: settings\.mode\.pattern: "), ("ok", secret, r"^ok: secrets\.admin_username\.pattern: "),
                 ("ok-files", schema, r"^ok-files: settings\.config\.schema\.properties\.apps\.items\.pattern: "),
                 ("ok", overflow, r"^ok: settings\.mode\.pattern: "))
        for name, edit, message in cases:
            with self.subTest(message), self.assertRaisesRegex(tenant_model.TenantError, message):
                build_with(name, manifest_edit=edit)

    def test_a_declared_schema_jsonschema_cannot_use_is_refused_by_tenant_and_field(self):
        """Checked against the 2020-12 meta-schema at load: validating with one would raise, not report."""
        def array_items(m):
            m["settings"]["config"]["schema"]["properties"]["apps"]["items"] = [{"type": "object"}]
        def secret_items(m):
            m["secrets"]["senders"]["schema"]["additionalProperties"]["properties"]["senders"]["items"] = [{"type": "string"}]
        def unknown_type(m):
            m["settings"]["config"]["schema"]["properties"]["apps"]["type"] = "list"
        cases = ((array_items, r"^ok-files: settings\.config\.schema\.properties\.apps\.items: .* is not of type 'object', 'boolean'"),
                 (secret_items, r"^ok-files: secrets\.senders\.schema\.additionalProperties\.properties\.senders\.items: "),
                 (unknown_type, r"^ok-files: settings\.config\.schema\.properties\.apps\.type: "))
        for edit, message in cases:
            with self.subTest(edit.__name__), self.assertRaisesRegex(tenant_model.TenantError, message):
                build_with("ok-files", manifest_edit=edit)

    def test_a_declared_schema_ref_that_does_not_resolve_is_refused_by_tenant_and_field(self):
        def dangling(m):
            m["settings"]["config"]["schema"]["properties"]["apps"] = {"$ref": "#/$defs/nope"}
        def nested_secret(m):
            m["secrets"]["senders"]["schema"]["additionalProperties"]["properties"]["senders"] = {"allOf": [{"$ref": "#/$defs/x"}]}
        def external(m):
            m["settings"]["config"]["schema"]["properties"]["apps"] = {"$ref": "https://example.com/apps.json"}
        def meta_schema(m):  # jsonschema would resolve it from its bundled copies; a declared schema stands alone
            m["settings"]["config"]["schema"]["properties"]["apps"] = {"$ref": "https://json-schema.org/draft/2020-12/schema"}
        cases = ((dangling, r"^ok-files: settings\.config\.schema: \$ref '#/\$defs/nope' does not resolve"),
                 (nested_secret, r"^ok-files: secrets\.senders\.schema: \$ref '#/\$defs/x' does not resolve"),
                 (external, r"^ok-files: settings\.config\.schema: \$ref 'https://example\.com/apps\.json' does not resolve"),
                 (meta_schema, r"^ok-files: settings\.config\.schema: \$ref 'https://json-schema\.org/draft/2020-12/schema' does not "
                               r"resolve within the schema \(a declared schema may reference only itself\)"))
        for edit, message in cases:
            with self.subTest(edit.__name__), self.assertRaisesRegex(tenant_model.TenantError, message):
                build_with("ok-files", manifest_edit=edit)

    def test_a_declared_schema_ref_that_resolves_is_used(self):
        def local(m):
            m["settings"]["config"]["schema"]["$defs"] = {"apps": {"type": "array", "minItems": 2}}
            m["settings"]["config"]["schema"]["properties"]["apps"] = {"$ref": "#/$defs/apps"}
        ok_files = next(t for t in build_with("ok-files", manifest_edit=local)["tenants"] if t["name"] == "ok-files")
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-files: setting config does not match its schema at apps \(minItems\)"):
            tenant_model.render(ok_files, SECRETS, VARS)

    def test_a_setting_that_fails_its_schema_is_a_named_problem_before_render(self):
        """secret_problems (the pre-flight and "Secrets are usable") names the tenant's setting, path and rule, never a
        value: an object setting may hold a secret's."""
        def local(m):
            m["settings"]["config"]["schema"]["$defs"] = {"apps": {"type": "array", "minItems": 2}}
            m["settings"]["config"]["schema"]["properties"]["apps"] = {"$ref": "#/$defs/apps"}

        def key_pattern(m):
            m["settings"]["config"]["schema"]["properties"]["apps"]["items"] = {
                "type": "object", "properties": {"key": {"type": "string", "pattern": "^x$"}}}
        for edit, problem in ((local, "setting config does not match its schema at apps (minItems)"),
                              (key_pattern, "setting config does not match its schema at apps.0.key (pattern)")):
            with self.subTest(problem):
                ok_files = next(t for t in build_with("ok-files", manifest_edit=edit)["tenants"] if t["name"] == "ok-files")
                self.assertEqual(tenant_model.secret_problems(ok_files, SECRETS, VARS), [problem])
                self.assertNotIn(SECRETS["ok_files_app_key_a"], problem)

    def test_a_pattern_is_bounded_and_has_no_repeated_group_that_repeats(self):
        """Python's re backtracks: a repeated group holding a repeat or an alternation grows exponentially with the
        value, so such a pattern is refused, as is one longer than the cap."""
        def setting(p):
            return lambda m: m["settings"].update(mode={"type": "string", "pattern": p})

        def secret(p):
            return lambda m: m["secrets"]["admin_username"].update(pattern=p)

        def declared(p):
            return lambda m: m["settings"]["config"]["schema"]["properties"]["apps"].update(items={"type": "string", "pattern": p})
        nested = ("^(a+)+$", "(a|aa)*b", "^(a*)*$", "^(\\w+\\s?)+$", "(a{2,})+", "(?:a+){2,}", "((ab)*c)+", "(a|b){2,5}x", "([a-z]+-?)*$",
                  # a repeated group of optional or variably counted atoms (re-review, measured at 16 s to past 120 s)
                  "^(aa?)+$", "^(a?a?)+$", "^([A-Za-z0-9_]?[A-Za-z0-9_]?)+$", "^(a{0,3})+$", "^(a{1,2}b)*$", "^((a)?b?)+$")
        for p in nested:
            for name, edit, where in (("ok", setting, "settings.mode"), ("ok", secret, "secrets.admin_username"),
                                      ("ok-files", declared, "settings.config.schema.properties.apps.items")):
                with self.subTest(p=p, where=where), self.assertRaisesRegex(
                        tenant_model.TenantError, rf"^{name}: {re.escape(where)}\.pattern: .*a repeated group holds an alternation or a variably counted atom"):
                    build_with(name, manifest_edit=edit(p))
        for p in ("^(ab)+$", "^a+(b|c)$", "^(a|b)?$", "^(a+)?$", "^(a+){1}$", "^[(]a+[)]+$", "^\\(a+\\)+$", "^(a)(b+)$",
                  "^([^<>@\\s]+@[^<>@\\s]+|[^\\r\\n]*<[^<>@\\s]+@[^<>@\\s]+>)$", "^[A-Za-z0-9_-]{43}$",
                  "^(?:ab)+$", "^(?=a)(ab)+$", "^(a{2})+$", "^(ab)?c?$"):
            with self.subTest(accepted=p):
                build_with(manifest_edit=secret(p))  # an owner secret's pattern: no value is needed to build
        with self.assertRaisesRegex(tenant_model.TenantError, rf"^ok: settings\.mode\.pattern: .*longer than {tenant_model.MAX_PATTERN_LENGTH}"):
            build_with(manifest_edit=setting("a" * (tenant_model.MAX_PATTERN_LENGTH + 1)))
        build_with(manifest_edit=secret("a" * tenant_model.MAX_PATTERN_LENGTH))

    def test_a_value_longer_than_the_cap_is_not_run_against_a_pattern(self):
        cap = tenant_model.MAX_CHECKED_LENGTH
        self.assertEqual(tenant_model.secret_problems(tenant("ok"), {**SECRETS, "ok_admin_login": "a" * (cap + 1)}, VARS),
                         [f"secret ok_admin_login is longer than {cap} characters, the most a pattern is checked against"])
        self.assertEqual(tenant_model.secret_problems(tenant("ok"), {**SECRETS, "ok_admin_login": "a" * 32}, VARS), [])

        def mode(m):
            m["settings"]["mode"] = {"type": "string", "pattern": "^a+$"}
        with self.assertRaisesRegex(tenant_model.TenantError, rf"^ok: setting mode is longer than {cap} characters"):
            build_with(manifest_edit=mode, registry_edit=lambda v: v["edge_tenants"][0]["settings"].update(mode="a" * (cap + 1)))

        def key_pattern(m):
            m["settings"]["config"]["schema"]["properties"]["apps"]["items"] = {
                "type": "object", "properties": {"key": {"type": "string", "pattern": "^.+$"}}}
        ok_files = next(t for t in build_with("ok-files", manifest_edit=key_pattern)["tenants"] if t["name"] == "ok-files")
        self.assertEqual(tenant_model.secret_problems(ok_files, {**SECRETS, "ok_files_app_key_a": "k" * (cap + 1)}, VARS),
                         ["setting config does not match its schema at apps.0.key (pattern)"])
        self.assertEqual(tenant_model.secret_problems(ok_files, SECRETS, VARS), [])

    def test_a_class_opening_with_a_bracket_is_checked_not_a_traceback(self):
        def edit(m):
            m["settings"]["mode"] = {"type": "string", "pattern": "^[^]a]$"}
        m = build_with(manifest_edit=edit, registry_edit=lambda v: v["edge_tenants"][0]["settings"].update(mode="xa]"))
        self.assertEqual(next(t for t in m["tenants"] if t["name"] == "ok")["settings"]["mode"], "xa]")
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok: setting mode does not match its pattern"):
            build_with(manifest_edit=edit, registry_edit=lambda v: v["edge_tenants"][0]["settings"].update(mode="x"))

    def test_pattern_properties_in_a_declared_schema_is_refused(self):
        """jsonschema matches patternProperties with Python's `$`; the manifest schema refuses the keyword at any depth."""
        def secret(m):
            m["secrets"]["senders"]["schema"]["patternProperties"] = {"^[a-z]+$": {"type": "object"}}
        def nested(m):
            m["settings"]["config"]["schema"]["properties"]["apps"]["items"] = {"type": "object", "patternProperties": {"^a$": {}}}
        def in_all_of(m):
            m["settings"]["config"]["schema"]["allOf"] = [{"patternProperties": {"^a$": {}}}]
        def in_defs(m):
            m["settings"]["config"]["schema"]["$defs"] = {"x": {"patternProperties": {"^a$": {}}}}
        for edit in (secret, nested, in_all_of, in_defs):
            with self.subTest(edit.__name__), self.assertRaisesRegex(tenant_model.TenantError, r"^ok-files: (secrets|settings)\."):
                build_with("ok-files", manifest_edit=edit)

    def test_the_word_patternproperties_outside_a_keyword_position_is_accepted(self):
        def as_property(m):
            m["settings"]["config"]["schema"]["properties"]["patternProperties"] = {"type": "string"}
        def as_data(m):
            m["settings"]["config"]["schema"]["properties"]["apps"].update(
                const=[{"patternProperties": 1}], default=[{"patternProperties": 1}], enum=[[{"patternProperties": 1}]])
        for edit in (as_property, as_data):
            with self.subTest(edit.__name__):
                build_with("ok-files", manifest_edit=edit)

    def test_forbidden_fields_are_refused(self):
        for field, value in (("ports", ["9999:9999"]), ("privileged", True), ("cap_add", ["NET_ADMIN"]), ("network_mode", "host"),
                             ("devices", ["/dev/sda"]), ("pid", "host"), ("ipc", "host")):
            with self.subTest(field), self.assertRaisesRegex(tenant_model.TenantError, field):
                build_with(service_extra={field: value})
        with self.assertRaisesRegex(tenant_model.TenantError, "user"):
            build_with(service_extra={"user": "0:0"})

    def test_overlapping_subnets_and_duplicate_ports_are_refused(self):
        def overlap(v):
            v["edge_tenants"][1]["subnet"] = "172.16.201.0/28"
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-mcp: .*overlaps.* ok\b"):
            build_with(registry_edit=overlap)

        def link_overlap(v):
            v["edge_links"][0]["subnet"] = "172.16.201.32/28"
            v["edge_links"][0]["address"] = "172.16.201.42"
        with self.assertRaisesRegex(tenant_model.TenantError, "core-smtp.*overlaps.*ok-files"):
            build_with(registry_edit=link_overlap)

        def port(v):
            v["edge_tenants"][2]["routes"]["enqueue"]["host_port"] = 9312
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-files: host port 9312 .* ok\b"):
            build_with(registry_edit=port)

    def test_a_host_port_the_core_binds_is_refused(self):
        for port, owner in ((8080, "headscale"), (9090, "headscale"), (2586, "ntfy"), (2019, "caddy"), (8081, "gatus_port"),
                            (9091, "authelia_port"), (17170, "lldap_ui_port"), (8090, "beszel_port")):
            def edit(v, port=port):
                v["edge_tenants"][2]["routes"]["enqueue"]["host_port"] = port
            with self.subTest(port), self.assertRaisesRegex(tenant_model.TenantError,
                                                            rf"^ok-files: host port {port} is bound by the core \({owner}"):
                build_with(registry_edit=edit)
        with self.assertRaisesRegex(tenant_model.TenantError, r"^registry: .*lldap_ui_port"):
            build_with(registry_edit=lambda v: v.pop("lldap_ui_port"))

    def test_the_core_port_list_covers_what_the_core_compose_file_publishes(self):
        text = (ROOT / "roles/stack/templates/compose.yml.j2").read_text()
        literals = {int(p) for p in re.findall(r'"127\.0\.0\.1:(\d+):', text)}
        self.assertEqual(literals, {8080, 9090, 2586})
        self.assertLessEqual(literals | {2019}, set(tenant_model.CORE_HOST_PORTS))
        by_var = set(re.findall(r'"127\.0\.0\.1:\{\{ (\w+) \}\}:', text))
        self.assertLessEqual(by_var, set(tenant_model.CORE_PORT_VARS))
        self.assertNotIn("app_ui_port", tenant_model.CORE_PORT_VARS)  # upstreams on other machines
        self.assertNotIn("app_agent_port", tenant_model.CORE_PORT_VARS)

    def test_only_a_core_service_that_can_join_a_link_is_bound(self):
        def other(v):
            v["edge_links"][0]["core_service"] = "ntfy"
        with self.assertRaisesRegex(tenant_model.TenantError, r"^link core-smtp: core service ntfy cannot join a link \(only authelia, lldap\)"):
            build_with(registry_edit=other)

    def test_subnet_outside_the_range_is_refused(self):
        def outside(v):
            v["edge_tenants"][0]["subnet"] = "172.17.0.0/28"
        with self.assertRaisesRegex(tenant_model.TenantError, r"172\.16\.200\.0/22"):
            build_with(registry_edit=outside)

        def wide(v):
            v["edge_tenants"][0]["subnet"] = "172.16.201.0/27"
        with self.assertRaisesRegex(tenant_model.TenantError, "/28"):
            build_with(registry_edit=wide)

    def test_unknown_and_foreign_references_are_refused(self):
        for ref in ("${secret.nope}", "${route.nope.origin}", "${tenant.other.secret}", "${route.mcp.origin}",
                    "${service.nope.host}", "${oidc.claude.id}", "${setting.nope}"):
            def edit(m, ref=ref):
                m["services"]["api"]["env"]["X"] = f"pre-{ref}"
            with self.subTest(ref), self.assertRaisesRegex(tenant_model.TenantError, r"^ok: .*" + ref.replace("$", r"\$").replace(".", r"\.")):
                build_with(manifest_edit=edit)

    def test_fixed_address_must_be_in_the_upper_half(self):
        def low(m):
            m["services"]["api"]["addresses"]["default"] = "172.16.201.34"
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-files: .*172\.16\.201\.34.*upper half"):
            build_with("ok-files", manifest_edit=low)

        def link_low(v):
            v["edge_links"][0]["address"] = "172.16.201.50"
        with self.assertRaisesRegex(tenant_model.TenantError, r"172\.16\.201\.50.*upper half"):
            build_with(registry_edit=link_low)

    def test_rate_limit_zones_are_unique_across_the_model(self):  # EDGE-12
        def second_route(m):
            m["routes"]["api"] = {"service": "api", "port": 9210, "rate_limits": [{"name": "login"}]}
            m["routes"]["ui"]["rate_limits"].append({"name": "login"})

        def registry(v):
            v["edge_tenants"][0]["routes"]["api"] = {"zone": "public", "label": "ok-api", "host_port": 9313}
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok: .*zone ok_login .* ok\b"):
            build_with(manifest_edit=lambda m: m["routes"]["ui"]["rate_limits"].append({"name": "login"}))
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok: .*zone ok_login .* ok\b"):
            build_with(manifest_edit=second_route, registry_edit=registry)

    def test_the_general_zone_is_per_tenant_or_per_route(self):  # EDGE-12
        self.assertEqual({(r["tenant"], r["name"]): r["general_zone"] for r in M["routes"]},
                         {("ok", "ui"): "ok_general", ("ok-mcp", "mcp"): None, ("ok-mcp", "ingest"): None, ("ok-files", "enqueue"): None})

        def api(m):
            m["routes"]["api"] = {"service": "api", "port": 9210}

        def registry(v):
            v["edge_tenants"][0]["routes"]["api"] = {"zone": "public", "label": "ok-api", "host_port": 9313}
        m = build_with(manifest_edit=api, registry_edit=registry)
        self.assertEqual({r["name"]: r["general_zone"] for r in m["routes"] if r["tenant"] == "ok"},
                         {"ui": "ok_ui_general", "api": "ok_api_general"})
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok: .*zone ok_general .* ok\b"):
            build_with(manifest_edit=lambda m: m["routes"]["ui"]["rate_limits"].append({"name": "general"}))

    def test_a_dot_or_dot_dot_component_is_refused_in_a_file_path_or_backup_file(self):
        """files/<service>/.. would mount the tenant's whole files directory; a backup of `..` names a directory."""
        for path in ("/etc/..", "/..", "/a/../b", "/.", "/a/./b"):
            with self.subTest(path), self.assertRaisesRegex(tenant_model.TenantError,
                                                            rf"^ok-files: service api: file {re.escape(path)} has a \. or \.\. component$"):
                build_with("ok-files", manifest_edit=set_path(("services", "api", "files", 0, "path"), path))
        for name in (".", ".."):
            with self.subTest(name), self.assertRaisesRegex(tenant_model.TenantError,
                                                            rf"^ok: backup: sqlite file {re.escape(name)} is not a file name$"):
                build_with(manifest_edit=set_path(("backup", 0, "sqlite"), name))
        m = build_with("ok-files", manifest_edit=set_path(("services", "api", "files", 0, "path"), "/a/..b/.c"))
        api = next(s for t in m["tenants"] if t["name"] == "ok-files" for s in t["services"] if s["key"] == "api")
        self.assertEqual(api["files"][0]["source"], "files/api/.c")  # a dot inside a name is a name

    def test_one_tenant_backs_up_a_file_name_once(self):
        def twice(m):
            m["backup"].append({"volume": "data", "sqlite": "ok.db", "uid": 10001})
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok: backup: sqlite file ok\.db is listed twice"):
            build_with(manifest_edit=twice)
        m = build_with(manifest_edit=lambda m: m["backup"].append({"volume": "data", "sqlite": "other.db", "uid": 10002}))
        self.assertEqual([b["file"] for b in m["backups"] if b["tenant"] == "ok"], ["ok.db", "other.db"])

    def test_a_sops_key_has_one_owner(self):
        def clash(m):
            m["secrets"]["files_senders"] = {"source": "owner"}
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-files: SOPS key ok_files_senders is already claimed by ok\b"):
            build_with(manifest_edit=clash)
        for key in ("ok_files_app_key_a", "ok_files_smtp_tls_ca_key", "authelia_client_secret_ok_pbkdf2", "ok_internal_api_token"):
            with self.subTest(key), self.assertRaisesRegex(tenant_model.TenantError, f"SOPS key {key} .*claimed by ok\\b"):
                build_with(registry_edit=lambda v, key=key: v["edge_tenants"][0]["secret_keys"].update(admin_username=key))

    def test_fixed_addresses_are_usable_and_unique(self):
        def broadcast(m):
            m["services"]["api"]["addresses"]["default"] = "172.16.201.47"
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-files: .*172\.16\.201\.47 is the broadcast address"):
            build_with("ok-files", manifest_edit=broadcast)

        def link_broadcast(v):
            v["edge_links"][0]["address"] = "172.16.201.63"
        with self.assertRaisesRegex(tenant_model.TenantError, r"^link core-smtp: .*172\.16\.201\.63 is the broadcast address"):
            build_with(registry_edit=link_broadcast)

        def twin(m):
            m["services"]["worker"] = {"image": "api", "mem_limit": "32m", "addresses": {"default": "172.16.201.42"}}
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-files: .*172\.16\.201\.42 .*api.*worker"):
            build_with("ok-files", manifest_edit=twin)

    def test_provides_cannot_be_named_default(self):
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok-files: provides"):
            build_with("ok-files", manifest_edit=lambda m: m["provides"].update(default={"service": "api", "port": 1}))

    def test_unpinned_or_foreign_image_is_refused(self):
        for value in ("ghcr.io/example/ok-api:latest", "ghcr.io/example/other@sha256:" + "1" * 64):
            with self.subTest(value), self.assertRaisesRegex(tenant_model.TenantError, "^ok: image api"):
                build_with(registry_edit=lambda v, value=value: v.update(ok_api_image=value))

    def test_registry_and_manifest_must_agree(self):
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok: .*name"):
            build_with(manifest_edit=lambda m: m.update(name="other"))
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok: .*route ui"):
            build_with(registry_edit=lambda v: v["edge_tenants"][0].update(routes={}))
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok: .*ratelimit"):
            build_with(manifest_edit=lambda m: m["routes"]["ui"]["rate_limits"].append({"name": "nope"}))


def rename_ok_files(to):
    """Registry and manifest edits that rename tenant ok-files (and its link's tenant) to `to`."""
    def registry(v):
        v["edge_tenants"][2]["name"] = to
        v["edge_links"][0]["tenant"] = to
    return registry, lambda m: m.update(name=to)


class DerivedNames(unittest.TestCase):
    """Names built as <tenant><separator><inner> meet across tenants; each is compared as it is finally used."""

    def refused(self, message, manifests=None, registry=None):
        with self.assertRaisesRegex(tenant_model.TenantError, message):
            tenant_test_vars.with_edited_fixtures(VARS, manifests, registry)

    def test_an_oidc_client_id_has_one_source(self):
        def ok(m):
            m["oidc"].append({"client": "mcp", "name": "mcp-claude", "route": "ui", "scopes": ["x"]})
        self.refused(r"^ok-mcp: OIDC client id ok-mcp-claude is client claude of tenant ok-mcp and client mcp-claude of tenant ok$", {"ok": ok})
        reg, files = rename_ok_files("ok-mcp-claude-roles")
        self.refused(r"^ok-mcp-claude-roles: OIDC client id ok-mcp-claude-roles is the web client of tenant ok-mcp-claude-roles "
                     r"and client claude-roles of tenant ok-mcp$",
                     {"ok-files": lambda m: (files(m), m.setdefault("oidc", []).append(
                         {"client": "web", "route": "enqueue", "redirect_path": "/cb"}))}, reg)

    def test_a_gatus_endpoint_name_has_one_source_as_gatus_keys_it(self):
        for probe in ("mcp-ingest-private", "mcp_ingest-private", "mcp-ingest_private"):  # Gatus folds _ to -
            with self.subTest(probe):
                self.refused(rf"^ok-mcp: Gatus endpoint ok-mcp-ingest-private is probe ingest-private of tenant ok-mcp and probe {probe} of tenant ok$",
                             {"ok": lambda m, p=probe: m["probes"].append({"name": p, "route": "ui", "path": "/x", "status": 200})})

    def test_a_caddy_matcher_has_one_source_as_caddy_names_it(self):
        def ok(m):
            m["routes"]["mcp_mcp"] = {"service": "ui", "port": 9213}

        def reg(v):
            v["edge_tenants"][0]["routes"]["mcp_mcp"] = {"zone": "public", "label": "okx", "host_port": 9399}
        self.refused(r"^ok-mcp: Caddy matcher tenant_ok_mcp_mcp is route mcp of tenant ok-mcp and route mcp_mcp of tenant ok$", {"ok": ok}, reg)

    def test_a_compose_service_and_container_name_have_one_source(self):
        def service(key):
            return lambda m: m["services"].update({key: {"image": "api", "mem_limit": "32m"}})
        self.refused(r"^ok-mcp: Compose service ok-mcp-app is service app of tenant ok-mcp and service mcp-app of tenant ok$",
                     {"ok": service("mcp-app")})
        reg, files = rename_ok_files("ok-ok")  # services ok-ok-ok-b and ok-ok-b differ; their containers do not
        self.refused(r"^ok-ok: Compose container ok-ok-ok-ok-b-1 is service b of tenant ok-ok and service ok-ok-b of tenant ok$",
                     {"ok": service("ok-ok-b"), "ok-files": lambda m: (files(m), service("b")(m))}, reg)

    def test_a_volume_name_has_one_source(self):
        self.refused(r"^ok-mcp: volume ok-mcp_data is volume data of tenant ok-mcp and volume data of tenant ok$", None,
                     lambda v: v["edge_tenants"][0].update(adopt_volumes={"data": "ok-mcp_data"}))
        self.refused(r"^ok-files: volume edge_ok-data is volume data of tenant ok-files and volume data of tenant ok$", None,
                     lambda v: v["edge_tenants"][2].update(adopt_volumes={"data": "edge_ok-data"}))

    def test_a_link_name_has_one_source(self):
        def twice(v):
            v["edge_links"].append({**v["edge_links"][0], "subnet": "172.16.201.64/28", "address": "172.16.201.74", "provides": "smtp2"})
        self.refused(r"^link core-smtp: network name core-smtp is link core-smtp and link core-smtp$",
                     {"ok-files": lambda m: m["provides"].update(smtp2={"service": "api", "port": 9204})}, twice)
        # The tenant's Compose file holds its own network and its links' under one key each.
        self.refused(r"^link ok-files: network name ok-files is link ok-files and the network of tenant ok-files$", None,
                     lambda v: v["edge_links"][0].update(name="ok-files"))

    def test_the_instance_and_the_ldap_fixture_beside_it_pass(self):
        tenant_test_vars.with_fixtures_beside_real(tenant_model.load_vars(*instance.edge_vars_files()),
                                                   tenant_test_vars.LDAP_FIXTURE_REGISTRY)


def renamed_ok(to, manifest_edit=None):
    """with_edited_fixtures arguments renaming tenant ok to `to` (and applying `manifest_edit` to its manifest)."""
    def manifest(m):
        m["name"] = to
        if manifest_edit:
            manifest_edit(m)
    return {"ok": manifest}, lambda v: v["edge_tenants"][0].update(name=to)


class CoreNames(unittest.TestCase):
    """The core's names, read from the code that defines them, are no tenant's and no link's."""

    def refused(self, message, manifests=None, registry=None, vars=None):
        with self.assertRaisesRegex(tenant_model.TenantError, message):
            tenant_test_vars.with_edited_fixtures(vars or VARS, manifests, registry)

    def test_a_tenant_takes_no_core_compose_name(self):
        """`edge` would let remove_orphans and the retire tasks act on the core's project; a service's name is its
        backup directory and the prefix of its SOPS keys."""
        self.assertEqual(tenant_model.CORE_COMPOSE["project"], "edge")
        for name, source in ([("edge", r"the core Compose project \(roles/stack/templates/compose\.yml\.j2\)")]
                             + [(s, f"core service {s}") for s in tenant_model.CORE_COMPOSE["services"]] + [("default", "core network default")]):
            with self.subTest(name):
                reg, files = rename_ok_files(name)
                self.refused(rf"^{name}: name {name} is tenant {name} and {source}$", {"ok-files": files}, reg)

    def test_a_link_takes_no_core_network_or_service_name(self):
        for name, source in (("default", "core network default"), ("authelia", "core service authelia"), ("lldap", "core service lldap"),
                             ("edge", r"the core Compose project .*")):
            with self.subTest(name):
                self.refused(rf"^link {name}: network name {name} is link {name} and {source}$", None,
                             lambda v, n=name: v["edge_links"][0].update(name=n))

    def test_a_tenant_key_is_no_core_key(self):
        for key, source in tenant_model.core_secret_keys.core_keys(VARS, {}).items():
            with self.subTest(key):
                self.refused(rf"^ok: SOPS key {key} is already claimed by the core \({re.escape(source)}\)$", None,
                             lambda v, k=key: v["edge_tenants"][0]["secret_keys"].update(admin_username=k))
        reg, files = rename_ok_files("lldap-jwt")  # tenant lldap-jwt's secret `secret` is lldap_jwt_secret
        self.refused(r"^lldap-jwt: SOPS key lldap_jwt_secret is already claimed by the core \(CORE_GENERATED, ",
                     {"ok-files": lambda m: (files(m), m["secrets"].update(secret={"source": "generated", "kind": "token", "length": 32}))}, reg)
        legacy = {**VARS, "authelia_oidc_clients": VARS["authelia_oidc_clients"]
                  + [{"id": "legacy", "kind": "web", "group": "portal", "key": "authelia_client_secret_legacy_web_pbkdf2"}]}
        self.refused(r"^legacy-web: SOPS key authelia_client_secret_legacy_web is already claimed by the core \(authelia_oidc_clients\)$",
                     *renamed_ok("legacy-web"), vars=legacy)

    def test_the_inventory_keys_are_the_cores(self):
        """A DB workload's password, a core client's secret and both its halves, and a host's gate key in hosts.yml."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        instance.inventory_file(d).parent.mkdir(parents=True)
        instance.inventory_file(d).write_text(yaml.safe_dump({"all": {"children": {"apps": {"hosts": {"a": {"gate_sops_key": "app_gate_a_public_key"}}}}}}))
        keys = tenant_model._core(VARS, d)["keys"]
        self.assertEqual(keys["app_gate_a_public_key"], "the core (gate_sops_key, hosts.yml)")
        self.assertEqual(keys["db_role_portal_password"], "the core (db_workloads)")
        for k in ("authelia_client_secret_core_portal_web", "authelia_client_secret_core_portal_web_pbkdf2"):
            self.assertEqual(keys[k], "the core (authelia_oidc_clients)")
        bad = {**VARS, "authelia_oidc_clients": [{**VARS["authelia_oidc_clients"][0], "key": "authelia_client_secret_core_portal_web"}]}
        with self.assertRaisesRegex(tenant_model.TenantError, r"^registry: authelia_oidc_clients: key authelia_client_secret_core_portal_web does not end in _pbkdf2$"):
            tenant_model._core(bad, d)

    def test_a_route_takes_no_core_hostname(self):
        for zone, label, source in (("public", "auth", "authelia_public_hostname"), ("public", "app", "edge site portal"),
                                    ("private", "status", "status_private_hostname"), ("private", "ntfy", "ntfy_private_hostname"),
                                    ("private", "lldap", "lldap_ui_private_hostname"),
                                    ("public", "monitor", "monitor_public_hostname"), ("private", "monitor", "monitor_private_hostname")):
            with self.subTest(label):
                self.refused(rf"^ok: hostname {label}\.{zone}\.example\.com is already used by the core \({source}\)$", None,
                             lambda v, z=zone, x=label: v["edge_tenants"][0]["routes"]["ui"].update(zone=z, label=x))

        def default_label(v):
            del v["edge_tenants"][0]["routes"]["ui"]["label"]
        self.refused(r"^ok: hostname auth\.public\.example\.com is already used by the core \(authelia_public_hostname\)$",
                     {"ok": set_path(("routes", "ui", "default_label"), "auth")}, default_label)

    def test_a_rate_limit_zone_is_no_core_zone(self):  # an edge site's public_routes zones are <site>_<suffix>
        self.assertEqual(tenant_model.CORE_CADDY["site_zone_suffixes"], ["_general", "_mcp", "_oauth", "_register", "_login", "_login_hourly"])
        self.refused(r"^portal: rate-limit zone portal_general is already used by the core \(edge site portal\)$", *renamed_ok("portal"))
        manifests, rename = renamed_ok("portal")

        def private(v):  # no general zone: the first is the route's own rate limit
            rename(v)
            v["edge_tenants"][0]["routes"]["ui"]["zone"] = "private"
        self.refused(r"^portal: rate-limit zone portal_login is already used by the core \(edge site portal\)$", manifests, private)

    def test_an_oidc_client_gatus_endpoint_and_volume_are_no_cores(self):
        self.refused(r"^portal-web: OIDC client id portal-web is the web client of tenant portal-web and core client portal-web "
                     r"\(authelia_oidc_clients\)$", *renamed_ok("portal-web"))
        self.refused(r"^proxmox: Gatus endpoint proxmox-host is probe host of tenant proxmox and core endpoint proxmox-host "
                     r"\(edge_monitors\)$",
                     *renamed_ok("proxmox", lambda m: m["probes"].append({"name": "host", "route": "ui", "path": "/", "status": 200})))
        self.refused(r"^ok: volume edge_caddy-data is volume data of tenant ok and core volume caddy-data$", None,
                     lambda v: v["edge_tenants"][0].update(adopt_volumes={"data": "edge_caddy-data"}))

    def test_each_core_input_is_required(self):
        for var in tenant_model.CORE_INPUT_VARS:
            with self.subTest(var), self.assertRaisesRegex(tenant_model.TenantError, rf"^registry: core variables missing: {var}$"):
                build_with(registry_edit=lambda v, x=var: v.pop(x))

    def test_the_parsed_compose_names_are_the_rendered_files(self):
        """A service, network or volume added to the core's compose file is reserved without a list to keep."""
        env = jinja2.Environment(undefined=jinja2.ChainableUndefined, trim_blocks=True)
        rendered = yaml.safe_load(env.from_string((ROOT / "roles/stack/templates/compose.yml.j2").read_text()).render(
            edge_tenant_model={"links": []}))
        core = tenant_model.CORE_COMPOSE
        self.assertEqual((core["project"], core["services"], core["networks"], core["volumes"]),
                         (rendered["name"], list(rendered["services"]), ["default", *rendered["networks"]], list(rendered["volumes"])))

    def test_the_parsed_caddy_names_cover_every_core_host_and_zone(self):
        text = (ROOT / "roles/stack/templates/Caddyfile.j2").read_text()
        hosts = re.findall(r"\bhost \{\{ ([\w.]+) \}\}", text) + re.findall(r"^\{\{ ([\w.]+) \}\}.*\{$", text, re.M)
        self.assertEqual(set(hosts) - set(tenant_model.CORE_CADDY["hostname_vars"]), {"site.hostname", "r.hostname"})
        self.assertFalse(re.findall(r"^[^\t#({\n*%][^\n]*\{$", text, re.M))  # every other site block is a wildcard zone
        zones = re.findall(r"\bzone (\{\{ [\w.]+ \}\}|\S+) \{", text)
        self.assertEqual([z for z in zones if z not in tenant_model.CORE_CADDY["zones"]
                          and z[len("{args[1]}"):] not in tenant_model.CORE_CADDY["site_zone_suffixes"]],
                         ["{{ r.general_zone }}", "{{ z.zone }}"])

    def test_the_parsed_gatus_names_cover_every_core_endpoint(self):
        text = (ROOT / "roles/stack/templates/gatus-config.yaml.j2").read_text()
        names = re.findall(r"^\s*- name: (.+)$", text, re.M)
        self.assertEqual([n for n in names if n not in tenant_model.CORE_GATUS_ENDPOINTS], ["{{ m.name }}", "{{ p.name }}", "{{ m.name }}"])

    def test_site_passes_every_core_input_and_the_real_registry_builds_from_them(self):
        site = next(p for p in yaml.safe_load((ROOT / "playbooks/site.yml").read_text()) if "hosts" in p)
        task = next(t for t in site["pre_tasks"] if t.get("name") == "Tenant model")
        passed = dict(re.findall(r"'(\w+)': (\w+)", task["vars"]["_tenant_inputs"]))
        self.assertEqual({k: v for k, v in passed.items() if k != v}, {})
        self.assertLessEqual(set(tenant_model.CORE_INPUT_VARS + tenant_model.CORE_OPTIONAL_INPUT_VARS), set(passed))
        real = tenant_model.load_vars(*instance.edge_vars_files())
        pins = {e["images"][k]["pin"] for e in real["edge_tenants"] for k in e["images"]}
        optional = set(tenant_model.CORE_OPTIONAL_INPUT_VARS)  # `| default([])` in site.yml
        tenant_model.build({k: real[k] for k in (set(passed) - optional) | pins} | {k: real.get(k) or [] for k in optional}, instance.instance_dir())


def set_path(path, value):
    """A manifest edit setting the value at `path` (keys and list indexes) to `value`."""
    def edit(m):
        target = m
        for seg in path[:-1]:
            target = target[seg]
        target[path[-1]] = value
    return edit


# Each class of character that means something in a file a manifest value reaches: quotes and commas (Authelia's flow
# lists), line breaks, braces and `$` (Jinja, Caddy placeholders, Compose interpolation), backticks and spaces (Caddyfile
# tokens), `#` (comments), and the rest of YAML's and the Caddyfile's indicators.
METACHARACTERS = ("'", '"', ",", "\n", "\r", "\t", "{", "}", "$", "`", " ", "#", ":", "[", "]", "&", "!", "|", ">", "<",
                  "%", "@", "?", "\\", ";", "(", ")", "=", "+", "^")
URL_PATHS = (("ok", ("oidc", 0, "redirect_path")), ("ok-mcp", ("routes", "mcp", "path")), ("ok", ("probes", 0, "path")),
             ("ok", ("services", "ui", "healthcheck", "http", "path")), ("ok", ("routes", "ui", "rate_limits", 0, "paths", 0)))


def where(path):
    """The refusal's field; a web client's oneOf names the client (the mcp branch's `client`), not the field."""
    return r"oidc\.0\.(client|redirect_path)" if path[0] == "oidc" else re.escape(".".join(map(str, path)))


class ValuesStayData(unittest.TestCase):
    """A manifest or registry string reaches Caddy's, Gatus's, Authelia's and Compose's files only in a form that file
    reads as one value: its schema rule makes it inert there, or the template serialises it (authelia-config-test.py)."""

    def test_the_reviews_probes_are_refused(self):
        with self.assertRaisesRegex(tenant_model.TenantError, rf"^ok: {where(('oidc',))}: "):
            build_with(manifest_edit=set_path(("oidc", 0, "redirect_path"), "/cb','https://evil.example/cb"))
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-mcp: routes\.mcp\.path: "):
            build_with("ok-mcp", manifest_edit=set_path(("routes", "mcp", "path"), "/mcp','https://happybaby.public.example/victim"))

    def test_a_url_path_holds_only_url_path_characters(self):
        for name, path in URL_PATHS:
            for c in METACHARACTERS:
                with self.subTest(path=path, c=c), self.assertRaisesRegex(tenant_model.TenantError, rf"^{name}: {where(path)}: "):
                    build_with(name, manifest_edit=set_path(path, f"/a{c}b"))

    def test_a_wildcard_is_only_a_rate_limit_matchers(self):
        m = build_with(manifest_edit=set_path(URL_PATHS[-1][1], "/invite/*"))
        self.assertEqual(next(r for r in m["routes"] if r["tenant"] == "ok")["rate_limits"][0]["paths"][0], "/invite/*")
        for name, path in URL_PATHS[:-1]:
            with self.subTest(path), self.assertRaisesRegex(tenant_model.TenantError, rf"^{name}: {where(path)}: "):
                build_with(name, manifest_edit=set_path(path, "/a/*"))

    def test_other_rendered_strings_refuse_every_metacharacter(self):
        """Names, labels, sizes and paths that land in a rendered file other than as a URL path."""
        def registry(fn):
            return lambda c: {"registry_edit": lambda v: fn(v, c)}

        def manifest(path):
            return lambda c: {"manifest_edit": set_path(path, (path[-1] == "path" or path[-2] == "volumes") * "/" + f"a{c}b")}
        fields = (("ok", "route label", registry(lambda v, c: v["edge_tenants"][0]["routes"]["ui"].update(label=f"a{c}b"))),
                  ("ok", "adopted volume", registry(lambda v, c: v["edge_tenants"][0].update(adopt_volumes={"data": f"a{c}b"}))),
                  ("ok", "link name", registry(lambda v, c: v["edge_links"][0].update(name=f"a{c}b"))),
                  ("ok", "default label", manifest(("routes", "ui", "default_label"))),
                  ("ok", "probe name", manifest(("probes", 0, "name"))),
                  ("ok-mcp", "mcp client name", manifest(("oidc", 0, "name"))),
                  ("ok-mcp", "mcp scope", manifest(("oidc", 0, "scopes", 0))),
                  ("ok", "rate-limit name", manifest(("routes", "ui", "rate_limits", 0, "name"))),
                  ("ok", "role", manifest(("roles", 0))),
                  ("ok", "volume key", lambda c: {"manifest_edit": lambda m: m["services"]["api"]["volumes"].update({f"a{c}b": "/x"})}),
                  ("ok", "volume target", manifest(("services", "api", "volumes", "data"))),
                  ("ok-files", "file path", manifest(("services", "api", "files", 0, "path"))),
                  ("ok", "backup file", manifest(("backup", 0, "sqlite"))),
                  ("ok", "image repository", manifest(("images", "api", "repository"))),
                  ("ok-files", "TLS server name", manifest(("secrets", "smtp_tls", "server_name"))),
                  ("ok-files", "profile", manifest(("services", "admin", "profile"))),
                  ("ok", "env name", lambda c: {"manifest_edit": lambda m: m["services"]["api"]["env"].update({f"A{c}B": "x"})}),
                  ("ok", "body limit", lambda c: {"manifest_edit": set_path(("routes", "ui", "body_limit"), f"1{c}MB")}),
                  ("ok", "stop grace period", lambda c: {"manifest_edit": set_path(("services", "api", "stop_grace_period"), f"3{c}0s")}),
                  ("ok", "mem limit", lambda c: {"manifest_edit": set_path(("services", "api", "mem_limit"), f"9{c}6m")}),
                  ("ok-mcp", "token lifespan", lambda c: {"manifest_edit": set_path(("oidc", 0, "access_token"), f"5{c}m")}))
        for name, label, edits in fields:
            for c in METACHARACTERS:
                if (label, c) == ("mcp scope", ":"):  # scopes such as repo:read; Authelia's template serialises them
                    continue
                with self.subTest(field=label, c=c), self.assertRaisesRegex(tenant_model.TenantError, rf"^({name}|registry|link .*): "):
                    build_with(name, **edits(c))

    def test_a_name_yaml_reads_as_no_string_is_refused(self):
        """These land bare in YAML: Compose's project, network, volume and profile names, Authelia's policy names."""
        for word in ("null", "true", "false", "yes", "no", "on", "off"):
            cases = (("ok", {"manifest_edit": lambda m, w=word: m["services"]["api"]["volumes"].update({w: "/x"})}, rf"^ok: volume {word} "),
                     ("ok-files", {"manifest_edit": set_path(("services", "admin", "profile"), word)}, rf"^ok-files: profile {word} "),
                     ("ok", {"registry_edit": lambda v, w=word: v["edge_links"][0].update(name=w)}, rf"^link {word}: "),
                     ("ok", {"manifest_edit": lambda m, w=word: m.update(name=w),
                             "registry_edit": lambda v, w=word: v["edge_tenants"][0].update(name=w)}, rf"^{word}: "))
            for name, edits, message in cases:
                with self.subTest(word=word, message=message), self.assertRaisesRegex(tenant_model.TenantError, message + ".*YAML"):
                    build_with(name, **edits)
        for adopted in ("123", "1_0", "Yes", "NULL", "0x1f", "1.5", "True"):
            with self.subTest(adopted=adopted), self.assertRaisesRegex(tenant_model.TenantError, rf"^ok: adopted volume {adopted} .*YAML"):
                build_with(registry_edit=lambda v, a=adopted: v["edge_tenants"][0].update(adopt_volumes={"data": a}))


# Patterns the shape check let through (re-review), each with a value it backtracks on for far longer than the budget.
SLOW = (("^(a{,5})+$", "a" * 31 + "!"), ("(?x)^(a+) +$", "a" * 30 + "!"), ("(?x)^(a+# )\n)+$", "a" * 30 + "!"),
        ("^a*a*a*a*a*$", "a" * 1000 + "!"))


def children():
    """This process's live child pids."""
    return {int(p) for f in Path("/proc/self/task").glob("*/children") for p in f.read_text().split()}


class TimeBudget(unittest.TestCase):
    """A declared pattern runs in a child process killed at MATCH_SECONDS: the bound is the match itself, whatever its
    shape; the shape check only answers early."""
    MARGIN = 1.5  # starting, killing and reaping the child

    def refusal(self, label):
        return f"{label} could not be checked against its pattern within {tenant_model.MATCH_SECONDS:g} s"

    def timed(self, fn):
        start = time.monotonic()
        result = fn()
        self.assertLess(time.monotonic() - start, tenant_model.MATCH_SECONDS + self.MARGIN)
        return result

    def test_a_slow_match_is_refused_within_the_budget(self):
        for pattern, value in SLOW:
            with self.subTest(pattern):
                self.assertFalse(tenant_model._repeated_group_repeats(pattern))  # the shape check lets each through
                problem = self.timed(lambda: tenant_model._pattern_problem(pattern, value))
                self.assertEqual(problem, f"could not be checked against its pattern within {tenant_model.MATCH_SECONDS:g} s")

    def test_the_dialect_gaps_are_refused_by_shape(self):
        """`{,n}` is a literal in ECMA-262 and a quantifier in Python; an inline flag group is no ECMA-262 syntax."""
        for pattern in ("^(a{,5})+$", "^a{,3}$", "(?x)^(a+) +$", "(?i)^a$", "^(?s:a.)$", "^(?-i:a)$", "^(?aiLmsux)a$"):
            with self.subTest(pattern), self.assertRaisesRegex(tenant_model.TenantError, r"^ok: secrets\.admin_username\.pattern: "):
                build_with(manifest_edit=lambda m, p=pattern: m["secrets"]["admin_username"].update(pattern=p))
        for pattern in ("^(?:ab)+$", "^(?=a)a$", "^(?!b)a$", "^a{0,3}$", "^a{2,}$"):
            with self.subTest(accepted=pattern):
                build_with(manifest_edit=lambda m, p=pattern: m["secrets"]["admin_username"].update(pattern=p))

    def test_each_place_a_declared_pattern_runs_is_bounded_and_names_no_value(self):
        pattern, value = SLOW[-1]
        secret = next(t for t in build_with(manifest_edit=lambda m: m["secrets"]["admin_username"].update(pattern=pattern))["tenants"]
                      if t["name"] == "ok")
        problems = self.timed(lambda: tenant_model.secret_problems(secret, {**SECRETS, "ok_admin_login": value}, VARS))
        self.assertEqual(problems, [self.refusal("secret ok_admin_login")])

        def mode(m):
            m["settings"]["mode"] = {"type": "string", "pattern": pattern}
        with self.assertRaises(tenant_model.TenantError) as e:
            self.timed(lambda: build_with(manifest_edit=mode, registry_edit=lambda v: v["edge_tenants"][0]["settings"].update(mode=value)))
        self.assertEqual(str(e.exception), "ok: " + self.refusal("setting mode"))

        def key_pattern(m):
            m["settings"]["config"]["schema"]["properties"]["apps"]["items"] = {
                "type": "object", "properties": {"key": {"type": "string", "pattern": pattern}}}
        files = next(t for t in build_with("ok-files", manifest_edit=key_pattern)["tenants"] if t["name"] == "ok-files")
        problems = self.timed(lambda: tenant_model.secret_problems(files, {**SECRETS, "ok_files_app_key_a": value}, VARS))
        self.assertEqual(problems, [self.refusal("setting config at apps.0.key")])
        with self.assertRaisesRegex(tenant_model.TenantError, re.escape(self.refusal("setting config at apps.0.key"))):
            tenant_model.render(files, {**SECRETS, "ok_files_app_key_a": value}, VARS)
        for text in [*problems, str(e.exception)]:
            self.assertNotIn("a" * 20, text)

    def test_the_value_reaches_the_child_on_stdin_only_and_no_child_outlives_a_timeout(self):
        pattern, value = SLOW[0]
        secret = "s3cr3t-" + value
        tenant_model._pattern_problem("^a$", "a")  # the child is running
        pid = tenant_model._MATCHER.proc.pid
        seen = {}

        def look():
            time.sleep(0.3)
            seen["cmdline"] = Path(f"/proc/{pid}/cmdline").read_bytes()
            seen["environ"] = Path(f"/proc/{pid}/environ").read_bytes()
        watcher = threading.Thread(target=look)
        watcher.start()
        tenant_model._pattern_problem("^s3cr3t-" + pattern[1:], secret)
        watcher.join()
        for name, text in seen.items():
            self.assertNotIn(b"s3cr3t", text, name)
        self.assertFalse(Path(f"/proc/{pid}").exists())  # killed and reaped: no zombie, no orphan
        self.assertNotIn(pid, children())
        self.assertEqual(tenant_model._pattern_problem("^a$", "a"), None)  # a fresh child answers the next one

    def test_a_child_that_dies_mid_match_is_a_refusal(self):
        pattern, value = SLOW[0]
        tenant_model._pattern_problem("^a$", "a")
        pid = tenant_model._MATCHER.proc.pid
        threading.Timer(0.2, os.kill, (pid, 9)).start()
        start = time.monotonic()
        self.assertEqual(tenant_model._pattern_problem(pattern, value), "could not be checked against its pattern: the checker stopped")
        self.assertLess(time.monotonic() - start, tenant_model.MATCH_SECONDS)

    def test_an_interrupted_match_leaves_no_answer_for_the_next(self):
        """The re-review's reproduction: an exception raised by a signal mid-match left the child's answer unread, and
        the next match read it as its own (a pass)."""
        import signal

        class Boom(Exception):
            pass

        def boom(*_):
            raise Boom()
        tenant_model._pattern_problem("^a$", "a")
        previous = signal.signal(signal.SIGALRM, boom)
        try:
            signal.setitimer(signal.ITIMER_REAL, 0.15)
            with self.assertRaises(Boom):
                tenant_model._pattern_problem("^(a+)+b|^a{23}", "a" * 23)  # answers "match" after about 0.4 s
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
        time.sleep(0.9)
        self.assertEqual(tenant_model._pattern_problem("^b$", "a"), "does not match its pattern")

    def test_an_answer_out_of_turn_is_a_refusal(self):
        tenant_model._pattern_problem("^a$", "a")
        proc = tenant_model._MATCHER.proc
        proc.stdin.write(b'[999999, "^a$", "a"]\n')  # an answer no request of the model's asked for
        proc.stdin.flush()
        time.sleep(0.2)
        self.assertEqual(tenant_model._pattern_problem("^b$", "a"), "could not be checked against its pattern: the checker answered out of turn")
        self.assertIsNotNone(proc.poll())  # that child was stopped
        self.assertEqual(tenant_model._pattern_problem("^b$", "a"), "does not match its pattern")

    def test_each_failure_has_its_own_words(self):
        self.assertEqual(tenant_model._pattern_problem("(", "a"), "could not be checked: its pattern does not run in Python's re")
        saved = tenant_model._CHILD
        tenant_model._MATCHER.stop()
        tenant_model._CHILD = "import sys; sys.exit(1)"
        try:
            self.assertEqual(tenant_model._pattern_problem("^a$", "a"), "could not be checked against its pattern: the checker did not start")
        finally:
            tenant_model._CHILD = saved
        self.assertIsNone(tenant_model._pattern_problem("^a$", "a"))

    def test_a_schema_whose_every_pattern_is_slow_costs_one_budget(self):
        pattern, value = SLOW[-1]

        def slow_items(m):
            m["settings"]["config"]["schema"]["properties"]["apps"] = {"type": "array", "items": {"type": "string", "pattern": pattern}}
        files = next(t for t in build_with("ok-files", manifest_edit=slow_items)["tenants"] if t["name"] == "ok-files")
        files["settings"]["config"] = {"apps": [value] * 20}
        problems = self.timed(lambda: tenant_model.secret_problems(files, SECRETS, VARS))
        self.assertEqual(len(problems), 1)
        self.assertRegex(problems[0], r"^setting config at apps\.\d+ could not be checked")

    def test_one_ceiling_bounds_all_pattern_checking_of_a_call(self):
        ok = next(t for t in build_with()["tenants"] if t["name"] == "ok")
        saved = tenant_model.PATTERN_SECONDS_TOTAL
        tenant_model.PATTERN_SECONDS_TOTAL = 0
        try:
            self.assertEqual(tenant_model.secret_problems(ok, SECRETS, VARS),
                             ["secret ok_admin_login could not be checked: pattern checking took longer than 0 s in all"])
        finally:
            tenant_model.PATTERN_SECONDS_TOTAL = saved
        self.assertEqual(tenant_model.secret_problems(ok, SECRETS, VARS), [])

    def test_the_instance_and_the_ldap_fixture_build(self):
        tenant_test_vars.with_fixtures_beside_real(tenant_model.load_vars(*instance.edge_vars_files()),
                                                   tenant_test_vars.LDAP_FIXTURE_REGISTRY)


class Render(FixtureModel):
    def test_env_values(self):
        env = render_with()["env"]
        self.assertEqual(env["ok-api"], {"ADMIN_USERNAME": "owner.name", "INTERNAL_API_TOKEN": "t" * 40,
                                         "PUBLIC_ORIGIN": "https://ok.public.example.com", "NPI_SEARCH": "1", "AUTH_MODE": "oidc",
                                         "VAPID_PRIVATE_KEY": "v" * 43})
        self.assertEqual(env["ok-ui"]["API_BASE_URL"], "http://ok-api:9210")
        self.assertEqual(env["ok-ui"]["OIDC_ISSUER"], "https://auth.public.example.com")
        self.assertEqual((env["ok-ui"]["OIDC_CLIENT_ID"], env["ok-ui"]["OIDC_CLIENT_SECRET"]), ("ok", "c" * 40))
        files = render_with("ok-files")["env"]["ok-files-api"]
        self.assertEqual((files["ENQUEUE_ADDR"], files["SMTP_ADDR"]), ("172.16.201.42:9200", "172.16.201.58:9203"))

    def test_when_false_omits_the_variable(self):
        t = copy.deepcopy(tenant("ok"))
        t["settings"]["npi_search"] = False
        self.assertNotIn("NPI_SEARCH", tenant_model.render(t, SECRETS, VARS)["env"]["ok-api"])

    def test_render_single_quote_safe(self):
        for bad in ("a'b", "a\\b", "a\nb", "a\rb"):
            with self.subTest(repr(bad)), self.assertRaisesRegex(tenant_model.TenantError, "ok_internal_api_token") as e:
                render_with(ok_internal_api_token=bad + "x" * 40)
            self.assertNotIn(bad, str(e.exception))

    def test_json_env_is_compact_and_quote_safe(self):
        t = copy.deepcopy(tenant("ok-mcp"))
        t["services"][0]["env"]["X"] = {"json": {"a": "x'y"}}
        env = tenant_model.render(t, SECRETS, VARS)["env"]["ok-mcp-app"]
        self.assertEqual(env["X"], '{"a":"x\\u0027y"}')
        self.assertEqual(env["INGEST_BASE_URLS"], '{"default":"https://hooks.private.example.com"}')
        config = render_with("ok-files")["env"]["ok-files-api"]["CONFIG"]
        self.assertNotIn("'", config)
        self.assertEqual(json.loads(config), {"apps": [{"id": "a", "key": "key-a", "senders": ["A <a@example.com>", "it's \\ me"]}],
                                              "providers": {"email": {"name": "example", "per_minute": 60}}})
        self.assertTrue(config.startswith('{"apps":[{"id":"a","key":"key-a","senders":["A <a@example.com>","it\\u0027s \\\\ me"]}]'))

    def test_secret_shape_checks(self):
        cases = (({"ok_admin_login": "Bad Name!"}, "ok_admin_login.*pattern"),
                 ({"ok_internal_api_token": "short"}, "ok_internal_api_token.*32"),
                 ({"ok_files_senders": {"a": {"senders": "Bad Value!"}}}, "ok_files_senders.*schema"))
        for override, pattern in cases:
            name = "ok-files" if "ok_files_senders" in override else "ok"
            with self.subTest(pattern), self.assertRaisesRegex(tenant_model.TenantError, pattern) as e:
                render_with(name, **override)
            self.assertNotIn("Bad", str(e.exception))
        missing = {k: v for k, v in SECRETS.items() if k != "authelia_client_secret_ok"}
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok: .*authelia_client_secret_ok.*missing"):
            tenant_model.render(tenant("ok"), missing, VARS)
        for empty in ({**SECRETS, "authelia_client_secret_ok": ""}, {**SECRETS, "authelia_client_secret_ok": 7}):
            with self.subTest(repr(empty["authelia_client_secret_ok"])):
                self.assertRegex(" ".join(tenant_model.secret_problems(tenant("ok"), empty, VARS)), "authelia_client_secret_ok.*missing")

    def test_a_trailing_newline_never_satisfies_a_secret_or_schema_pattern(self):
        self.assertRegex(" ".join(tenant_model.secret_problems(tenant("ok"), {**SECRETS, "ok_admin_login": "owner.name\n"}, VARS)),
                         "ok_admin_login does not match its pattern")
        def object_pattern(m):
            m["secrets"]["senders"]["schema"]["additionalProperties"]["properties"]["senders"]["items"]["pattern"] = "^[A-Za-z]+$"
            m["settings"]["config"]["schema"]["properties"]["apps"]["items"] = {"type": "string", "pattern": "^[a-z]+$"}
        m = build_with("ok-files", manifest_edit=object_pattern)
        files = next(t for t in m["tenants"] if t["name"] == "ok-files")
        self.assertRegex(" ".join(tenant_model.secret_problems(files, {**SECRETS, "ok_files_senders": {"a": {"senders": ["Ann\n"]}}}, VARS)),
                         "ok_files_senders does not match its schema")
        files["settings"]["config"] = {"apps": ["abc\n"]}
        with self.assertRaisesRegex(tenant_model.TenantError, "setting config does not match its schema"):
            tenant_model.render(files, {**SECRETS, "ok_files_senders": {"a": {"senders": ["Ann"]}}}, VARS)

    def test_secret_problems_name_the_key_never_the_value(self):
        token = "ok_internal_api_token"
        cases = ((None, "ok_admin_login", "missing"), ("Bad Name!", "ok_admin_login", "pattern"),
                 ("tiny1", token, "32"), ("t" * 40 + "'", token, "cannot carry"), ("t" * 40 + "\\x", token, "cannot carry"),
                 ("t" * 40 + "\rx", token, "cannot carry"), ("t" * 40 + "\nx", token, "cannot carry"))
        for value, key, reason in cases:
            secrets = {**SECRETS, key: value} if value is not None else {k: v for k, v in SECRETS.items() if k != key}
            with self.subTest(repr(value)):
                problems = tenant_model.secret_problems(tenant("ok"), secrets, VARS)
                self.assertTrue(problems)
                self.assertRegex(" | ".join(problems), f"{key}.*{reason}")
                if value is not None:
                    self.assertNotIn(value, " | ".join(problems))
                    self.assertNotIn("t" * 40, " | ".join(problems))
                with self.assertRaises(tenant_model.TenantError):  # render refuses what secret_problems reports
                    tenant_model.render(tenant("ok"), secrets, VARS)
        self.assertEqual(tenant_model.secret_problems(tenant("ok"), SECRETS, VARS), [])
        self.assertEqual(tenant_model.secret_problems(tenant("ok-files"), SECRETS, VARS), [])  # PEM files may hold LF

    def test_a_tls_set_member_is_a_pem(self):
        for bad in ("", "not a pem", "AAAA\n-----BEGIN X-----\n"):
            with self.subTest(repr(bad)):
                problems = " | ".join(tenant_model.secret_problems(tenant("ok-files"), {**SECRETS, "ok_files_smtp_tls_server_key": bad}, VARS))
                self.assertEqual(problems, "secret ok_files_smtp_tls_server_key is not a PEM")

    def test_secret_files(self):
        files = render_with("ok-files")["files"]
        self.assertEqual(files[1], {"path": "files/api/server.key", "content": PEM, "uid": 10001, "mode": "0400",
                                    "service": "ok-files-api"})


class ExtraSecrets(FixtureModel):
    """The registry's extra_secrets: more secrets of the one kind the manifest's extra_secrets declares."""
    DECL = {"source": "generated", "kind": "token", "length": 48, "min_length": 32}

    def build(self, names, decl=DECL):
        def manifest(m):
            if decl is not None:
                m["extra_secrets"] = decl
            m["services"]["api"]["env"]["KEY_B"] = "${secret.app_key_b}"
        return build_with("ok-files", manifest_edit=manifest,
                          registry_edit=lambda v: v["edge_tenants"][2].update(extra_secrets=names))

    def test_each_name_is_a_secret_of_the_declared_kind(self):
        m = self.build(["app_key_b", "app_key_c"])
        t = next(t for t in m["tenants"] if t["name"] == "ok-files")
        self.assertEqual((t["secret_keys"]["app_key_b"], t["secret_keys"]["app_key_c"]), ("ok_files_app_key_b", "ok_files_app_key_c"))
        self.assertEqual((t["secrets"]["app_key_b"], t["secrets"]["app_key_c"]), (self.DECL, self.DECL))
        self.assertEqual([g for g in m["generated_secrets"] if g["key"].startswith("ok_files_app_key_")],
                         [{"key": "ok_files_app_key_a", "kind": "token", "params": {"length": 36}},
                          {"key": "ok_files_app_key_b", "kind": "token", "params": {"length": 48}},
                          {"key": "ok_files_app_key_c", "kind": "token", "params": {"length": 48}}])
        secrets = {**SECRETS, "ok_files_app_key_b": "b" * 32, "ok_files_app_key_c": "c" * 32}
        self.assertEqual(tenant_model.render(t, secrets, VARS)["env"]["ok-files-api"]["KEY_B"], "b" * 32)
        self.assertRegex(" ".join(tenant_model.secret_problems(t, {**secrets, "ok_files_app_key_b": "b" * 31}, VARS)),
                         "ok_files_app_key_b is shorter than 32")
        missing = {k: v for k, v in secrets.items() if k != "ok_files_app_key_c"}
        self.assertRegex(" ".join(tenant_model.secret_problems(t, missing, VARS)), "ok_files_app_key_c is missing")

    def test_the_declared_pattern_applies_to_each_name(self):
        m = self.build(["app_key_b"], decl={**self.DECL, "pattern": "^[A-Za-z0-9_-]+$"})
        t = next(t for t in m["tenants"] if t["name"] == "ok-files")
        secrets = {**SECRETS, "ok_files_app_key_b": "b" * 32}
        self.assertEqual(tenant_model.secret_problems(t, secrets, VARS), [])
        for bad in ("b" * 32 + "!", "b" * 32 + "\n"):
            with self.subTest(repr(bad)):
                problems = tenant_model.secret_problems(t, {**secrets, "ok_files_app_key_b": bad}, VARS)
                self.assertEqual(problems, ["secret ok_files_app_key_b does not match its pattern"])

    def test_a_name_needs_the_manifests_declaration_and_must_be_new(self):
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok-files: extra_secrets: the manifest declares no extra_secrets"):
            self.build(["app_key_b"], decl=None)
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok-files: extra_secrets: app_key_a is already a manifest secret"):
            self.build(["app_key_a", "app_key_b"])
        for bad in (["App"], ["app-key"], ["app_key_b", "app_key_b"]):
            with self.subTest(bad), self.assertRaisesRegex(tenant_model.TenantError, "^registry: .*extra_secrets"):
                self.build(bad)
        for decl in ({**self.DECL, "kind": "tls_set"}, {**self.DECL, "source": "owner"}, {"source": "generated", "kind": "token"}):
            with self.subTest(decl), self.assertRaisesRegex(tenant_model.TenantError, "^ok-files: extra_secrets"):
                self.build(["app_key_b"], decl=decl)


class BumpMatrix(FixtureModel):
    def test_bump_matrix_lists_every_tenant_with_its_images(self):
        self.assertEqual(tenant_model.bump_matrix(VARS, FIXTURES), [
            {"tenant": "ok", "source": "example/ok", "images": [
                {"name": "api", "pin": "ok_api_image", "repository": "ghcr.io/example/ok-api"},
                {"name": "ui", "pin": "ok_ui_image", "repository": "ghcr.io/example/ok-ui"}]},
            {"tenant": "ok-mcp", "source": "example/ok-mcp", "images": [
                {"name": "app", "pin": "ok_mcp_image", "repository": "ghcr.io/example/ok-mcp"}]},
            {"tenant": "ok-files", "source": "example/ok-files", "images": [
                {"name": "api", "pin": "ok_files_image", "repository": "ghcr.io/example/ok-files"}]},
        ])

    def test_bump_matrix_follows_the_manifests_image_order(self):
        def reorder(v):
            v["edge_tenants"][0]["images"] = dict(reversed(v["edge_tenants"][0]["images"].items()))
        m = build_with(registry_edit=reorder, model=tenant_model.bump_matrix)
        self.assertEqual([i["name"] for i in m[0]["images"]], ["api", "ui"])

    def test_bump_matrix_skips_a_tenant_with_neither_source_nor_repository(self):
        def opt_out(v):
            del v["edge_tenants"][1]["source"], v["edge_tenants"][1]["images"]["app"]["repository"]
        m = build_with(registry_edit=opt_out, model=tenant_model.bump_matrix)
        self.assertEqual([t["tenant"] for t in m], ["ok", "ok-files"])

    def test_bump_matrix_refuses_a_tenant_without_source_or_repository(self):
        def drop(index, *path):
            def edit(v):
                d = v["edge_tenants"][index]
                for p in path[:-1]:
                    d = d[p]
                del d[path[-1]]
            return edit
        for index, path, message in ((1, ("source",), "^ok-mcp: source is missing"),
                                     (0, ("images", "ui", "repository"), "^ok: images.ui.repository is missing"),
                                     (0, ("source",), "^ok: source is missing")):
            with self.subTest(path), self.assertRaisesRegex(tenant_model.TenantError, message):
                build_with(registry_edit=drop(index, *path), model=tenant_model.bump_matrix)
        build_with(registry_edit=drop(1, "source"))  # the deploy does not read them

    def test_bump_matrix_refuses_a_source_or_repository_of_another_shape(self):
        sources = ("example/ok x", "example/..", "example/.", "../ok", "example", "example/ok/more", "-example/ok",
                   "https://github.com/example/ok", "github.com/example/ok", "example/ok;id", "example/$(id)",
                   "example/ok`id`", "example/ok\n", "example/ok@v1", "", "example/ok.git", "example/ok.GIT",
                   "exa--mple/ok", "example-/ok", "e" * 40 + "/ok", "example/" + "o" * 101, "exa_mple/ok")
        repositories = ("ghcr.io/example/ok-ui:1.0", "ghcr.io/example/ok-ui@sha256:" + "2" * 64, "https://ghcr.io/example/ok-ui",
                        "ghcr.io/example/ok ui", "ghcr.io/example/../ok-ui", "ghcr.io/example/..", "ghcr.io/Example/ok-ui",
                        "ghcr.io/example/ok-ui;id", "ghcr.io/example/$(id)", "ghcr.io/example/ok-ui\n", "GHCR.io/example/ok-ui",
                        "ghcr.io", "ghcr.io/", "example/ok-ui", "ok-ui", "ghcr.io:443/example/ok-ui", "-ghcr.io/example/ok-ui",
                        "ghcr..io/example/ok-ui", "ghcr.io//ok-ui", "ghcr.io/example/ok-ui/", "ghcr.io/example/ok_-ui", "")
        cases = [("source", s, lambda v, s=s: v["edge_tenants"][1].update(source=s), "ok-mcp") for s in sources]
        cases += [("images.ui.repository", r, lambda v, r=r: v["edge_tenants"][0]["images"]["ui"].update(repository=r), "ok")
                  for r in repositories]
        for field, value, edit, name in cases:
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(tenant_model.TenantError, f"^{re.escape(name)}: {re.escape(field)} "):
                    build_with(registry_edit=edit, model=tenant_model.bump_matrix)
                with self.assertRaisesRegex(tenant_model.TenantError, f"^registry: edge_tenants\\.[01]\\.{re.escape(field)}: "):
                    build_with(registry_edit=edit)

    def test_bump_matrix_accepts_any_registry_host_the_manifest_does(self):
        repository = "registry.example.com/team/sub/ok-ui"
        def elsewhere(v):
            v["edge_tenants"][0]["images"]["ui"]["repository"] = repository
            v["ok_ui_image"] = f"{repository}@sha256:" + "2" * 64
        m = build_with(manifest_edit=lambda m: m["images"]["ui"].update(repository=repository), registry_edit=elsewhere,
                       model=tenant_model.bump_matrix)
        self.assertEqual(m[0]["images"][1], {"name": "ui", "pin": "ok_ui_image", "repository": repository})

    def test_bump_matrix_refuses_a_repository_that_is_not_the_manifests(self):
        def other(v):
            v["edge_tenants"][0]["images"]["ui"]["repository"] = "ghcr.io/example/ok-api"
        with self.assertRaisesRegex(tenant_model.TenantError,
                                    "^ok: images.ui.repository ghcr.io/example/ok-api is not the manifest's ghcr.io/example/ok-ui"):
            build_with(registry_edit=other, model=tenant_model.bump_matrix)


class RealModel(unittest.TestCase):
    """The real registry and manifests."""

    @classmethod
    def setUpClass(cls):
        cls.v = tenant_model.load_vars(*instance.edge_vars_files())
        cls.m = tenant_model.build(cls.v, instance.instance_dir())


class InstanceRules(RealModel):
    """Rules any instance keeps, compared with the instance itself or the code (scripts/check-instance.sh runs them)."""

    def test_each_tenant_pin_is_in_the_form_the_bump_script_rewrites(self):
        import bump_image_pin
        versions, docs = instance.tenant_versions().read_text(), instance.tenant_versions_doc().read_text()
        for t in self.v["edge_tenants"]:
            for image in t["images"].values():
                if "repository" not in image:  # never bumped (onboard-service.md step 3)
                    continue
                with self.subTest(image["pin"]):
                    digest = bump_image_pin.current_pin(versions, image["pin"], image["repository"])
                    self.assertEqual(self.v[image["pin"]], f"{image['repository']}@{digest}")
                    other = "sha256:" + ("1" if digest[7] == "0" else "0") * 64
                    self.assertNotEqual(bump_image_pin.replace_docs_row(docs, image["pin"], image["repository"], other, "1" * 40,
                                                                        "2000-01-01"), docs)

    def test_sso_smtp_points_at_the_link_that_provides_smtp(self):
        [link] = [lk for lk in self.v["edge_links"] if lk.get("provides") == "smtp" and lk["core_service"] == "authelia"]
        tenant = next(t for t in self.m["tenants"] if t["name"] == link["tenant"])
        smtp = self.v["sso_smtp"]
        self.assertEqual(smtp["address"], link["address"])
        entry = next(e for e in self.v["edge_tenants"] if e["name"] == link["tenant"])
        manifest = yaml.safe_load((instance.instance_dir() / tenant_model.manifest_path(entry)).read_text())
        self.assertEqual(smtp["port"], manifest["provides"][link["provides"]]["port"])
        names = [d["server_name"] for d in tenant["secrets"].values() if d.get("kind") == "tls_set"]
        self.assertIn(smtp["tls_server_name"], names)


class CheckInstanceRules(unittest.TestCase):
    """scripts/check-instance.sh's rule checks on a scratch copy of the example: a rule outcome is PASS, SKIP (some tests
    skipped, their reasons shown) or FAIL (a failure, or no test ran), and a registry entry the runbook allows passes."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.inst = self.tmp / "instance"
        shutil.copytree(tenant_test_vars.EXAMPLE, self.inst)

    def rules(self, suite, *ids):
        env = child_env({"PLATFORM_INSTANCE_DIR": str(self.inst)})
        return subprocess.run([sys.executable, str(ROOT / "scripts/check_instance.py"), "rules", str(suite), *ids],
                              capture_output=True, text=True, env=env, timeout=300, cwd=ROOT)

    def test_a_skipped_test_is_a_skip_with_its_reason_and_no_test_is_a_failure(self):
        suite = self.tmp / "suite.py"
        suite.write_text("import unittest\nclass A(unittest.TestCase):\n    def test_ok(self):\n        pass\n"
                         "    @unittest.skip(\"until the owner's answer\")\n    def test_skipped(self):\n        pass\n"
                         "class Empty(unittest.TestCase):\n    pass\n"
                         "unittest.main()\n")
        cases = (("A.test_ok", 0, "1 test"), ("A", 3, "1 of 2 skipped: until the owner's answer"), ("Empty", 1, ""))
        for ids, rc, said in cases:
            with self.subTest(ids):
                r = self.rules(suite, ids)
                self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
                self.assertIn(said, r.stdout)

    def test_an_image_without_a_repository_is_not_bumped_and_passes_the_pin_rule(self):
        reg = instance.registry_file(self.inst)
        v = yaml.safe_load(reg.read_text())
        entry = next(e for e in v["edge_tenants"] if e["name"] == "ok-mcp")
        del entry["source"]
        for image in entry["images"].values():
            del image["repository"]
        reg.write_text(yaml.safe_dump(v, sort_keys=False))
        r = self.rules("tenant-manifest-test.py", "InstanceRules.test_each_tenant_pin_is_in_the_form_the_bump_script_rewrites")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_pin_rule_fails_a_docs_row_it_cannot_rewrite(self):
        docs = instance.tenant_versions_doc(self.inst)
        docs.write_text(re.sub(r"`(ghcr\.io/example/ok-mcp)@sha256:[0-9a-f]{8}…`", r"`\1`", docs.read_text()))
        r = self.rules("tenant-manifest-test.py", "InstanceRules.test_each_tenant_pin_is_in_the_form_the_bump_script_rewrites")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("ok_mcp_image", r.stdout)

    def test_the_smtp_rule_fails_a_port_other_than_the_one_the_link_provides(self):
        main = instance.vars_dir(self.inst) / "main.yml"
        text = main.read_text()
        self.assertEqual(text.count("  port: 9203\n"), 1)
        main.write_text(text.replace("  port: 9203\n", "  port: 9999\n"))
        r = self.rules("tenant-manifest-test.py", "InstanceRules.test_sso_smtp_points_at_the_link_that_provides_smtp")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("9999", r.stdout)

    CANARY = "CANARY-Not-A-Login"  # fails ok's admin_username pattern

    def py(self, *args):
        env = child_env({"PLATFORM_INSTANCE_DIR": str(self.inst), "SOPS_AGE_KEY_FILE": str(self.key)})
        return subprocess.run([sys.executable, str(ROOT / "scripts/check_instance.py"), *args], capture_output=True, text=True,
                              env=env, timeout=300, cwd=ROOT)

    @property
    def key(self):
        return instance.secrets_dir(self.inst) / "test-age-key.txt"

    def test_a_tenant_without_a_usable_fake_is_skipped_naming_the_key_only(self):
        render = self.tmp / "render"
        render.mkdir()
        self.assertEqual(self.py("fakes", str(render / "fake-secrets.json")).returncode, 0)
        fake = json.loads((render / "fake-secrets.json").read_text())
        fake["tenant_secrets"]["ok"]["admin_login"] = self.CANARY  # the example is split: the fakes put it in ok's file
        (render / "fake-secrets.json").write_text(json.dumps(fake))
        r = self.py("start-images", str(render), "--skip", "ok-mcp", "--skip", "ok-files")  # nothing is started
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout, "SKIP: ok: no usable fake for ok_admin_login\n")
        self.assertNotIn(self.CANARY, r.stdout + r.stderr)

    @unittest.skipUnless(tenant_test_vars.home_example(), "needs the home example, which the home repo holds")
    def test_the_rules_moved_from_the_owners_values_fail_a_broken_instance(self):
        shutil.rmtree(self.inst)
        shutil.copytree(tenant_test_vars.home_example(), self.inst)  # the rules read the home peers' values
        main, policy = instance.vars_dir(self.inst) / "main.yml", instance.policy_file(self.inst)
        cases = ((main, 'backup_host_known_hosts: "backup.ts.', 'backup_host_known_hosts: "other.ts.',
                  "edge-backup-test.py", "Structure.test_known_hosts_is_pinned"),
                 (policy, '"accept": ["tag:app:3000", ', '"accept": [',
                  "gatus-config-test.py", "Gatus.test_probed_ports_are_ones_the_edge_may_reach_on_both_tags"))
        for path, old, new, suite, ids in cases:
            with self.subTest(ids):
                text = path.read_text()
                self.assertEqual(self.rules(suite, ids).returncode, 0)
                self.assertEqual(text.count(old), 1)
                path.write_text(text.replace(old, new))
                r = self.rules(suite, ids)
                path.write_text(text)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)


class Inventory(RealModel):
    def test_tenants_and_links(self):
        self.assertEqual([t["name"] for t in self.m["tenants"]], ["ok", "ok-mcp", "ok-files"])
        self.assertEqual([lk["name"] for lk in self.m["links"]], ["core-smtp"])
        self.assertEqual([g["name"] for g in self.m["role_groups"]], ["ok-admin", "ok-member", "ok-mcp-reader"])

    def test_the_bump_matrix_follows_the_registry(self):
        self.assertEqual(tenant_model.bump_matrix(self.v, instance.instance_dir()), [
            {"tenant": "ok", "source": "example/ok", "images": [
                {"name": "api", "pin": "ok_api_image", "repository": "ghcr.io/example/ok-api"},
                {"name": "ui", "pin": "ok_ui_image", "repository": "ghcr.io/example/ok-ui"}]},
            {"tenant": "ok-mcp", "source": "example/ok-mcp", "images": [
                {"name": "app", "pin": "ok_mcp_image", "repository": "ghcr.io/example/ok-mcp"}]},
            {"tenant": "ok-files", "source": "example/ok-files", "images": [
                {"name": "api", "pin": "ok_files_image", "repository": "ghcr.io/example/ok-files"}]},
        ])

    def test_an_enum_setting_renders_its_value_and_refuses_another(self):
        t = next(t for t in self.m["tenants"] if t["name"] == "ok")
        for mode in ("local", "oidc", "both"):
            with self.subTest(mode):
                u = copy.deepcopy(t)
                u["settings"]["auth_mode"] = mode
                self.assertEqual(tenant_model.render(u, SECRETS, VARS)["env"]["ok-api"]["AUTH_MODE"], mode)
        with self.assertRaisesRegex(tenant_model.TenantError, "^ok: setting auth_mode"):
            build_with(registry_edit=lambda v: v["edge_tenants"][0]["settings"].update(auth_mode="none"))

    def test_a_p256_scalar_secret_is_generated(self):  # its shape is the manifest's pattern, where one is declared
        self.assertIn({"key": "ok_vapid_private_key", "kind": "p256_scalar", "params": {}}, self.m["generated_secrets"])
        self.assertIn("ok_vapid_private_key", tenant_model.secret_keys(instance.instance_dir(), self.v))


class LoadVars(unittest.TestCase):
    def test_resolves_cross_references(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "a.yml").write_text('domain: example.com\nzone: "public.{{ domain }}"\n')
            (d / "b.yml").write_text('host: "x.{{ zone }}"\nn: 3\n')
            self.assertEqual(tenant_model.load_vars(d), {"domain": "example.com", "zone": "public.example.com",
                                                         "host": "x.public.example.com", "n": 3})
        finally:
            shutil.rmtree(d)


class ModelHelperCli(unittest.TestCase):
    def test_writes_the_model_to_an_owner_only_file_and_prints_nothing(self):
        root = Path(__file__).resolve().parent.parent
        d = Path(tempfile.mkdtemp())
        try:
            out = d / "model.json"
            r = subprocess.run([sys.executable, str(root / "scripts/tenant_test_vars.py"), "--out", str(out),
                                str(tenant_test_vars.FIXTURE_REGISTRY)], capture_output=True, text=True,
                               env=tenant_test_vars.instance_env())
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
            self.assertIn("tenants", json.loads(out.read_text())["edge_tenant_model"])
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        finally:
            shutil.rmtree(d)

    def test_a_fixture_beside_the_instance(self):
        root = Path(__file__).resolve().parent.parent
        d = Path(tempfile.mkdtemp())
        try:
            out = d / "model.json"
            r = subprocess.run([sys.executable, str(root / "scripts/tenant_test_vars.py"), "--out", str(out), "--beside-real",
                                str(tenant_test_vars.LDAP_FIXTURE_REGISTRY)], capture_output=True, text=True,
                               env=tenant_test_vars.instance_env())
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
            m = json.loads(out.read_text())["edge_tenant_model"]
            self.assertEqual([t["name"] for t in m["tenants"]], ["ok", "ok-mcp", "ok-files", "ok-ldap"])
            self.assertEqual([lk["name"] for lk in m["links"]], ["core-smtp", "ok-ldap-dir"])
        finally:
            shutil.rmtree(d)

    def test_bump_matrix_prints_the_instance_matrix_as_one_line_of_json(self):
        root = Path(__file__).resolve().parent.parent
        r = subprocess.run([sys.executable, str(root / "scripts/tenant_model.py"), "bump-matrix"], capture_output=True,
                           text=True, cwd=tempfile.gettempdir(), env=tenant_test_vars.instance_env())
        self.assertEqual((r.returncode, r.stderr, r.stdout.count("\n")), (0, "", 1))
        self.assertEqual(json.loads(r.stdout),
                         tenant_model.bump_matrix(tenant_model.load_vars(*instance.edge_vars_files()), instance.instance_dir()))

    def test_bump_matrix_names_the_tenant_and_shows_no_traceback(self):
        root = Path(__file__).resolve().parent.parent
        d = Path(tempfile.mkdtemp())
        try:
            inst = d / instance.DEFAULT  # the copy's scripts resolve their default instance under d
            shutil.copytree(instance.inventory_dir(), instance.inventory_dir(inst))
            shutil.copytree(instance.tenants_dir(), instance.tenants_dir(inst))
            shutil.copy(instance.core_versions(), d / instance.core_versions().relative_to(instance.ROOT))
            shutil.copytree(root / "schemas", d / "schemas")
            shutil.copytree(root / "roles/stack/templates", d / "roles/stack/templates")
            shutil.copytree(root / "scripts", d / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
            registry = instance.registry_file(inst)
            registry.write_text(registry.read_text().replace("    source: example/ok-files\n", "", 1))
            r = subprocess.run([sys.executable, str(d / "scripts/tenant_model.py"), "bump-matrix"], capture_output=True, text=True,
                               env=child_env())
            self.assertEqual((r.returncode, r.stdout, r.stderr), (1, "", "ok-files: source is missing\n"))
        finally:
            shutil.rmtree(d)


LDAP_SECRETS = {"ok_ldap_internal_api_token": "t" * 40, "lldap_bind_password_ok_ldap": "b" * 48, "lldap_ldaps_ca_crt": PEM}
LDAP_ENV = {"LDAP_URL": "ldaps://lldap:6360", "LDAP_BASE_DN": "dc=example,dc=test",
            "LDAP_BIND_DN": "uid=svc-ok-ldap,ou=people,dc=example,dc=test", "LDAP_BIND_PASSWORD": "b" * 48,
            "LDAP_CA_FILE": "/etc/ssl/ldap-ca.pem"}


def build_ldap(manifest_edit=None, registry_edit=None, tenant_name="ok-ldap", model=tenant_model.build):
    return build_with(tenant_name, manifest_edit=manifest_edit, registry_edit=registry_edit, model=model, vars=LDAP_VARS)


def ldap_tenant(m):
    return next(t for t in m["tenants"] if t["name"] == "ok-ldap")


class DirectoryLdap(unittest.TestCase):
    """`ldap: true`: the tenant's service `api` gets LDAP_* and the directory's CA, on a link the core's lldap joins."""

    @classmethod
    def setUpClass(cls):
        cls.m = tenant_model.build(LDAP_VARS, FIXTURES)
        cls.t = ldap_tenant(cls.m)

    def refused(self, pattern, manifest_edit=None, registry_edit=None, tenant_name="ok-ldap"):
        with self.assertRaisesRegex(tenant_model.TenantError, pattern):
            build_ldap(manifest_edit, registry_edit, tenant_name)

    def test_the_schema_key_is_a_top_level_boolean(self):
        schema = json.loads((ROOT / "schemas/tenant-manifest.schema.json").read_text())
        self.assertEqual(schema["properties"]["ldap"], {"type": "boolean"})
        for bad in ("yes", 1, {"service": "api"}):
            with self.subTest(bad=bad):
                self.refused(r"^ok-ldap: ldap: ", lambda m, bad=bad: m.update(ldap=bad))

    def test_only_the_api_gets_the_five_values_and_the_ca_file(self):
        out = tenant_model.render(self.t, LDAP_SECRETS, LDAP_VARS)
        self.assertEqual({k: v for k, v in out["env"]["ok-ldap-api"].items() if k.startswith("LDAP_")}, LDAP_ENV)
        self.assertEqual([k for k in out["env"]["ok-ldap-ui"] if k.startswith("LDAP_")], [])
        self.assertEqual(out["files"], [{"path": "files/api/ldap-ca.pem", "content": PEM, "uid": 10001, "mode": "0444",
                                         "service": "ok-ldap-api"}])
        api = self.t["services"][0]
        self.assertEqual(api["files"], [{"path": "/etc/ssl/ldap-ca.pem", "source": "files/api/ldap-ca.pem", "secret": None,
                                         "key": "lldap_ldaps_ca_crt", "uid": 10001, "mode": "0444"}])
        self.assertEqual(tenant_model.secret_problems(self.t, LDAP_SECRETS, LDAP_VARS), [])

    def test_the_link_is_the_cores_with_no_fixed_address(self):
        self.assertIn({"name": "ok-ldap-dir", "network": "edge_ok-ldap-dir", "subnet": "172.16.201.80/28",
                       "ip_range": "172.16.201.80/29", "core_service": "lldap", "tenant": "ok-ldap", "service": "ok-ldap-api",
                       "address": None}, self.m["links"])
        api, ui = self.t["services"]
        self.assertEqual(api["links"], [{"name": "ok-ldap-dir", "network": "edge_ok-ldap-dir", "address": None}])
        self.assertEqual((api["addresses"], api["gw_priority"]), ({}, 1))
        self.assertEqual((ui["links"], ui["gw_priority"]), ([], None))

    def test_the_account_its_key_and_the_ldaps_set(self):
        self.assertEqual(self.m["ldap_accounts"], [{"tenant": "ok-ldap", "name": "svc-ok-ldap", "email": "svc-ok-ldap@ldap.invalid",
                                                     "key": "lldap_bind_password_ok_ldap"}])
        self.assertEqual((self.m["ldap_account_prefix"], self.m["ldap_marker_domain"]), ("svc-", "ldap.invalid"))
        self.assertEqual(self.m["ldaps"], {"host": "lldap", "port": 6360, "key_names": {
            "ca_crt": "lldap_ldaps_ca_crt", "server_crt": "lldap_ldaps_server_crt", "server_key": "lldap_ldaps_server_key"},
            "required": [{"key": "lldap_bind_password_ok_ldap", "tenants": ["ok-ldap"], "pem": False},
                         *({"key": f"lldap_ldaps_{m}", "tenants": ["ok-ldap"], "pem": True} for m in ("ca_crt", "server_crt", "server_key"))]})
        self.assertEqual(self.m["ldap_groups"], ["ok-ldap"])  # the access group: ok-ldap has no OIDC client
        self.assertIn({"key": "lldap_bind_password_ok_ldap", "kind": "token", "params": {"length": 48}}, self.m["generated_secrets"])
        self.assertEqual([g for g in self.m["generated_secrets"] if g["kind"] == "tls_set" and g["key"] == "lldap_ldaps"],
                         [{"key": "lldap_ldaps", "kind": "tls_set", "params": {"server_name": "lldap"}}])
        keys = tenant_model.secret_keys(FIXTURES, LDAP_VARS)
        self.assertLessEqual({"lldap_bind_password_ok_ldap", "lldap_ldaps_ca_crt", "lldap_ldaps_ca_key", "lldap_ldaps_server_crt",
                              "lldap_ldaps_server_key"}, keys)

    def test_without_an_ldap_tenant_nothing_of_it_exists(self):
        m = tenant_model.build(VARS, FIXTURES)
        self.assertEqual((m["ldaps"], m["ldap_accounts"], m["ldap_groups"]), (None, [], []))
        self.assertFalse([g for g in m["generated_secrets"] if g["key"].startswith("lldap_")])
        self.assertFalse({k for k in tenant_model.secret_keys(FIXTURES, VARS) if k.startswith("lldap_")})
        self.assertEqual(build_ldap(lambda mf: mf.update(ldap=False), lambda v: v["edge_links"].pop())["ldaps"], None)

    def test_a_tenant_with_an_oidc_client_already_has_its_access_group(self):
        def both(m):
            m["ldap"] = True
        def link(v):
            v["edge_links"].append({"name": "ok-dir", "subnet": "172.16.201.96/28", "core_service": "lldap", "tenant": "ok"})
        m = build_ldap(both, link, tenant_name="ok")
        self.assertEqual(m["ldap_groups"], ["ok-ldap"])
        self.assertIn("ok", m["sso_groups"])
        self.assertEqual([a["name"] for a in m["ldap_accounts"]], ["svc-ok", "svc-ok-ldap"])

    def test_the_api_service_is_required_and_started(self):
        def rename(m):
            m["services"]["app"] = m["services"].pop("api")
            m["services"]["ui"]["env"]["API_BASE_URL"] = "http://${service.app.host}:8080"
        self.refused(r"^ok-ldap: ldap: the manifest has no started service api", rename)
        self.refused(r"^ok-ldap: ldap: the manifest has no started service api", lambda m: m["services"]["api"].update(profile="x"))

    def test_the_manifest_cannot_set_the_five_values(self):
        for name in LDAP_ENV:
            with self.subTest(name):
                self.refused(rf"^ok-ldap: service api: env {name} is the platform's for ldap$",
                             lambda m, name=name: m["services"]["api"]["env"].update({name: "x"}))
        self.refused(r"^ok-ldap: services\.ui\.env\.X: unknown reference \$\{ldap\.bind_password\}$",
                     lambda m: m["services"]["ui"]["env"].update(X="${ldap.bind_password}"))

    def test_the_ca_path_and_file_name_are_the_platforms(self):
        def at(path):
            def edit(m):
                m["secrets"]["ca"] = {"source": "owner"}
                m["services"]["api"]["files"] = [{"path": path, "secret": "ca", "uid": 10001, "mode": "0444"}]
            return edit
        self.refused(r"^ok-ldap: service api: file /etc/ssl/ldap-ca\.pem is the platform's for ldap$", at("/etc/ssl/ldap-ca.pem"))
        self.refused(r"^ok-ldap: service api: two secret files share a file name$", at("/other/ldap-ca.pem"))

    def test_the_directory_link_matches_ldap(self):
        self.refused(r"^ok-ldap: ldap: no edge_links entry with core_service lldap names this tenant$",
                     registry_edit=lambda v: v["edge_links"].pop())
        self.refused(r"^link ok-ldap-dir: tenant ok-ldap does not set ldap$", lambda m: m.pop("ldap"))
        self.refused(r"^link ok-ldap-dir2: ok-ldap already has a directory link$", registry_edit=lambda v: v["edge_links"].append(
            {"name": "ok-ldap-dir2", "subnet": "172.16.201.96/28", "core_service": "lldap", "tenant": "ok-ldap"}))
        self.refused(r"^registry: edge_links\.1: ", registry_edit=lambda v: v["edge_links"][1].update(address="172.16.201.90"))
        self.refused(r"^registry: edge_links\.1: ", registry_edit=lambda v: v["edge_links"][1].update(provides="smtp"))
        self.refused(r"^registry: edge_links\.0: ", registry_edit=lambda v: v["edge_links"][0].pop("address"))
        self.refused(r"^link ok-ldap-dir: subnet 172\.16\.201\.64/28 overlaps|^ok-ldap: subnet 172\.16\.201\.64/28 overlaps",
                     registry_edit=lambda v: v["edge_links"][1].update(subnet="172.16.201.64/28"))
        self.refused(r"^link ok-ldap: network name ok-ldap is link ok-ldap and the network of tenant ok-ldap$",
                     registry_edit=lambda v: v["edge_links"][1].update(name="ok-ldap"))

    def test_the_bind_user_keeps_out_of_the_account_namespace(self):
        self.refused(r"^registry: authelia_ldap_bind_user svc-x is in the directory accounts' namespace \(svc-\)$",
                     registry_edit=lambda v: v.update(authelia_ldap_bind_user="svc-x"))

    def test_a_base_dn_an_env_file_cannot_carry_is_refused(self):
        for bad in ("dc=it's,dc=x", "dc=a\\,b"):
            with self.subTest(bad=bad):
                self.refused(r"^ok-ldap: lldap_base_dn holds a character an env file cannot carry",
                             registry_edit=lambda v, bad=bad: v.update(lldap_base_dn=bad))

    def test_the_keys_are_claimed(self):
        self.refused(r"^ok: SOPS key lldap_bind_password_ok_ldap is already claimed by ok-ldap$|"
                     r"^ok-ldap: SOPS key lldap_bind_password_ok_ldap is already claimed by ok$",
                     registry_edit=lambda v: v["edge_tenants"][0]["secret_keys"].update(admin_username="lldap_bind_password_ok_ldap"))
        for key in ("lldap_ldaps_ca_crt", "lldap_ldaps_server_key"):  # reserved even with no LDAP tenant
            with self.subTest(key), self.assertRaisesRegex(tenant_model.TenantError, rf"^ok: SOPS key {key} is already claimed by the core"):
                build_with(registry_edit=lambda v, key=key: v["edge_tenants"][0]["secret_keys"].update(admin_username=key))

    def test_secret_problems_name_the_keys(self):
        for drop, needle in (("lldap_bind_password_ok_ldap", "secret lldap_bind_password_ok_ldap is missing"),
                             ("lldap_ldaps_ca_crt", "secret lldap_ldaps_ca_crt is missing")):
            with self.subTest(drop):
                s = {k: v for k, v in LDAP_SECRETS.items() if k != drop}
                self.assertIn(needle, tenant_model.secret_problems(self.t, s, LDAP_VARS))
        self.assertIn("secret lldap_ldaps_ca_crt is not a PEM",
                      tenant_model.secret_problems(self.t, LDAP_SECRETS | {"lldap_ldaps_ca_crt": "x"}, LDAP_VARS))
        bad = tenant_model.secret_problems(self.t, LDAP_SECRETS | {"lldap_bind_password_ok_ldap": "it's"}, LDAP_VARS)
        self.assertEqual(bad, ["lldap_bind_password_ok_ldap holds a character an env file cannot carry (', \\, CR or LF)"])
        with self.assertRaisesRegex(tenant_model.TenantError, r"^ok-ldap: secret lldap_ldaps_ca_crt is missing$"):
            tenant_model.render(self.t, {k: v for k, v in LDAP_SECRETS.items() if k != "lldap_ldaps_ca_crt"}, LDAP_VARS)

    def test_the_account_fits_lldaps_user_columns(self):
        self.assertEqual(tenant_model.LLDAP_USER_ID_MAX, 255)
        longest = "a" + "-b" * 15 + "c"  # 32 characters, the schema's longest tenant name
        self.assertLessEqual(len(tenant_model.ldap_account(longest)["email"]), tenant_model.LLDAP_USER_ID_MAX)
        from unittest import mock
        with mock.patch.object(tenant_model, "LLDAP_USER_ID_MAX", 20):
            self.refused(r"^ok-ldap: ldap: directory account svc-ok-ldap or its email is longer than lldap's 20 characters$")

    def test_the_ldaps_set_is_the_reserved_core_set(self):
        self.assertEqual(set(tenant_model._ldaps_keys().values()), set(tenant_model.core_secret_keys.LDAPS_KEYS))

    def test_the_account_name_and_marker_come_from_one_place(self):
        import sso_sync
        self.assertEqual(tenant_model.ldap_account("ok-ldap"), {"name": "svc-ok-ldap", "email": "svc-ok-ldap@ldap.invalid"})
        self.assertNotIn("svc-", Path(sso_sync.__file__).read_text())  # the sync gets the prefix and domain as arguments
        self.assertNotIn("ldap.invalid", Path(sso_sync.__file__).read_text())


if __name__ == "__main__":
    unittest.main()

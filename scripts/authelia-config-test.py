#!/usr/bin/env python3
"""Renders Authelia's configuration, the SSO env files, their pre-write assertions and the compose services from the prod
instance's group_vars plus fake secrets, and checks them against the SSO spec (§ 4.1, § 4.4–4.6, § 4.8, § 4.10)."""
import base64
import json
import re
import shutil
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import init_secrets  # noqa: E402
import instance  # noqa: E402
import secret_keys  # noqa: E402
import tenant_model  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, isolate, flag  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

TEMPLATE = ROOT / "roles/stack/templates/authelia-config.yml.j2"
ENV_NAMES = ["EDGE_SESSION_SECRET", "EDGE_STORAGE_ENCRYPTION_KEY", "EDGE_RESET_PASSWORD_JWT_SECRET", "EDGE_OIDC_HMAC_SECRET",
             "EDGE_LDAP_BIND_PASSWORD", "EDGE_SMTP_PASSWORD"]
SENDER = "Authelia <auth@example.com>"
JWKS_TEMPLATE = '{{ env "EDGE_OIDC_JWKS_KEY_B64" | b64dec | mindent 10 "|" | msquote }}'
CLAUDE_CALLBACKS = ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"]


VARS_ENV = jinja2.Environment(undefined=jinja2.StrictUndefined)


def resolve(v, ctx):  # nested too: the client registry's items reference hostnames
    if isinstance(v, str):
        return VARS_ENV.from_string(v).render(**ctx)
    if isinstance(v, list):
        return [resolve(x, ctx) for x in v]
    if isinstance(v, dict):
        return {k: resolve(x, ctx) for k, x in v.items()}
    return v


class Lazy(dict):
    """An inventory value that reads edge_secrets or tenant_secrets, templated on each read as Ansible does (sso_smtp)."""

    def __init__(self, raw, ctx):
        super().__init__(raw)
        self.ctx = ctx

    def __getitem__(self, key):
        raw = super().__getitem__(key)
        expr = re.fullmatch(r"\{\{\s*(.*?)\s*\}\}", raw) if isinstance(raw, str) else None
        try:  # a lone expression keeps its type; a missing secret is undefined, so `is defined` fails the assert
            return VARS_ENV.compile_expression(expr.group(1), undefined_to_none=False)(**self.ctx) if expr else resolve(raw, self.ctx)
        except jinja2.UndefinedError:
            return jinja2.StrictUndefined(name=f"sso_smtp.{key}")


def load_raw():
    raw = {}
    for f in instance.edge_vars_files():
        raw.update(yaml.safe_load(f.read_text()) or {})
    return raw


def load_vars():
    raw = load_raw()
    resolved = dict(raw)
    for _ in range(10):
        nxt = {k: v if k in LAZY_KEYS else resolve(v, resolved) for k, v in resolved.items()}
        if nxt == resolved:
            break
        resolved = nxt
    return resolved


def with_secrets(vars, s):
    assert LAZY_KEYS - {"usage_report"} == {"sso_smtp"}, f"inventory keys reading secrets: {sorted(LAZY_KEYS)}; only sso_smtp is wrapped"
    # As roles/secrets_load sets them: a tenant's keys only in its own file, under their names there
    # (the files follow the instance's own model, whatever model a test renders with).
    owned = {flat: (t["name"], n) for t in V["edge_tenant_model"]["tenants"] for flat, n in tenant_model.owned_keys(t).items()}
    tenants: dict = {}
    for flat, (t, n) in owned.items():
        if flat in s:
            tenants.setdefault(t, {})[n] = s[flat]
    ctx = {**vars, "edge_secrets": {k: v for k, v in s.items() if k not in owned}, "tenant_secrets": tenants}
    ctx["sso_smtp"] = Lazy(vars["sso_smtp"], ctx)
    return ctx


LAZY_KEYS = {k for k, v in load_raw().items() if re.search(r"(edge|tenant)_secrets", json.dumps(v))}  # left to with_secrets
def flat_key(read):
    """The flat key a secret read names: edge_secrets.<key>, or tenant_secrets['<tenant>'].<name> as <tenant>_<name>."""
    t = secret_keys.TENANT_READ.fullmatch(read)
    return f"{(t[1] or t[2]).replace('-', '_')}_{t[3]}" if t else read.removeprefix("edge_secrets.")


# The sender map sso_smtp reads, holding one fake sender.
_SENDER_AT = re.fullmatch(r"\{\{\s*(\w+_secrets\S+)\.([\w-]+)\.default_sender\s*\}\}", load_raw()["sso_smtp"]["sender"])
SMTP_FAKE = {flat_key(_SENDER_AT[1]): {_SENDER_AT[2]: {"senders": [SENDER], "default_sender": SENDER}}}
V = tenant_test_vars.with_model(load_vars())
# trim_blocks as Ansible's template module; b64encode as Ansible's filter.
ENV = jinja2.Environment(undefined=jinja2.StrictUndefined, trim_blocks=True)
ENV.filters["b64encode"] = lambda s: base64.b64encode(s.encode()).decode()
ENV.tests["match"] = lambda value, pattern: re.match(pattern, value) is not None  # Ansible's `match` test
ENV.filters["from_json"] = json.loads
ENV.filters["to_json"] = json.dumps
ENV.filters["zip"] = lambda a, *b: list(zip(a, *b))  # Ansible's zip and extract filters
ENV.filters["extract"] = lambda key, container: container[key]
CLIENT_KEYS = [c["key"] for c in V["authelia_oidc_clients"] + V["edge_tenant_model"]["oidc_clients"] if "key" in c]


def fake_secrets():
    s = {k: f"$pbkdf2-sha512$310000$fakesalt{i}$fakedigest{i}" for i, k in enumerate(CLIENT_KEYS)}
    for k in ("authelia_session_secret", "authelia_storage_encryption_key", "authelia_reset_password_jwt_secret",
              "authelia_oidc_hmac_secret", "authelia_ldap_bind_password", "authelia_oidc_jwks_key"):
        s[k] = f"fake-{k}-value"
    for k in init_secrets.OIDC_CLIENT_KEYS:
        s[k] = f"fake-{k}-plaintext"
    return s


def render(s=None, vars=None):
    secrets_ = {**SMTP_FAKE, **(fake_secrets() if s is None else s)}
    return ENV.from_string(TEMPLATE.read_text()).render(**with_secrets(V if vars is None else vars, secrets_), ansible_managed="test")


def parse(text):
    """Authelia's own templates are not YAML; each becomes the scalar ENV:<name> for parsing."""
    return yaml.safe_load(re.sub(r'\{\{ env "(EDGE_[A-Z0-9_]+)"[^}]*\}\}', r"ENV:\1", text))


TEXT = render()
C = parse(TEXT)
OIDC = C["identity_providers"]["oidc"]
CLIENTS = {c["client_id"]: c for c in OIDC["clients"]}
AUTH = V["authelia_public_hostname"]


class Portal(unittest.TestCase):
    def test_portal_and_cookie_follow_the_public_name(self):
        self.assertEqual(AUTH, f"auth.{V['public_zone']}")
        self.assertEqual(C["session"]["cookies"], [{
            "domain": V["public_zone"], "authelia_url": f"https://{AUTH}", "name": "authelia_session",
            "expiration": "1h", "inactivity": "15m", "remember_me": "720h"}])
        self.assertEqual(C["session"]["secret"], "ENV:EDGE_SESSION_SECRET")
        self.assertNotIn("redis", C["session"])  # in-memory sessions

    def test_access_control_has_the_one_portal_rule(self):
        self.assertEqual(C["access_control"], {"default_policy": "deny", "rules": [
            {"domain": AUTH, "policy": "two_factor", "subject": "group:sso_people"}]})

    def test_authelias_oidc_limits_match_the_backchannel_zone(self):
        limits = C["server"]["endpoints"]["rate_limits"]
        names = {f"openid_connect_{n}" for n in ("token", "revocation", "userinfo", "introspection", "pushed_authorization_request")}
        self.assertEqual(set(limits), names)  # no reset-password, second-factor or session-elevation key: pinned defaults
        zone = V["ratelimit"]["authelia_backchannel"]
        self.assertEqual((zone["events"], zone["window"]), (600, "1m"))
        for name in names:
            self.assertEqual(limits[name], {"buckets": [{"period": zone["window"], "requests": zone["events"]}]}, name)
        self.assertEqual(list(C["server"]["endpoints"]), ["rate_limits"])

    def test_the_image_healthcheck_is_disabled(self):
        self.assertIs(C["server"]["disable_healthcheck"], True)
        self.assertEqual(C["server"]["address"], "tcp://0.0.0.0:9091/")
        self.assertEqual(set(C["server"]), {"address", "disable_healthcheck", "endpoints"})

    def test_policies_deny_by_default_and_require_two_factor(self):
        self.assertNotIn("one_factor", TEXT)
        self.assertNotIn("bypass", TEXT)
        for name, policy in OIDC["authorization_policies"].items():
            self.assertEqual(policy, {"default_policy": "deny", "rules": [{"policy": "two_factor", "subject": f"group:{name}"}]}, name)

    def test_regulation_matches_the_spec(self):
        self.assertEqual(C["regulation"], {"modes": ["user"], "max_retries": 3, "find_time": "2m", "ban_time": "5m"})

    def test_password_reset_and_elevated_session(self):
        self.assertNotIn("password_reset", C["authentication_backend"])  # 4.39.28 default: reset on
        self.assertEqual(C["identity_validation"], {
            "reset_password": {"jwt_lifespan": "1h", "jwt_secret": "ENV:EDGE_RESET_PASSWORD_JWT_SECRET"},
            "elevated_session": {"require_second_factor": True}})

    def test_ldap_logs_in_by_uid_only_and_only_sso_people(self):
        dn = V["lldap_base_dn"]
        self.assertEqual(dn, "dc=example,dc=com")
        self.assertEqual(C["authentication_backend"]["ldap"], {
            "implementation": "lldap", "address": "ldap://lldap:3890", "base_dn": dn,
            "users_filter": f"(&({{username_attribute}}={{input}})(objectClass=person)(memberOf=cn=sso_people,ou=groups,{dn}))",
            "user": f"uid={V['authelia_ldap_bind_user']},ou=people,{dn}", "password": "ENV:EDGE_LDAP_BIND_PASSWORD"})
        self.assertEqual((V["authelia_ldap_bind_user"], V["authelia_ldap_bind_email"]), ("authelia", "authelia@ldap.invalid"))
        self.assertNotIn("mail_attribute", TEXT)  # lldap's default username attribute (uid) stands; no login by email
        self.assertNotIn("file", C["authentication_backend"])

    def test_lifespans(self):
        self.assertEqual(OIDC["lifespans"], {"access_token": "1h", "refresh_token": "720h",
                                             "custom": {"ok-mcp-claude": {"access_token": "5m", "refresh_token": "720h"}}})
        self.assertEqual({i: c["lifespan"] for i, c in CLIENTS.items() if "lifespan" in c}, {"ok-mcp-claude": "ok-mcp-claude"})


class Clients(unittest.TestCase):
    @tenant_test_vars.home_only
    def test_clients_match_the_spec_table(self):
        app, staging, zone = V["public_app_hostname"], V["staging_public_hostname"], V["public_zone"]
        hooks = f"ok-mcp.{zone}"
        rw = ["app.read", "app.write", "offline_access"]
        web = {"app-web": ("app", f"https://{app}/api/auth/sso/callback"),
               "app-staging-web": ("app-staging", f"https://{staging}/api/auth/sso/callback")}
        mcp = {"app-mcp-claude": ("app", rw, f"https://{app}/agent"),
               "app-staging-mcp-claude": ("app-staging", rw, f"https://{staging}/agent"),
               "app-mcp-claude-ro": ("app", ["app.read", "offline_access"], f"https://{app}/agent"),
               "app-staging-mcp-claude-ro": ("app-staging", ["app.read", "offline_access"], f"https://{staging}/agent"),
               "ok-mcp-claude": ("ok-mcp", ["ok-mcp", "offline_access"], f"https://{hooks}/mcp")}
        self.assertEqual(list(CLIENTS), [c["client_id"] for c in OIDC["clients"]])  # no duplicate id
        # ok and ok-mcp-claude-roles ask for groups (TenantModel); beszel, which the stack requires, has its own test below.
        self.assertEqual(set(CLIENTS), set(web) | set(mcp) | {"ok", "ok-mcp-claude-roles", "beszel"})
        self.assertEqual(len(CLIENTS), 10)
        common = {"consent_mode": "explicit", "require_pkce": True, "pkce_challenge_method": "S256"}
        hashes = fake_secrets()
        for cid, (group, redirect) in web.items():
            key = f"authelia_client_secret_{cid.replace('-', '_')}_pbkdf2"
            self.assertEqual(CLIENTS[cid], {"client_id": cid, "authorization_policy": group, **common, "public": False,
                                            "client_secret": hashes[key], "token_endpoint_auth_method": "client_secret_basic",
                                            "redirect_uris": [redirect], "scopes": ["openid", "profile", "email"],
                                            "grant_types": ["authorization_code"], "claims_policy": "web"}, cid)
        for cid, (group, scopes, audience) in mcp.items():
            extra = {"lifespan": "ok-mcp-claude"} if cid == "ok-mcp-claude" else {}
            self.assertEqual(CLIENTS[cid], {"client_id": cid, "authorization_policy": group, **common, "public": True,
                                            "token_endpoint_auth_method": "none", "redirect_uris": CLAUDE_CALLBACKS,
                                            "scopes": scopes, "audience": [audience], "requested_audience_mode": "implicit",
                                            "access_token_signed_response_alg": "RS256",
                                            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], **extra}, cid)
        self.assertEqual(OIDC["claims_policies"]["web"], {"id_token": ["email", "preferred_username"]})  # the groups ones: TenantModel
        self.assertNotIn("client_credentials", TEXT)
        self.assertFalse(re.search(r"localhost|127\.0\.0\.1|\[::1\]|http://", TEXT.split("clients:", 1)[1]))

    def test_every_client_group_is_declared_and_every_app_group_is_used(self):
        groups = V["sso_groups"] + V["edge_tenant_model"]["sso_groups"]
        self.assertEqual(len(groups), len(set(groups)), groups)
        self.assertEqual((V["sso_groups"][0], V["edge_tenant_model"]["sso_groups"]), ("sso_people", ["ok", "ok-mcp"]))
        # monitor: the Beszel client's group, which the stack requires; the home example's app clients add theirs.
        self.assertLessEqual({"monitor", *(["app", "app-staging"] if tenant_test_vars.HOME else [])}, set(V["sso_groups"]))
        apps = set(groups) - {"sso_people"}
        self.assertEqual({c["group"] for c in V["authelia_oidc_clients"] + V["edge_tenant_model"]["oidc_clients"]}, apps)
        self.assertEqual(set(OIDC["authorization_policies"]), apps)
        self.assertEqual({c["authorization_policy"] for c in CLIENTS.values()}, apps)

    @unittest.skipIf(tenant_test_vars.is_example() or not any(c["kind"] == "web" for c in V["authelia_oidc_clients"]),
                     "init_secrets names the owner's core web clients until stage 3 Task 3; "
                     "scripts/check-instance.sh runs this on an instance that has them")
    def test_the_client_keys_match_init_secrets(self):
        self.assertEqual(sorted(CLIENT_KEYS), sorted(f"{k}_pbkdf2" for k in init_secrets.OIDC_CLIENT_KEYS))
        self.assertEqual({c["id"] for c in V["authelia_oidc_clients"] if "key" in c},
                         {c["id"] for c in V["authelia_oidc_clients"] if c["kind"] == "web"})

    def test_confidential_clients_read_their_hash_through_the_registry(self):
        for value in (fake_secrets()[k] for k in CLIENT_KEYS):
            self.assertEqual(TEXT.count(value), 1, value)
        source = TEMPLATE.read_text()
        self.assertIn("{% for client in authelia_oidc_clients %}", source)
        self.assertEqual(re.findall(r"edge_secrets[.\[][^ }]*", source), ["edge_secrets[client.key]"])  # EDGE-08
        self.assertTrue(set(CLIENT_KEYS) <= secret_keys.used_keys())


class Secrets(unittest.TestCase):
    def test_no_secret_value_is_rendered_and_every_env_template_is_literal(self):
        for k, value in fake_secrets().items():
            if k not in CLIENT_KEYS:
                self.assertNotIn(value, TEXT, k)
        for name in ENV_NAMES:
            self.assertEqual(TEXT.count(f"'{{{{ env \"{name}\" }}}}'"), 1, name)
        self.assertEqual(TEXT.count(JWKS_TEMPLATE), 1)
        self.assertIn(f"        key: {JWKS_TEMPLATE}\n", TEXT)  # mindent 10: the key's value sits two columns deeper
        self.assertEqual(sorted(set(re.findall(r'env "([A-Z0-9_]+)"', TEXT))), sorted(ENV_NAMES + ["EDGE_OIDC_JWKS_KEY_B64"]))
        self.assertNotIn("AUTHELIA_", TEXT.replace("X_AUTHELIA_CONFIG_FILTERS", ""))  # AUTHELIA_* names map to config keys
        self.assertEqual(OIDC["hmac_secret"], "ENV:EDGE_OIDC_HMAC_SECRET")
        self.assertEqual(C["storage"]["encryption_key"], "ENV:EDGE_STORAGE_ENCRYPTION_KEY")
        self.assertEqual(OIDC["jwks"], [{"algorithm": "RS256", "key": "ENV:EDGE_OIDC_JWKS_KEY_B64"}])

    def test_the_notifier_submits_to_the_linked_tenant_over_starttls(self):
        [link] = V["edge_tenant_model"]["links"]  # the address and name the tenant's listener binds and presents
        tenant = next(t for t in V["edge_tenant_model"]["tenants"] if t["name"] == link["tenant"])
        self.assertEqual((link["core_service"], link["tenant"]), ("authelia", "ok-files"))
        self.assertEqual(C["notifier"], {"disable_startup_check": True, "smtp": {
            "address": f"submission://{link['address']}:9203", "username": "authelia",
            "password": "ENV:EDGE_SMTP_PASSWORD", "sender": SENDER,
            "tls": {"server_name": tenant["secrets"]["smtp_tls"]["server_name"], "minimum_version": "TLS1.2"}}})
        self.assertNotIn("filesystem", C["notifier"])

    def test_notifier_reads_only_sso_smtp(self):
        [link] = V["edge_tenant_model"]["links"]
        self.assertNotIn(link["tenant"], TEMPLATE.read_text().lower())
        other = {**V, "sso_smtp": {**V["sso_smtp"], "address": "192.0.2.10", "port": 2525}}
        self.assertEqual(parse(render(vars=other))["notifier"]["smtp"]["address"], "submission://192.0.2.10:2525")
        for name, read in ((AUTHELIA_ENV_TASK, "{{ sso_smtp.password }}"), (CA_TASK, "{{ sso_smtp.ca_crt }}")):
            self.assertIn(read, yaml.safe_dump(find_task(TASKS, name)["ansible.builtin.copy"]), name)
        core = [p for p in sorted((ROOT / "roles/stack").rglob("*")) if p.is_file()]  # the CA is named after the link
        self.assertEqual([str(p.relative_to(ROOT)) for p in core if link["tenant"] in p.read_text().lower()], [])
        self.assertTrue(set(SMTP_KEYS) <= secret_keys.used_keys())  # EDGE-08: sso_smtp reads them from tenant_secrets

    def test_the_sender_is_the_one_sso_smtp_names(self):
        other = "Auth <other@example.com>"
        text = render({**fake_secrets(), "ok_files_senders": {"a": {"senders": [other], "default_sender": other}}})
        self.assertEqual(parse(text)["notifier"]["smtp"]["sender"], other)

    def test_the_ca_is_trusted_from_the_config_mount(self):
        self.assertEqual(C["certificates_directory"], "/config/certs")
        task = find_task(TASKS, CA_TASK)
        self.assertEqual({k: task["ansible.builtin.copy"][k] for k in ("dest", "content", "mode")},
                         {"dest": "{{ edge_root }}/authelia/config/certs/authelia-smtp-ca.crt",
                          "content": "{{ sso_smtp.ca_crt }}", "mode": "0644"})
        self.assertIn(task, BLOCK["block"])
        self.assertNotIn("notify", task)
        self.assertIn({"path": "{{ edge_root }}/authelia/config/certs", "mode": "0755"}, find_task(TASKS, "Stack directories")["loop"])
        self.assertEqual(C["storage"]["local"], {"path": "/data/db.sqlite3"})
        self.assertEqual(set(C["storage"]), {"encryption_key", "local"})


# ---------- compose services, env files, volume ownership (Task 5) ----------
PLAIN_KEYS = ["authelia_session_secret", "authelia_storage_encryption_key", "authelia_reset_password_jwt_secret",
              "authelia_oidc_hmac_secret", "authelia_ldap_bind_password", "lldap_jwt_secret", "lldap_key_seed", "lldap_admin_password"]
FAKE_PEM = "-----BEGIN PRIVATE KEY-----\nZmFrZS1qd2tzLWtleQ==\n-----END PRIVATE KEY-----\n"
BLOCK_NAME = "SSO secrets and configuration"
AUTHELIA_ENV_TASK, LLDAP_ENV_TASK, CONFIG_TASK = "Authelia environment", "Lldap environment", "Authelia configuration"
CA_TASK = "SMTP CA for Authelia"
CREATE_TASK, OWNER_TASK = "Create the SSO containers and their volumes", "SSO volumes belong to uid 10001"
PINS = {"authelia_image": "authelia/authelia:4.39.28@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54",
        "lldap_image": "lldap/lldap:v0.6.3-alpine-rootless@sha256:ba2c50930ea998eefd5454aa678a7977448019248b1827da87d330df0b71c284"}


SMTP_KEYS = ["ok_files_app_key_a", "ok_files_smtp_tls_ca_crt", "ok_files_senders"]


def stack_secrets(**over):
    s = fake_secrets() | {k: f"fake-{k}-".ljust(64, "x") for k in PLAIN_KEYS} | {"authelia_oidc_jwks_key": FAKE_PEM}
    s |= SMTP_FAKE | {"ok_files_app_key_a": "fake-ok_files_app_key_a-".ljust(48, "x"),
                      "ok_files_smtp_tls_ca_crt": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}
    s |= over
    return {k: v for k, v in s.items() if v is not None}


def find_task(tasks, name):
    for t in tasks:
        if t.get("name") == name:
            return t
        found = find_task(t.get("block", []), name)
        if found:
            return found
    return None


TASKS = yaml.safe_load((ROOT / "roles/stack/tasks/main.yml").read_text())
BLOCK = find_task(TASKS, BLOCK_NAME) or {}
COMPOSE_TEXT = (ROOT / "roles/stack/templates/compose.yml.j2").read_text()
COMPOSE = yaml.safe_load(ENV.from_string(COMPOSE_TEXT).render(**V, ansible_managed="test"))  # resolves `<<: *hardening`
S = COMPOSE["services"]


def render_env(task_name, s):
    return ENV.from_string(find_task(TASKS, task_name)["ansible.builtin.copy"]["content"]).render(**with_secrets(V, s))


def parse_env(text):
    """Every line is NAME='value' with no quote or line break inside: Compose takes a single-quoted value verbatim."""
    out = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([A-Z][A-Z0-9_]*)='([^'\n]*)'", line)
        if not m:
            raise ValueError(f"not a single-quoted env line: {line.split('=')[0]}")
        out[m.group(1)] = m.group(2)
    return out


def first_failure(s, vars=None):
    """Evaluates the block's assert tasks the way Ansible does: per loop item, conditions in order.
    Returns the rendered fail_msg of the first failing assertion, or None."""
    ctx = with_secrets(V if vars is None else vars, s)
    for t in BLOCK["block"]:
        a = t.get("ansible.builtin.assert")
        if a is None:
            continue
        items = t.get("loop", [None])
        if isinstance(items, str):
            items = ENV.compile_expression(items.strip()[2:-2])(**ctx)
        that = a["that"] if isinstance(a["that"], list) else [a["that"]]
        for item in items:
            for cond in that:
                if not ENV.compile_expression(cond)(**ctx, item=item):
                    return ENV.from_string(a["fail_msg"]).render(**ctx, item=item)
    return None


class Stack(unittest.TestCase):
    def test_services_are_hardened_read_only_and_loopback_only(self):
        hardening = COMPOSE["x-hardening"]
        self.assertEqual((hardening["cap_drop"], hardening["security_opt"]), (["ALL"], ["no-new-privileges:true"]))
        for name, image, env_file, volume in (("authelia", V["authelia_image"], "./authelia/authelia.env", "authelia-data:/data"),
                                              ("lldap", V["lldap_image"], "./lldap/lldap.env", "lldap-data:/data")):
            svc = S[name]
            self.assertEqual({k: svc[k] for k in hardening}, hardening, name)
            self.assertEqual((svc["user"], svc["read_only"], svc["mem_limit"]), ("10001:10001", True, "128m"), name)
            nets = ["authelia", "core-smtp"] if name == "authelia" else ["authelia"]  # core-smtp: its notifier's path to the tenant
            self.assertEqual((svc["image"], svc["env_file"], svc["networks"]), (image, [env_file], nets), name)
            self.assertIn(volume, svc["volumes"], name)
            self.assertNotIn("environment", svc, name)
        self.assertEqual((V["authelia_port"], V["lldap_ui_port"]), (9091, 17170))
        self.assertEqual(S["authelia"]["ports"], ["127.0.0.1:9091:9091"])
        self.assertEqual(S["lldap"]["ports"], ["127.0.0.1:17170:17170"])
        self.assertIn('ports: ["127.0.0.1:{{ authelia_port }}:9091"]', COMPOSE_TEXT)
        self.assertIn('ports: ["127.0.0.1:{{ lldap_ui_port }}:17170"]', COMPOSE_TEXT)
        published = [str(p) for svc in S.values() for p in svc.get("ports", [])]
        self.assertFalse([p for p in published if "3890" in p], published)
        self.assertEqual(S["authelia"]["volumes"], ["./authelia/config:/config:ro", "authelia-data:/data"])
        self.assertEqual(S["lldap"]["volumes"], ["lldap-data:/data"])
        self.assertEqual(S["authelia"]["command"], ["authelia", "--config", "/config/configuration.yml"])
        self.assertEqual(S["authelia"]["depends_on"], {"lldap": {"condition": "service_healthy"}})
        self.assertEqual(COMPOSE["networks"]["authelia"], {})  # not internal: Authelia's startup NTP check goes out
        for name, svc in S.items():
            if name not in ("authelia", "lldap"):
                self.assertNotIn("authelia", svc.get("networks", []), name)
        self.assertIn("authelia-data", COMPOSE["volumes"])
        self.assertIn("lldap-data", COMPOSE["volumes"])

    def test_authelia_has_its_own_health_probe(self):
        ntfy = S["ntfy"]["healthcheck"]
        self.assertEqual(S["authelia"]["healthcheck"], {
            "test": ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:9091/api/health"],
            "interval": ntfy["interval"], "timeout": ntfy["timeout"], "retries": ntfy["retries"]})  # S3
        self.assertEqual(S["lldap"]["healthcheck"], {
            "test": ["CMD", "wget", "-qO-", "http://127.0.0.1:17170/health"],
            "interval": ntfy["interval"], "timeout": ntfy["timeout"], "retries": ntfy["retries"]})
        self.assertIs(C["server"]["disable_healthcheck"], True)

    def test_compose_holds_no_secret(self):
        for k, value in stack_secrets().items():
            self.assertNotIn(value if isinstance(value, str) else json.dumps(value), json.dumps(COMPOSE), k)
        self.assertNotIn("edge_secrets", COMPOSE_TEXT)

    def test_pins_keep_the_quoted_digest_shape_and_have_a_versions_row(self):
        versions = instance.core_versions().read_text()
        docs = (ROOT / "docs/versions.md").read_text()
        for var, pin in PINS.items():
            lines = re.findall(rf"^{var}:.*$", versions, re.M)
            self.assertEqual(lines, [f'{var}: "{pin}"'], var)  # EDGE-01: double quotes, no trailing comment
            self.assertRegex(lines[0], rf'^{var}: ".*@sha256:[0-9a-f]{{64}}"$')
            self.assertEqual(V[var], pin)
            self.assertEqual(len([r for r in docs.splitlines() if r.startswith("|") and f"`{var}`" in r]), 1, var)


class StackAssertions(unittest.TestCase):
    def test_assertions_run_before_any_file_is_written(self):
        self.assertTrue(BLOCK, f"no task named {BLOCK_NAME!r}")
        self.assertIs(BLOCK.get("no_log"), True)
        kinds = [next(iter(set(t) & {"ansible.builtin.assert", "ansible.builtin.copy", "ansible.builtin.template"}))
                 for t in BLOCK["block"]]
        writes = [k for k in kinds if k != "ansible.builtin.assert"]
        self.assertEqual(kinds, ["ansible.builtin.assert"] * (len(kinds) - len(writes)) + writes, kinds)
        self.assertEqual(sorted(writes), ["ansible.builtin.copy"] * 3 + ["ansible.builtin.template"])  # 2 env files, the SMTP CA
        names = [t.get("name") for t in TASKS]
        self.assertLess(names.index(BLOCK_NAME), names.index("Compose file"))
        dirs = find_task(TASKS, "Stack directories")["loop"]
        for d in ({"path": "{{ edge_root }}/authelia", "mode": "0750"}, {"path": "{{ edge_root }}/authelia/config", "mode": "0755"},
                  {"path": "{{ edge_root }}/lldap", "mode": "0750"}):
            self.assertIn(d, dirs)
        self.assertIsNone(first_failure(stack_secrets()))

    def test_each_secret_is_present_a_string_and_free_of_quote_backslash_cr_lf(self):
        for key in PLAIN_KEYS + CLIENT_KEYS:
            good = stack_secrets()[key]
            for bad in (None, "", 7, ["x" * 40], good[:2] + "'" + good[2:], good + "\\", good + "\r", good + "\n", "a\nb" + good):
                msg = first_failure(stack_secrets(**{key: bad}))
                self.assertIsNotNone(msg, (key, repr(bad)))
                self.assertIn(key, msg)
                if isinstance(bad, str) and bad:
                    self.assertNotIn(bad.strip(), msg)

    def test_the_smtp_ca_must_be_a_pem_and_the_sender_fit_its_line(self):
        for bad in (None, 7, "", "not a pem"):
            self.assertEqual(first_failure(stack_secrets(ok_files_smtp_tls_ca_crt=bad)),
                             "sso_smtp.ca_crt is missing or not a PEM certificate", repr(bad))
        sender_msg = "sso_smtp.sender is missing or holds a quote, backslash or line break"
        for bad in ("A'uth <a@example.com>", "Auth\\ <a@example.com>", "Auth <a@example.com>\n", "Auth\r <a@example.com>", 7):
            msg = first_failure(stack_secrets(ok_files_senders={"a": {"senders": [bad], "default_sender": bad}}))
            self.assertEqual(msg, sender_msg, repr(bad))
        for senders in ({}, {"authelia": {}}):
            self.assertEqual(first_failure(stack_secrets(ok_files_senders=senders)), sender_msg, senders)

    def test_the_smtp_password_fits_its_env_line(self):  # EDGE_SMTP_PASSWORD='…' in authelia.env
        msg = "sso_smtp.password is missing, empty, or holds a quote, backslash or line break"
        good = stack_secrets()["ok_files_app_key_a"]
        for bad in (None, "", 7, good[:2] + "'" + good[2:], good + "\\", good + "\r", good + "\n", "a\nb" + good):
            with self.subTest(repr(bad)):
                self.assertEqual(first_failure(stack_secrets(ok_files_app_key_a=bad)), msg)

    def test_the_smtp_password_is_checked_before_authelias_env_file_is_written(self):
        def flat(tasks):
            for t in tasks:
                yield t.get("name")
                yield from flat(t.get("block", []))
        names = list(flat(TASKS))
        check = "Authelia's SMTP password fits a single-quoted env line"
        self.assertEqual(names.count(check), 1)
        self.assertIn("{{ sso_smtp.password }}", find_task(TASKS, AUTHELIA_ENV_TASK)["ansible.builtin.copy"]["content"])
        self.assertLess(names.index(check), names.index(AUTHELIA_ENV_TASK))

    def test_the_jwks_key_must_be_a_pkcs8_pem(self):
        key = "authelia_oidc_jwks_key"
        for bad in (None, 7, "", "fake-key", "-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n-----END RSA PRIVATE KEY-----\n"):
            msg = first_failure(stack_secrets(**{key: bad}))
            self.assertIsNotNone(msg, repr(bad))
            self.assertIn(key, msg)
            self.assertNotIn("ZmFrZQ", msg)

    def test_failure_messages_name_keys_only(self):
        for t in BLOCK["block"]:
            msg = t.get("ansible.builtin.assert", {}).get("fail_msg", "")
            for ref in re.findall(r"\{\{(.*?)\}\}", msg):
                self.assertEqual(ref.strip(), "item.key", msg)
        text = yaml.safe_dump(BLOCK)
        for ref in re.findall(r"edge_secrets(\.[a-z_0-9]+|\[[^\]]*\])", text):  # EDGE-08: literal reads or `key:` loops
            self.assertTrue(ref[1:] in PLAIN_KEYS + ["authelia_oidc_jwks_key"] + SMTP_KEYS or ref == "[item.key]", ref)
        loop_keys = {i["key"] for t in BLOCK["block"] if isinstance(t.get("loop"), list) for i in t["loop"]}
        self.assertEqual(loop_keys, set(PLAIN_KEYS))
        self.assertTrue(set(PLAIN_KEYS) | {"authelia_oidc_jwks_key"} <= secret_keys.used_keys())


class StackEnvFiles(unittest.TestCase):
    def test_env_files_hold_exactly_the_contracted_variables(self):
        s = stack_secrets()
        authelia_env = render_env(AUTHELIA_ENV_TASK, s)
        self.assertEqual(authelia_env.splitlines()[0], "X_AUTHELIA_CONFIG_FILTERS='template'")  # B1
        self.assertNotIn("X_AUTHELIA_CFG_FILTERS", authelia_env)
        self.assertEqual(parse_env(authelia_env), {
            "X_AUTHELIA_CONFIG_FILTERS": "template",
            "EDGE_SESSION_SECRET": s["authelia_session_secret"],
            "EDGE_STORAGE_ENCRYPTION_KEY": s["authelia_storage_encryption_key"],
            "EDGE_RESET_PASSWORD_JWT_SECRET": s["authelia_reset_password_jwt_secret"],
            "EDGE_OIDC_HMAC_SECRET": s["authelia_oidc_hmac_secret"],
            "EDGE_LDAP_BIND_PASSWORD": s["authelia_ldap_bind_password"],
            "EDGE_SMTP_PASSWORD": s["ok_files_app_key_a"],
            "EDGE_OIDC_JWKS_KEY_B64": base64.b64encode(FAKE_PEM.encode()).decode()})
        self.assertEqual(set(parse_env(authelia_env)) - {"X_AUTHELIA_CONFIG_FILTERS"}, set(ENV_NAMES + ["EDGE_OIDC_JWKS_KEY_B64"]))
        self.assertEqual(parse_env(render_env(LLDAP_ENV_TASK, s)), {
            "LLDAP_JWT_SECRET": s["lldap_jwt_secret"], "LLDAP_KEY_SEED": s["lldap_key_seed"],
            "LLDAP_LDAP_USER_PASS": s["lldap_admin_password"], "LLDAP_LDAP_BASE_DN": V["lldap_base_dn"],
            "LLDAP_DATABASE_URL": "sqlite:///data/users.db?mode=rwc"})
        self.assertIs(BLOCK.get("no_log"), True)
        self.assertNotIn("notify", BLOCK)
        for name, dest in ((AUTHELIA_ENV_TASK, "authelia/authelia.env"), (LLDAP_ENV_TASK, "lldap/lldap.env")):
            task = find_task(TASKS, name)
            copy = task["ansible.builtin.copy"]
            self.assertEqual((copy["dest"], copy["mode"]), ("{{ edge_root }}/" + dest, "0600"))
            self.assertNotIn("notify", task, name)  # EDGE-04: env_file changes recreate the container
        config = find_task(TASKS, CONFIG_TASK)
        self.assertEqual(config["ansible.builtin.template"], {
            "src": "authelia-config.yml.j2", "dest": "{{ edge_root }}/authelia/config/configuration.yml", "mode": "0644"})
        self.assertNotIn("notify", config)  # § 4.8: the hash-compare restart, never a handler

    def test_volume_ownership_is_set_before_lldap_starts(self):
        names = [t.get("name") for t in TASKS]
        self.assertLess(names.index("Compose file"), names.index(CREATE_TASK))
        self.assertLess(names.index(CREATE_TASK), names.index(OWNER_TASK))
        self.assertLess(names.index(OWNER_TASK), names.index("Start the stack"))
        create = find_task(TASKS, CREATE_TASK)
        self.assertEqual(create["ansible.builtin.command"],
                         "docker compose -f {{ edge_root }}/compose.yml create --no-recreate lldap authelia")
        self.assertIs(create["changed_when"], True)  # EDGE-03
        owner = find_task(TASKS, OWNER_TASK)
        self.assertEqual(owner["ansible.builtin.file"], {
            "path": "/var/lib/docker/volumes/edge_{{ item }}/_data", "state": "directory",
            "owner": "10001", "group": "10001", "mode": "0700"})
        self.assertEqual(owner["loop"], ["authelia-data", "lldap-data"])

    @unittest.skipUnless(shutil.which("docker") or flag("SSO_STACK_TEST_REQUIRE_DOCKER"), "docker is required")
    def test_docker_compose_config_reads_back(self):
        d = Path(tempfile.mkdtemp())
        try:
            s = stack_secrets()
            for sub in ("authelia", "lldap"):
                (d / sub).mkdir()
            (d / "authelia/authelia.env").write_text(render_env(AUTHELIA_ENV_TASK, s))
            (d / "lldap/lldap.env").write_text(render_env(LLDAP_ENV_TASK, s))
            mini = {"name": "edge", "services": {"authelia": S["authelia"], "lldap": S["lldap"]},
                    "networks": {n: COMPOSE["networks"][n] for n in ("authelia", "core-smtp")},
                    "volumes": {v: COMPOSE["volumes"][v] for v in ("authelia-data", "lldap-data")}}
            (d / "compose.yml").write_text(yaml.safe_dump(mini))
            r = subprocess.run(["docker", "compose", "-f", str(d / "compose.yml"), "config", "--format", "json"],
                               capture_output=True, text=True, check=True, env=child_env())
            cfg = json.loads(r.stdout)
            svc = cfg["services"]
            self.assertEqual(svc["authelia"]["environment"], parse_env(render_env(AUTHELIA_ENV_TASK, s)))
            self.assertEqual(svc["lldap"]["environment"], parse_env(render_env(LLDAP_ENV_TASK, s)))
            self.assertEqual(base64.b64decode(svc["authelia"]["environment"]["EDGE_OIDC_JWKS_KEY_B64"]).decode(), FAKE_PEM)
            self.assertEqual([(p["host_ip"], p["published"], p["target"]) for p in svc["authelia"]["ports"]], [("127.0.0.1", "9091", 9091)])
            self.assertEqual([(p["host_ip"], p["published"], p["target"]) for p in svc["lldap"]["ports"]], [("127.0.0.1", "17170", 17170)])
            self.assertEqual(cfg["volumes"]["authelia-data"]["name"], "edge_authelia-data")
            self.assertEqual(cfg["volumes"]["lldap-data"]["name"], "edge_lldap-data")
            self.assertEqual(cfg["networks"]["authelia"].get("internal", False), False)
        finally:
            shutil.rmtree(d, ignore_errors=True)


def flat(tasks):
    """Every task in play order, blocks expanded."""
    for t in tasks:
        yield t
        yield from flat(t.get("block", []))


FLAT = list(flat(TASKS))
ORDER = [t.get("name") for t in FLAT if not str(t.get("name")).startswith("Would run: ")]  # plan mode only: not a deploy step
YAML_TASK, IMAGES_TASK = "PyYAML for the SSO sync (pinned)", "Images of the existing SSO containers"
DIGEST_BLOCK = "Back up, then stop Authelia, before an Authelia or lldap digest change"
BACKUP_TASK, STOP_TASK = "Back up before the digest change", "Stop Authelia before the digest change"
LLDAP_UP_TASK = "Start lldap first"
SYNC_COPY_TASK, SYNC_BIN = "SSO sync script", "/usr/local/sbin/edge-sso-sync"
SYNC = {"ensure": ("Ensure lldap's SSO groups, its sso-sub attribute and Authelia's bind account", "Lldap ensure summary",
                   "Stop on a failed lldap ensure", "_sso_ensure"),
        "reconcile": ("Reconcile each sub between Authelia and lldap", "Sub reconcile summary", "Stop on a failed sub reconcile",
                      "_sso_reconcile")}
HASH_TASK, RESTART_BLOCK = "Authelia configuration, on disk and as applied", "Restart Authelia on a configuration change"
START, FLUSH = "Start the stack", "Flush handlers so config changes apply before verification"
COMPOSE_CMD = "docker compose -f {{ edge_root }}/compose.yml "


def before(a, b):
    return ORDER.index(a) < ORDER.index(b)


def when_holds(task, **facts):
    return all(ENV.compile_expression(w)(**V, **facts) for w in ([task["when"]] if isinstance(task["when"], str) else task["when"]))


class DeployOrder(unittest.TestCase):
    def test_python3_yaml_is_installed_before_the_sync(self):
        apt = find_task(TASKS, YAML_TASK)["ansible.builtin.apt"]
        self.assertEqual(apt, {"name": "python3-yaml={{ python3_yaml_package_version }}", "allow_downgrade": True})
        self.assertEqual(find_task(TASKS, "Hold PyYAML")["ansible.builtin.dpkg_selections"], {"name": "python3-yaml", "selection": "hold"})
        self.assertIn('"python3-yaml";', (ROOT / "roles/base/tasks/main.yml").read_text())  # EDGE-09 blacklist
        self.assertTrue(before(YAML_TASK, SYNC["ensure"][0]))
        rows = [r for r in (ROOT / "docs/versions.md").read_text().splitlines() if r.startswith("| python3-yaml (on edge)")]
        self.assertEqual(len(rows), 1)
        self.assertIn(V["python3_yaml_package_version"], rows[0])

    def test_a_digest_change_backs_up_then_stops_authelia_before_the_sync(self):
        images = find_task(TASKS, IMAGES_TASK)
        script = images["ansible.builtin.shell"]
        self.assertEqual(COMPOSE["name"], "edge")  # one-off `compose run` containers carry the same service label
        self.assertIn('docker ps -aq --filter label=com.docker.compose.project=edge --filter label=com.docker.compose.service="$s"',
                      script)
        self.assertIn("--filter label=com.docker.compose.oneoff=False", script)
        self.assertNotIn("compose.yml ps", script)
        self.assertIn(".Config.Image", script)
        self.assertEqual((images["register"], images["changed_when"]), ("_sso_images", False))
        block = find_task(TASKS, DIGEST_BLOCK)
        self.assertEqual([t["name"] for t in block["block"] if t["name"] in ORDER], [BACKUP_TASK, STOP_TASK])
        self.assertEqual(find_task(TASKS, BACKUP_TASK)["ansible.builtin.command"], "systemctl start edge-backup.service")
        stop = find_task(TASKS, STOP_TASK)
        self.assertEqual(stop["ansible.builtin.command"], COMPOSE_CMD + "stop authelia")
        for t in (find_task(TASKS, BACKUP_TASK), stop):
            self.assertIs(t["changed_when"], True)  # EDGE-03
        for later in (LLDAP_UP_TASK, SYNC["ensure"][0], SYNC["reconcile"][0], START):
            self.assertTrue(before(IMAGES_TASK, DIGEST_BLOCK) and before(STOP_TASK, later), later)
        a, ld = "authelia " + V["authelia_image"], "lldap " + V["lldap_image"]
        old_a, old_l = a.replace("@sha256:bd", "@sha256:00"), ld.replace("@sha256:ba", "@sha256:00")
        cases = {(): False, (a, ld): False, (a,): False, (ld,): False,  # fresh volume, or neither digest changed (Q7)
                 (old_a, ld): True, (a, old_l): True, (old_l,): True, (old_a,): True}
        for lines, runs in cases.items():
            self.assertIs(when_holds(block, _sso_images={"stdout_lines": list(lines)}), runs, lines)

    def test_lldap_is_up_and_synced_before_the_stack_starts(self):
        up = find_task(TASKS, LLDAP_UP_TASK)
        self.assertEqual(up["ansible.builtin.command"], COMPOSE_CMD + "up -d --wait lldap")
        self.assertIs(up["changed_when"], True)  # N9
        self.assertTrue(before(OWNER_TASK, LLDAP_UP_TASK))
        copy_task = find_task(TASKS, SYNC_COPY_TASK)
        self.assertEqual(copy_task["ansible.builtin.copy"], {"src": "{{ playbook_dir }}/../scripts/sso_sync.py", "dest": SYNC_BIN,
                                                            "owner": "root", "group": "root", "mode": "0750"})
        steps = [LLDAP_UP_TASK, SYNC_COPY_TASK]
        fake = {"lldap_admin_password": "-fake-admin", "authelia_ldap_bind_password": "-fake-bind"}
        for cmd, (run, summary, stop, reg) in SYNC.items():
            steps += [run, summary, stop]
            t = find_task(TASKS, run)
            c = t["ansible.builtin.command"]
            argv = c["argv"]
            argv = (ENV.compile_expression(argv.strip()[2:-2])(**V) if isinstance(argv, str)
                    else [ENV.from_string(a).render(**V) for a in argv])
            self.assertEqual(argv[:3], ["python3", SYNC_BIN, cmd])
            opts = {"--lldap-url": ["http://127.0.0.1:17170"], "--compose": [V["edge_root"] + "/compose.yml"]}
            want = {"admin_password": fake["lldap_admin_password"]}
            if cmd == "ensure":
                want["bind_password"] = fake["authelia_ldap_bind_password"]
                want["ldap_accounts"] = {}
                opts |= {"--groups": V["sso_groups"] + V["edge_tenant_model"]["sso_groups"]
                         + [g["name"] for g in V["edge_tenant_model"]["role_groups"]], "--bind-user": [V["authelia_ldap_bind_user"]],
                         "--bind-email": [V["authelia_ldap_bind_email"]], "--ldap-prefix": ["svc-"], "--ldap-domain": ["ldap.invalid"]}
            got, key = {}, None
            for a in argv[3:]:
                key = a if a.startswith("--") else key
                got.setdefault(key, []) if a.startswith("--") else got[key].append(a)
            self.assertEqual(got, opts)
            # environment: and argv both land on sudo's command line; stdin does not.
            self.assertNotIn("environment", t)
            self.assertEqual(json.loads(ENV.from_string(c["stdin"]).render(**V, edge_secrets=fake)), want)
            self.assertIn("edge_secrets.lldap_admin_password", c["stdin"])  # EDGE-08: literal reads
            if cmd == "ensure":
                self.assertIn("edge_secrets.authelia_ldap_bind_password", c["stdin"])
            self.assertNotIn("edge_secrets", json.dumps(c["argv"]))
            self.assertEqual((t["no_log"], t["failed_when"], t["register"]), (True, False, reg))
            # no_log censors a failing task completely (ansible-core 2.21.x): print the summary, then fail.
            dbg = find_task(TASKS, summary)
            self.assertIn(f"{reg}.stdout_lines", dbg["ansible.builtin.debug"]["msg"])
            self.assertNotIn("no_log", dbg)
            fail = find_task(TASKS, stop)
            self.assertIn("ansible.builtin.fail", fail)
            self.assertEqual(fail["when"], f"{reg}.rc | default(1) != 0 and not ansible_check_mode")
            self.assertNotIn("edge_secrets", yaml.safe_dump([dbg, fail]))
        steps.append(START)
        self.assertEqual([n for n in ORDER if n in steps], steps)
        self.assertEqual(ORDER.index(START) - ORDER.index(LLDAP_UP_TASK), len(steps) - 1)

    def test_no_task_passes_an_lldap_secret_through_the_environment(self):
        reads = re.compile(r"edge_secrets(\.|\[\s*['\"])(lldap_[a-z_]+|authelia_ldap_bind_password)")
        readers = [t for t in FLAT if "block" not in t and reads.search(yaml.safe_dump(t))]
        self.assertTrue(readers)
        for t in readers:
            self.assertNotIn("environment", t, t.get("name"))
            for module in ("ansible.builtin.command", "ansible.builtin.shell", "ansible.builtin.script"):
                body = t.get(module)
                if body is not None:
                    self.assertNotRegex(json.dumps(body.get("argv", body.get("cmd", body)) if isinstance(body, dict) else body),
                                        reads, t.get("name"))  # argv is on the command line too

    def test_the_config_restart_is_an_unconditional_hash_compare(self):
        self.assertTrue(before(START, FLUSH) and before(FLUSH, HASH_TASK))
        h = find_task(TASKS, HASH_TASK)
        self.assertNotIn("when", h)
        # the CA joins the hash: Authelia reads both only at start
        self.assertIn("cat {{ edge_root }}/authelia/config/configuration.yml {{ edge_root }}/authelia/config/certs/authelia-smtp-ca.crt"
                      " | sha256sum", h["ansible.builtin.shell"])
        self.assertIn("{{ edge_root }}/authelia/config.applied.sha256", h["ansible.builtin.shell"])
        block = find_task(TASKS, RESTART_BLOCK)
        self.assertTrue(before(HASH_TASK, RESTART_BLOCK))
        self.assertIs(when_holds(block, _authelia_config_hash={"stdout_lines": ["a" * 64, "none"]}), True)
        self.assertIs(when_holds(block, _authelia_config_hash={"stdout_lines": ["a" * 64, "b" * 64]}), True)
        self.assertIs(when_holds(block, _authelia_config_hash={"stdout_lines": ["a" * 64, "a" * 64]}), False)
        restart, wait, record = [t for t in block["block"] if t["name"] in ORDER]
        self.assertEqual(restart["ansible.builtin.command"], COMPOSE_CMD + "restart authelia")
        self.assertIs(restart["changed_when"], True)  # EDGE-03
        self.assertEqual(wait["ansible.builtin.command"], "curl -fsS --max-time 5 http://127.0.0.1:{{ authelia_port }}/api/health")
        self.assertEqual(wait["until"], f"{wait['register']}.rc == 0")  # S3
        self.assertGreaterEqual(wait["retries"] * wait["delay"], 60)
        self.assertEqual(record["ansible.builtin.copy"]["dest"], "{{ edge_root }}/authelia/config.applied.sha256")
        self.assertIn("_authelia_config_hash.stdout_lines[0]", record["ansible.builtin.copy"]["content"])
        self.assertNotIn("notify", find_task(TASKS, CONFIG_TASK))  # § 4.8: never a handler

    def test_the_deploy_checks_the_portal_on_its_public_name(self):
        resolve = "--resolve {{ authelia_public_hostname }}:443:127.0.0.1 https://{{ authelia_public_hostname }}"
        health = find_task(TASKS, "The portal answers on its public name")["ansible.builtin.command"]
        self.assertIn("curl -fsS", health)
        self.assertIn(resolve + "/api/health", health)
        disc = find_task(TASKS, "The portal's discovery names its public issuer exactly")
        self.assertIn("curl -fsS", disc["ansible.builtin.command"])
        self.assertIn(resolve + "/.well-known/openid-configuration", disc["ansible.builtin.command"])
        fw = ENV.compile_expression(disc["failed_when"])
        exact = json.dumps({"issuer": f"https://{AUTH}"})
        self.assertFalse(fw(**V, _authelia_discovery={"rc": 0, "stdout": exact}))
        for bad in (f"https://{AUTH}/", f"http://{AUTH}", f"https://{AUTH.upper()}", "https://auth.example"):
            self.assertTrue(fw(**V, _authelia_discovery={"rc": 0, "stdout": json.dumps({"issuer": bad})}), bad)
        self.assertTrue(fw(**V, _authelia_discovery={"rc": 22, "stdout": ""}))
        self.assertTrue(before(START, "The portal answers on its public name"))


FAKE_OK = fake_secrets() | {"authelia_client_secret_ok_pbkdf2": "$pbkdf2-sha512$310000$fakesalt-ok$fakedigest-ok"}


def client_block(text, client_id):
    """One client's lines of the rendered configuration, exactly as written."""
    [block] = [b for b in text.split("\n      - client_id: '")[1:] if b.startswith(f"{client_id}'")]
    return "      - client_id: '" + block.rstrip("\n") + "\n"


class TenantModel(unittest.TestCase):
    """Clients, groups, lifespans and links from the tenant model: the example instance's fixture tenants."""

    def test_fixture_client_and_group_are_rendered(self):
        origin = f"https://ok.{V['public_zone']}"
        self.assertEqual(CLIENTS["ok"], {"client_id": "ok", "authorization_policy": "ok", "consent_mode": "explicit", "require_pkce": True,
                                         "pkce_challenge_method": "S256", "public": False,
                                         "client_secret": fake_secrets()["authelia_client_secret_ok_pbkdf2"],
                                         "token_endpoint_auth_method": "client_secret_basic", "grant_types": ["authorization_code"],
                                         "redirect_uris": [f"{origin}/auth/callback"],
                                         "scopes": ["openid", "profile", "email", "groups"], "claims_policy": "web_groups"})
        self.assertEqual(OIDC["lifespans"]["custom"], {"ok-mcp-claude": {"access_token": "5m", "refresh_token": "720h"}})
        self.assertEqual({g: p for g, p in OIDC["authorization_policies"].items() if g in V["edge_tenant_model"]["sso_groups"]}, {
            g: {"default_policy": "deny", "rules": [{"policy": "two_factor", "subject": f"group:{g}"}]} for g in ("ok", "ok-mcp")})
        argv = find_task(TASKS, SYNC["ensure"][0])["ansible.builtin.command"]["argv"]
        argv = ENV.compile_expression(argv.strip()[2:-2])(**V)
        self.assertEqual(argv[argv.index("--groups") + 1:argv.index("--bind-user")],
                         V["sso_groups"] + ["ok", "ok-mcp", "ok-admin", "ok-member", "ok-mcp-reader"])

    def test_roles_become_directory_groups(self):
        self.assertEqual([(g["name"], g["tenant"]) for g in V["edge_tenant_model"]["role_groups"]],
                         [("ok-admin", "ok"), ("ok-member", "ok"), ("ok-mcp-reader", "ok-mcp")])
        argv = find_task(TASKS, SYNC["ensure"][0])["ansible.builtin.command"]["argv"]
        groups = ENV.compile_expression(argv.strip()[2:-2])(**V)
        groups = groups[groups.index("--groups") + 1:groups.index("--bind-user")]
        self.assertEqual(groups[-3:], ["ok-admin", "ok-member", "ok-mcp-reader"])  # the sync is asked to ensure each
        policies = parse(render(FAKE_OK, V))["identity_providers"]["oidc"]["authorization_policies"]
        self.assertFalse({"ok-admin", "ok-member", "ok-mcp-reader"} & set(policies))  # not an access gate by itself

    def test_groups_claim_released_only_when_asked(self):
        text = render(FAKE_OK, V)
        oidc = parse(text)["identity_providers"]["oidc"]
        clients = {c["client_id"]: c for c in oidc["clients"]}
        asking = {cid for cid, c in clients.items() if "groups" in c["scopes"]}
        self.assertEqual(asking, {"ok", "ok-mcp-claude-roles"})
        self.assertEqual((clients["ok"]["claims_policy"], clients["ok-mcp-claude-roles"]["claims_policy"]), ("web_groups", "mcp_groups"))
        self.assertEqual(clients["ok-mcp-claude-roles"]["scopes"], ["ok-mcp", "offline_access", "groups"])
        self.assertEqual(oidc["claims_policies"], {"web": {"id_token": ["email", "preferred_username"]},
                                                   "web_groups": {"id_token": ["email", "preferred_username", "groups"]},
                                                   "mcp_groups": {"access_token": ["groups"]}})
        self.assertNotIn("scopes", oidc)  # `groups` is Authelia's standard scope: no custom scope, no custom claim
        # The client that does not ask renders byte for byte as before this change.
        zone = V["public_zone"]
        before = ("      - client_id: 'ok-mcp-claude'\n        authorization_policy: 'ok-mcp'\n        consent_mode: explicit\n"
                  "        require_pkce: true\n        pkce_challenge_method: S256\n        public: true\n"
                  "        token_endpoint_auth_method: none\n        redirect_uris: ['https://claude.ai/api/mcp/auth_callback', "
                  "'https://claude.com/api/mcp/auth_callback']\n        scopes: [\"ok-mcp\", \"offline_access\"]\n"
                  f"        audience: [\"https://ok-mcp.{zone}/mcp\"]\n        requested_audience_mode: implicit\n"
                  "        access_token_signed_response_alg: RS256\n        grant_types: [authorization_code, refresh_token]\n"
                  "        response_types: [code]   # offline_access without it is deprecated in 4.39.28 (a future error)\n"
                  "        lifespan: 'ok-mcp-claude'\n")
        self.assertEqual(client_block(text, "ok-mcp-claude"), before)
        for cid in (c["id"] for c in V["authelia_oidc_clients"]):  # the inventory's clients, rendered beside them
            self.assertEqual(client_block(text, cid), client_block(TEXT, cid), cid)
        # With no client asking, no claims policy is added.
        none = tenant_test_vars.with_edited_fixtures(load_vars(), {n: lambda m: [c.pop("groups", None) for c in m["oidc"]]
                                                                   for n in ("ok", "ok-mcp")})
        self.assertEqual(parse(render(FAKE_OK, none))["identity_providers"]["oidc"]["claims_policies"],
                         {"web": {"id_token": ["email", "preferred_username"]}})

    def test_groups_on_an_inventory_client_is_ignored(self):  # the claim is a tenant manifest feature only
        asking = {**V, "authelia_oidc_clients": [{**c, "groups": True} for c in V["authelia_oidc_clients"]]}
        self.assertEqual(render(vars=asking), TEXT)

    def test_web_client_with_two_redirect_uris(self):
        """A web client may carry `redirect_uris`; each value is one list item, and a single `redirect_uri` renders as before."""
        base = {"id": "multi", "kind": "web", "group": "ok", "key": "authelia_client_secret_ok_pbkdf2"}
        uris = ["https://m.example/api/oauth2-redirect", "https://m.example/", '/{{ env "EDGE_SESSION_SECRET" }}']
        text = render(FAKE_OK, {**V, "authelia_oidc_clients": [*V["authelia_oidc_clients"], {**base, "redirect_uris": uris}]})
        parsed = {c["client_id"]: c for c in parse(text)["identity_providers"]["oidc"]["clients"]}
        self.assertEqual(parsed["multi"]["redirect_uris"], uris)
        self.assertEqual({k: v for k, v in parsed["multi"].items() if k != "redirect_uris"}, {
            "client_id": "multi", "authorization_policy": "ok", "consent_mode": "explicit", "require_pkce": True,
            "pkce_challenge_method": "S256", "public": False, "client_secret": FAKE_OK["authelia_client_secret_ok_pbkdf2"],
            "token_endpoint_auth_method": "client_secret_basic", "scopes": ["openid", "profile", "email"],
            "grant_types": ["authorization_code"], "claims_policy": "web"})
        single = render(FAKE_OK, {**V, "authelia_oidc_clients": [*V["authelia_oidc_clients"], {**base, "redirect_uri": "https://m.example/cb"}]})
        self.assertIn("        redirect_uris: [\"https://m.example/cb\"]\n", client_block(single, "multi"))
        for cid in CLIENTS:  # every other client renders byte for byte as without it
            self.assertEqual(client_block(text, cid), client_block(render(FAKE_OK), cid), cid)

    def test_beszel_client_is_two_factor_for_monitor(self):
        host = V["monitor_public_hostname"]
        client = next(c for c in V["authelia_oidc_clients"] if c["id"] == "beszel")
        self.assertEqual(client, {"id": "beszel", "kind": "web", "group": "monitor", "key": "authelia_client_secret_beszel_pbkdf2",
                                  "redirect_uris": [f"https://{host}/api/oauth2-redirect", f"https://{host}/"]})
        self.assertIn("monitor", V["sso_groups"])
        self.assertEqual(OIDC["authorization_policies"]["monitor"],
                         {"default_policy": "deny", "rules": [{"policy": "two_factor", "subject": "group:monitor"}]})
        self.assertEqual(CLIENTS["beszel"], {
            "client_id": "beszel", "authorization_policy": "monitor", "consent_mode": "explicit", "require_pkce": True,
            "pkce_challenge_method": "S256", "public": False, "client_secret": fake_secrets()["authelia_client_secret_beszel_pbkdf2"],
            "token_endpoint_auth_method": "client_secret_basic", "redirect_uris": client["redirect_uris"],
            "scopes": ["openid", "profile", "email"], "grant_types": ["authorization_code"], "claims_policy": "web"})

    def test_an_mcp_client_may_name_its_own_redirect_uris(self):
        """Left out, the two Claude callbacks render as before; given, exactly the list, each value one item."""
        base = {"id": "local-mcp", "kind": "mcp", "group": "ok-mcp", "audience": "https://ok-mcp.example/mcp", "scopes": ["ok-mcp"]}
        hostile = ["http://127.0.0.1:8765/callback", "/cb','https://evil.example/cb", '/{{ env "EDGE_SESSION_SECRET" }}']

        def clients(extra):
            return render(FAKE_OK, {**V, "authelia_oidc_clients": [*V["authelia_oidc_clients"], {**base, **extra}]})

        default, own = clients({}), clients({"redirect_uris": hostile})
        self.assertIn("        redirect_uris: ['https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback']\n",
                      client_block(default, "local-mcp"))
        parsed = {c["client_id"]: c for c in parse(own)["identity_providers"]["oidc"]["clients"]}
        self.assertEqual(parsed["local-mcp"]["redirect_uris"], hostile)
        self.assertNotIn("claude.ai", client_block(own, "local-mcp"))
        for cid in CLIENTS:  # every other client renders byte for byte as without the option
            self.assertEqual(client_block(own, cid), client_block(render(FAKE_OK), cid), cid)

    def test_a_clients_uris_and_scopes_are_data_whatever_they_hold(self):
        """The template alone keeps each value one list item, past the schema (which refuses these characters)."""
        hostile = ["/cb','https://evil.example/cb", '/cb", "https://evil.example/cb', "/cb]\n        audience: [x", "/a#b c: d",
                   '/{{ env "EDGE_SESSION_SECRET" }}']  # Authelia's text/template pass would expand it
        model = json.loads(json.dumps(V["edge_tenant_model"]))
        web = next(c for c in model["oidc_clients"] if c["id"] == "ok")
        mcp = next(c for c in model["oidc_clients"] if c["id"] == "ok-mcp-claude")
        for value in hostile:
            with self.subTest(repr(value)):
                web["redirect_uri"], mcp["audience"] = f"https://ok.example{value}", f"https://ok-mcp.example{value}"
                mcp["scopes"] = ["a:", "null", "on", "1_0", "~", value]
                clients = {c["client_id"]: c for c in parse(render(FAKE_OK, {**V, "edge_tenant_model": model}))["identity_providers"]["oidc"]["clients"]}
                self.assertEqual(clients["ok"]["redirect_uris"], [web["redirect_uri"]])
                self.assertEqual(clients["ok-mcp-claude"]["audience"], [mcp["audience"]])
                self.assertEqual(clients["ok-mcp-claude"]["scopes"], mcp["scopes"])

    def test_no_tenant_lifespan_renders_no_custom_key(self):  # Authelia's `custom` is an optional map, never null
        empty = tenant_test_vars.with_model({**load_vars(), "edge_tenants": [], "edge_links": []})
        lifespans = parse(render(vars=empty))["identity_providers"]["oidc"]["lifespans"]
        self.assertEqual(lifespans, {"access_token": "1h", "refresh_token": "720h"})

    def test_the_hash_assert_covers_the_models_web_clients(self):
        key = "authelia_client_secret_ok_pbkdf2"
        self.assertIsNone(first_failure(stack_secrets(**{key: "$pbkdf2-sha512$310000$fakesalt-ok$fakedigest-ok"}), V))
        for bad in (None, "", "x'y", "x\\y", "x\ny"):
            with self.subTest(repr(bad)):
                self.assertIn(key, first_failure(stack_secrets(**{key: bad}), V) or "")

    def test_fixture_link_network_is_joined_by_its_core_service(self):
        self.assertEqual(S["authelia"]["networks"], ["authelia", "core-smtp"])
        # The core project owns it, so Docker names it edge_core-smtp, the name the tenant declares external.
        self.assertEqual(COMPOSE["networks"], {"authelia": {}, "core-smtp": {
            "ipam": {"config": [{"subnet": "172.16.201.48/28", "ip_range": "172.16.201.48/29"}]}}})


# ---------- the directory's LDAPS for tenants with `ldap: true` (Task 9) ----------
LV = tenant_test_vars.with_fixtures_beside_real(load_vars(), tenant_test_vars.LDAP_FIXTURE_REGISTRY)
LCOMPOSE = yaml.safe_load(ENV.from_string(COMPOSE_TEXT).render(**LV, ansible_managed="test"))
LDAPS_ASSERT, LDAPS_BLOCK, LDAPS_OFF = ("The LDAP tenants' secrets are in platform.sops.yaml", "LDAPS for the directory's tenants",
                                        "No LDAPS files without an LDAP tenant")
LDAPS_HASH, LDAPS_RESTART = "LDAPS certificate, on disk and as applied", "Restart lldap on an LDAPS certificate change"
LDAP_PEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


def ldap_secrets(**over):
    s = {"lldap_bind_password_ok_ldap": "b" * 48, "lldap_ldaps_ca_crt": LDAP_PEM, "lldap_ldaps_server_crt": LDAP_PEM,
         "lldap_ldaps_server_key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"} | over
    return {k: v for k, v in s.items() if v is not None}


def ldaps_assert_failure(s):
    t = find_task(TASKS, LDAPS_ASSERT)
    a = t["ansible.builtin.assert"]
    for item in ENV.compile_expression(t["loop"].strip()[2:-2])(**LV):
        for cond in a["that"]:
            if not ENV.compile_expression(cond)(**LV, edge_secrets=s, item=item):
                return ENV.from_string(a["fail_msg"]).render(**LV, edge_secrets=s, item=item)
    return None


class DirectoryLdaps(unittest.TestCase):
    def test_without_an_ldap_tenant_lldap_is_as_before(self):
        self.assertIsNone(V["edge_tenant_model"]["ldaps"])
        self.assertEqual((S["lldap"]["networks"], S["lldap"]["volumes"]), (["authelia"], ["lldap-data:/data"]))
        self.assertNotIn("environment", S["lldap"])
        self.assertEqual(ENV.compile_expression(find_task(TASKS, LDAPS_ASSERT)["loop"].strip()[2:-2])(**V), [])

    def test_with_one_lldap_serves_ldaps_on_its_link_and_publishes_nothing_new(self):
        ld = LCOMPOSE["services"]["lldap"]
        self.assertEqual(ld["environment"], {"LLDAP_LDAPS_OPTIONS__ENABLED": "true", "LLDAP_LDAPS_OPTIONS__PORT": "6360",
                                             "LLDAP_LDAPS_OPTIONS__CERT_FILE": "/ldaps/cert.pem",
                                             "LLDAP_LDAPS_OPTIONS__KEY_FILE": "/ldaps/key.pem"})
        self.assertEqual(ld["volumes"], ["lldap-data:/data", "./lldap/ldaps:/ldaps:ro"])
        self.assertEqual(ld["networks"], ["authelia", "ok-ldap-dir"])
        self.assertEqual(ld["env_file"], ["./lldap/lldap.env"])
        self.assertEqual(ld["ports"], S["lldap"]["ports"])  # 3890 and 6360 are never published
        self.assertEqual(LCOMPOSE["services"]["authelia"]["networks"], ["authelia", "core-smtp"])
        self.assertEqual(LCOMPOSE["networks"]["ok-ldap-dir"], {"ipam": {"config": [{"subnet": "172.16.201.80/28",
                                                                                    "ip_range": "172.16.201.80/29"}]}})

    def test_the_secrets_are_checked_naming_tenant_and_key_before_anything_changes(self):
        t = find_task(TASKS, LDAPS_ASSERT)
        self.assertNotIn("no_log", t)  # its message names keys only, and must be seen
        self.assertTrue(before(LDAPS_ASSERT, BLOCK_NAME) and before(LDAPS_ASSERT, LLDAP_UP_TASK))
        self.assertIsNone(ldaps_assert_failure(ldap_secrets()))
        for key, bad in (("lldap_bind_password_ok_ldap", None), ("lldap_bind_password_ok_ldap", ""),
                         ("lldap_ldaps_server_key", None), ("lldap_ldaps_server_crt", "not a pem"), ("lldap_ldaps_ca_crt", None)):
            with self.subTest(key=key, bad=bad):
                msg = ldaps_assert_failure(ldap_secrets(**{key: bad}))
                self.assertEqual(msg, f"LDAP tenant(s) ok-ldap: platform.sops.yaml lacks {key}, or it is empty or not a PEM; "
                                      "run the init-secrets workflow (fill-missing) first, then deploy again")

    def test_the_pair_is_written_hidden_for_uid_10001_before_lldap_starts(self):
        block = find_task(TASKS, LDAPS_BLOCK)
        self.assertIs(block["no_log"], True)
        self.assertEqual(block["when"], "edge_tenant_model.ldaps is not none")
        self.assertTrue(before(LDAPS_BLOCK, "Compose file") and before(BLOCK_NAME, LDAPS_BLOCK))
        d, copy_task = block["block"]
        self.assertEqual(d["ansible.builtin.file"], {"path": "{{ edge_root }}/lldap/ldaps", "state": "directory", "owner": "10001",
                                                     "group": "10001", "mode": "0700"})
        c = copy_task["ansible.builtin.copy"]
        s = ldap_secrets()
        got = [(ENV.from_string(c["dest"]).render(**LV, item=i), ENV.from_string(c["content"]).render(**LV, edge_secrets=s, item=i),
                c["owner"], ENV.from_string(c["mode"]).render(item=i)) for i in copy_task["loop"]]
        self.assertEqual(got, [(LV["edge_root"] + "/lldap/ldaps/cert.pem", LDAP_PEM, "10001", "0444"),
                               (LV["edge_root"] + "/lldap/ldaps/key.pem", s["lldap_ldaps_server_key"], "10001", "0400")])
        off = find_task(TASKS, LDAPS_OFF)
        self.assertEqual(off["when"], "edge_tenant_model.ldaps is none")
        self.assertEqual(off["ansible.builtin.file"]["state"], "absent")
        self.assertEqual(off["loop"], ["{{ edge_root }}/lldap/ldaps", "{{ edge_root }}/lldap/ldaps.applied.sha256"])

    def test_a_certificate_change_restarts_lldap_by_hash_compare(self):
        self.assertTrue(before(START, LDAPS_HASH) and before(LDAPS_HASH, LDAPS_RESTART))
        h = find_task(TASKS, LDAPS_HASH)
        self.assertEqual((h["when"], h["check_mode"], h["changed_when"]), ("edge_tenant_model.ldaps is not none", False, False))
        self.assertIn("{{ edge_root }}/lldap/ldaps/cert.pem {{ edge_root }}/lldap/ldaps/key.pem", h["ansible.builtin.shell"])
        self.assertIn("{{ edge_root }}/lldap/ldaps.applied.sha256", h["ansible.builtin.shell"])
        block = find_task(TASKS, LDAPS_RESTART)
        for lines, runs in ((["a" * 64, "none"], True), (["a" * 64, "b" * 64], True), (["a" * 64, "a" * 64], False)):
            self.assertIs(ENV.compile_expression(block["when"])(**LV, _ldaps_hash={"stdout_lines": lines}), runs)
        self.assertFalse(ENV.compile_expression(block["when"])(edge_tenant_model={"ldaps": None}, _ldaps_hash={}))
        restart, wait, record = [t for t in block["block"] if t["name"] in ORDER]
        self.assertEqual(restart["ansible.builtin.command"], COMPOSE_CMD + "restart lldap")
        self.assertIs(restart["changed_when"], True)  # EDGE-03
        self.assertEqual(wait["ansible.builtin.command"], "curl -fsS --max-time 5 http://127.0.0.1:{{ lldap_ui_port }}/health")
        self.assertEqual(record["ansible.builtin.copy"]["dest"], "{{ edge_root }}/lldap/ldaps.applied.sha256")
        self.assertNotIn("notify", find_task(TASKS, LDAPS_BLOCK)["block"][1])  # never a handler

    def test_the_sync_gets_each_account_its_password_and_the_access_group(self):
        t = find_task(TASKS, SYNC["ensure"][0])["ansible.builtin.command"]
        argv = ENV.compile_expression(t["argv"].strip()[2:-2])(**LV)
        groups = argv[argv.index("--groups") + 1:argv.index("--bind-user")]
        self.assertEqual(groups[-1], "ok-ldap")  # the tenant's access group: it has no OIDC client
        self.assertEqual(argv[-4:], ["--ldap-prefix", "svc-", "--ldap-domain", "ldap.invalid"])
        fake = {"lldap_admin_password": "-a", "authelia_ldap_bind_password": "-b", "lldap_bind_password_ok_ldap": "-c"}
        self.assertEqual(json.loads(ENV.from_string(t["stdin"]).render(**LV, edge_secrets=fake))["ldap_accounts"], {"svc-ok-ldap": "-c"})


if __name__ == "__main__":
    unittest.main()

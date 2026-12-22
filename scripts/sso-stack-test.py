#!/usr/bin/env python3
"""Runs the pinned Authelia image against the rendered configuration (S20, B1) and the generated client hashes (S6), and
starts the rendered authelia and lldap services hardened on fresh volumes (Review Focus 1), in the deploy's order: lldap,
`sso_sync.py ensure`, `sso_sync.py reconcile`, then Authelia; then runs the sync against the live pair (Task 6 Step 4).
The example's tenants ask for the `groups` claim, so the role groups and the claim are proved end to end. Authelia's mail
through a real peer (SSO P5) is scripts/owner-instance-test.py, on the owner's instance.
SSO_STACK_TEST_REQUIRE_DOCKER=1 turns a skip for want of Docker into a failure."""
import base64
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import init_secrets  # noqa: E402
import sso_sync  # noqa: E402
import tenant_model  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, flag, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

_spec = importlib.util.spec_from_file_location("authelia_config_test", ROOT / "scripts/authelia-config-test.py")
cfg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cfg)
_snap_spec = importlib.util.spec_from_file_location("tenant_snapshot", ROOT / "scripts/tenant-snapshot.py")
snapshot = importlib.util.module_from_spec(_snap_spec)
_snap_spec.loader.exec_module(snapshot)

IMAGE = cfg.V["authelia_image"]
RV = cfg.V  # the instance's tenants: on the example, clients `ok` and `ok-mcp-claude-roles` ask for `groups`, the others do not
CLIENT_KEYS = list(dict.fromkeys([c["key"].removesuffix("_pbkdf2") for c in RV["authelia_oidc_clients"] if "key" in c]
                                 + list(RV["edge_tenant_model"]["oidc_pairs"])))
REQUIRE = flag("SSO_STACK_TEST_REQUIRE_DOCKER")
MATCH, NO_MATCH = "The password matches the digest.", "The password does not match the digest."


def docker_ready():
    return shutil.which("docker") is not None and subprocess.run(["docker", "info"], capture_output=True, env=child_env()).returncode == 0


def authelia(*args, env_file=None, config_dir=None):
    cmd = ["docker", "run", "--rm"]
    if env_file:
        cmd += ["--env-file", str(env_file)]
    if config_dir:
        cmd += ["-v", f"{config_dir}:/config:ro"]
    return subprocess.run(cmd + [IMAGE, "authelia", *args], capture_output=True, text=True, timeout=120, env=child_env())


def test_env():
    """docker run's --env-file takes NAME=value verbatim, so no quotes."""
    values = {name: secrets.token_urlsafe(48) for name in cfg.ENV_NAMES}
    values["EDGE_OIDC_JWKS_KEY_B64"] = base64.b64encode(init_secrets.rsa_private_key_pem().encode()).decode()
    return values


@unittest.skipUnless(REQUIRE or docker_ready(), "docker is required")
class PinnedImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.dir.chmod(0o755)
        pairs = init_secrets.oidc_client_pairs(CLIENT_KEYS)
        for name, vars in (("config", cfg.V), ("config-fixtures", RV)):
            (cls.dir / name).mkdir(mode=0o755)
            (cls.dir / name / "certs").mkdir(mode=0o755)  # certificates_directory must exist
            (cls.dir / name / "certs/authelia-smtp-ca.crt").write_text(smtp_ca_pem())
            (cls.dir / name / "certs/authelia-smtp-ca.crt").chmod(0o644)
            conf = cls.dir / name / "configuration.yml"
            conf.write_text(cfg.render(pairs, vars))
            conf.chmod(0o644)
        env = test_env()
        lines = "".join(f"{k}={v}\n" for k, v in env.items())
        (cls.dir / "with-filter.env").write_text(lines + "X_AUTHELIA_CONFIG_FILTERS=template\n")
        (cls.dir / "without-filter.env").write_text(lines)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def validate(self, env_name, config="config"):
        return authelia("validate-config", "--config", "/config/configuration.yml",
                        env_file=self.dir / env_name, config_dir=self.dir / config)

    def test_validate_config_passes_only_with_the_template_filter(self):
        ok = self.validate("with-filter.env")
        print(f"\nvalidate-config (exit {ok.returncode}):\n{ok.stdout}{ok.stderr}", file=sys.stderr)  # S20: warnings shown, not failed
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        bare = self.validate("without-filter.env")
        self.assertNotEqual(bare.returncode, 0, "the env templates must stay literal without X_AUTHELIA_CONFIG_FILTERS")  # B1
        self.assertIn('env \\"EDGE_', bare.stdout + bare.stderr)

    def test_validate_config_accepts_the_clients_that_ask_for_groups(self):
        ok = self.validate("with-filter.env", "config-fixtures")  # web_groups, mcp_groups and the `groups` scope
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

    def test_crypto_hash_validate_accepts_the_generated_pairs(self):
        key = init_secrets.OIDC_CLIENT_KEYS[0]
        pair = init_secrets.oidc_client_pairs([key])
        dash = "-" + secrets.token_urlsafe(48)
        for secret, digest in ((pair[key], pair[f"{key}_pbkdf2"]), (dash, init_secrets.pbkdf2_sha512_digest(dash))):
            r = authelia("crypto", "hash", "validate", f"--password={secret}", "--", digest)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, MATCH), r.stderr)  # exit 0 either way: the message decides
            wrong = authelia("crypto", "hash", "validate", f"--password={secret}x", "--", digest)
            self.assertEqual((wrong.returncode, wrong.stdout.strip()), (0, NO_MATCH), wrong.stderr)


# Each run's Compose projects carry its pid, so one run's teardown never removes another's. The services keep the
# rendered subnets, addresses and loopback ports, which two runs cannot share: runs take turns on RUN_LOCK.
RUN = str(os.getpid())
PROJECT_PREFIXES = ("sso-stack-test-", "sso-ldaps-test-", "ok-ldap-t9-")
PROJECT = f"sso-stack-test-{RUN}"
RUN_LOCK = Path(tempfile.gettempdir()) / "sso-stack-test.lock"
_lock = []


def setUpModule():
    if not (REQUIRE or docker_ready()):
        return
    f = open(RUN_LOCK, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"\nwaiting for another sso-stack-test run ({RUN_LOCK})", file=sys.stderr)
        fcntl.flock(f, fcntl.LOCK_EX)
    _lock.append(f)
    remove_dead_runs()


def tearDownModule():
    for f in _lock:
        f.close()  # releases the lock


def remove_dead_runs():
    """Projects a crashed run of this file left behind (its pid no longer alive) hold the subnets and ports: take them down."""
    r = subprocess.run(["docker", "compose", "ls", "-a", "--format", "json"], capture_output=True, text=True, timeout=60, env=child_env())
    for p in json.loads(r.stdout or "[]") if r.returncode == 0 else []:
        name = p.get("Name", "")
        prefix = next((x for x in PROJECT_PREFIXES if name.startswith(x)), None)
        pid = name[len(prefix):] if prefix else ""
        if pid.isdigit() and pid != RUN and not Path(f"/proc/{pid}").exists():
            subprocess.run(["docker", "compose", "-p", name, "down", "-v"], capture_output=True, timeout=300, env=child_env())
SERVICES = ("lldap", "authelia")
# Authelia's notifier: its link, the TLS set init_secrets generates for its server name, its password key.
[LINK] = [lk for lk in RV["edge_tenant_model"]["links"] if lk["core_service"] == "authelia"]
SMTP_SERVER_NAME = RV["sso_smtp"]["tls_server_name"]
SMTP_TLS = next(base for base, name in init_secrets.TENANT_TLS_SETS.items() if name == SMTP_SERVER_NAME)
SMTP_PASSWORD_KEY = cfg.flat_key(re.fullmatch(r"\{\{\s*(\S+)\s*\}\}", cfg.load_raw()["sso_smtp"]["password"])[1])
CORE_GROUP = next((g for g in RV["sso_groups"] if g != "sso_people"), None)  # a group no tenant client asks about; the trimmed example has none
PLAIN_WEB = next((c for c in RV["authelia_oidc_clients"] if c["kind"] == "web"), None)  # a web client that does not ask for groups
_ENSURE = cfg.ENV.compile_expression(cfg.find_task(cfg.TASKS, cfg.SYNC["ensure"][0])["ansible.builtin.command"]["argv"].strip()[2:-2])(**RV)
SSO_GROUPS = _ENSURE[_ENSURE.index("--groups") + 1:_ENSURE.index("--bind-user")]  # the deploy's --groups, fixtures included
ROLE_GROUPS = [g["name"] for g in RV["edge_tenant_model"]["role_groups"]]
HEALTH_URLS = {"authelia": f"http://127.0.0.1:{cfg.V['authelia_port']}/api/health",
               "lldap": f"http://127.0.0.1:{cfg.V['lldap_ui_port']}/health"}
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
LLDAP_URL = f"http://127.0.0.1:{cfg.V['lldap_ui_port']}"


def stack_test_secrets():
    s = {k: secrets.token_urlsafe(48) for k in cfg.PLAIN_KEYS}
    for k in ("lldap_admin_password", "authelia_ldap_bind_password"):  # S6: the --opt=value form is what makes these work
        s[k] = "-" + s[k][1:]
    s["authelia_oidc_jwks_key"] = init_secrets.rsa_private_key_pem()
    s[SMTP_PASSWORD_KEY] = secrets.token_urlsafe(36)
    return s | init_secrets.oidc_client_pairs(CLIENT_KEYS)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect is read, never followed
        return None


def totp(seed):
    """RFC 6238 with Authelia's defaults: SHA1, 6 digits, 30 s."""
    digest = hmac.new(base64.b32decode(seed + "=" * (-len(seed) % 8)), struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def jwt_claims(token):
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


class Browser:
    """A session with the portal on Authelia's port, sending the public name's headers as Caddy does; keeps its cookies."""

    def __init__(self):
        self.cookies = {}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, method, path, json_body=None, form=None, headers=None):
        h = {"Host": cfg.AUTH, "X-Forwarded-Proto": "https", **(headers or {})}
        data = None
        if json_body is not None:
            data, h["Content-Type"] = json.dumps(json_body).encode(), "application/json"
        elif form is not None:
            data, h["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        req = urllib.request.Request(f"http://127.0.0.1:{cfg.V['authelia_port']}{path}", data=data, headers=h, method=method)
        try:
            r = self.opener.open(req, timeout=30)
        except urllib.error.HTTPError as e:  # every 3xx and error status
            r = e
        with r:
            for c in r.headers.get_all("Set-Cookie") or []:
                name, _, value = c.split(";", 1)[0].partition("=")
                self.cookies[name.strip()] = value
            return r.status, r.headers, r.read()


def smtp_tls_pki():
    """The STARTTLS set of the smtp link's listener as init_secrets generates it, for the notifier's server name."""
    return init_secrets.tls_set_pki(SMTP_TLS, SMTP_SERVER_NAME)


def smtp_ca_pem():
    """The public CA certificate only: Authelia's certificates_directory needs it, nothing else of the set."""
    return smtp_tls_pki()[f"{SMTP_TLS}_ca_crt"]


class SsoStack(unittest.TestCase):
    """The deploy's create -> chown 10001 0700 -> up sequence on the rendered services, fresh volumes, real env files."""

    @classmethod
    def tenant(cls, s, pki):
        """The services, networks and volumes a subclass adds to the project beside the core's pair."""
        return {"services": {}, "networks": {}, "volumes": {}}

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.dir.chmod(0o750)
        s = stack_test_secrets()
        pki = smtp_tls_pki()  # one set: Authelia trusts the CA that signed its peer's listener certificate
        (cls.dir / "authelia").mkdir(mode=0o750)
        (cls.dir / "authelia/config").mkdir(mode=0o755)
        (cls.dir / "authelia/config/certs").mkdir(mode=0o755)
        cls.smtp_ca = cls.dir / "authelia/config/certs/authelia-smtp-ca.crt"
        cls.smtp_ca.write_text(pki[f"{SMTP_TLS}_ca_crt"])
        cls.smtp_ca.chmod(0o644)
        (cls.dir / "lldap").mkdir(mode=0o750)
        tenant = cls.tenant(s, pki)
        conf = cls.dir / "authelia/config/configuration.yml"
        conf.write_text(cfg.render(s, RV))
        conf.chmod(0o644)
        for task, path in ((cfg.AUTHELIA_ENV_TASK, "authelia/authelia.env"), (cfg.LLDAP_ENV_TASK, "lldap/lldap.env")):
            (cls.dir / path).write_text(cfg.render_env(task, s))  # compose's env_file: the deploy's single-quoted shape
            (cls.dir / path).chmod(0o600)
        # One project: the core's services and networks, and a subclass's tenant, on fresh volumes.
        services = {**{n: cfg.S[n] for n in SERVICES}, **tenant["services"]}
        networks = {n: cfg.COMPOSE["networks"][n] for n in ("authelia", LINK["name"])} | tenant["networks"]
        mini = {"name": PROJECT, "services": services, "networks": networks,
                "volumes": {**{v: cfg.COMPOSE["volumes"][v] for v in (f"{n}-data" for n in SERVICES)}, **tenant["volumes"]}}
        (cls.dir / "compose.yml").write_text(yaml.safe_dump(mini))
        cls.compose("down", "-v", check=False)  # a stale project from a crashed run
        cls.compose("create", "--no-recreate", "lldap", "authelia")
        for name in SERVICES:
            data = cls.docker("volume", "inspect", "--format", "{{.Mountpoint}}", f"{PROJECT}_{name}-data").stdout.strip()
            subprocess.run(["sudo", "-n", "chown", "10001:10001", data], check=True, env=child_env())
            subprocess.run(["sudo", "-n", "chmod", "0700", data], check=True, env=child_env())
        cls.secrets = s
        start = time.monotonic()
        # Authelia's startup check binds as its account and exits on failure: lldap, ensure and reconcile come first.
        cls.ensure_first = cls.reconcile_first = None
        up = cls.compose("up", "-d", "--wait", "--wait-timeout", "120", "lldap", check=False)
        if up.returncode == 0:
            cls.ensure_first = cls.sync("ensure")
            cls.reconcile_first = cls.sync("reconcile")
            up = cls.compose("up", "-d", "--wait", "--wait-timeout", "120", check=False)
        cls.up_seconds = time.monotonic() - start
        cls.up = up
        if up.returncode != 0:
            print(f"\ncompose up failed:\n{up.stdout}{up.stderr}\n{cls.compose('logs', '--no-color', check=False).stdout}",
                  file=sys.stderr)

    @staticmethod
    def write_owner_only(path, text):
        """Created owner-only (0600) from the start, never written first and narrowed after."""
        path.unlink(missing_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(text)

    @classmethod
    def sync(cls, cmd):
        """The deploy's call: the real script, its secrets on stdin only."""
        args = [sys.executable, str(ROOT / "scripts/sso_sync.py"), cmd, "--lldap-url", LLDAP_URL,
                "--compose", str(cls.dir / "compose.yml")]
        if cmd == "ensure":
            args += ["--groups", *SSO_GROUPS, "--bind-user", cfg.V["authelia_ldap_bind_user"],
                     "--bind-email", cfg.V["authelia_ldap_bind_email"]]
        stdin = {"admin_password": cls.secrets["lldap_admin_password"]}
        if cmd == "ensure":
            stdin["bind_password"] = cls.secrets["authelia_ldap_bind_password"]
        since = time.time()
        r = subprocess.run(args, capture_output=True, text=True, input=json.dumps(stdin), timeout=600, env=child_env())
        if cmd == "ensure":  # what docker recorded of this run's execs
            time.sleep(1)
            cls.ensure_events = subprocess.run(
                ["docker", "events", "--since", f"{since - 1:.0f}", "--until", f"{time.time() + 1:.0f}", "--format", "{{json .}}"],
                capture_output=True, text=True, timeout=60, env=child_env()).stdout
            cls.ensure_events = "".join(line + "\n" for line in cls.ensure_events.splitlines()
                                        if json.loads(line)["timeNano"] >= since * 1e9)
        return r

    @classmethod
    def lldap(cls):
        return sso_sync.Lldap(LLDAP_URL, cls.secrets["lldap_admin_password"])

    @classmethod
    def tearDownClass(cls):
        cls.compose("down", "-v", check=False)
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def compose(cls, *args, check=True):
        return subprocess.run(["docker", "compose", "-f", str(cls.dir / "compose.yml"), *args],
                              capture_output=True, text=True, check=check, timeout=300, env=child_env())

    @staticmethod
    def docker(*args):
        return subprocess.run(["docker", *args], capture_output=True, text=True, check=True, timeout=60, env=child_env())

    def inspect(self, name):
        cid = self.compose("ps", "-aq", name).stdout.strip()
        return json.loads(self.docker("inspect", cid).stdout)[0]

    def wait_healthy(self, timeout=120):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            states = {n: self.inspect(n)["State"].get("Health", {}).get("Status") for n in SERVICES}
            if set(states.values()) == {"healthy"}:
                return time.monotonic() - (deadline - timeout)
            time.sleep(2)
        self.fail(f"not healthy within {timeout}s: {states}\n{self.compose('logs', '--no-color', check=False).stdout}")

    def get(self, url):
        with NO_PROXY.open(url, timeout=10) as r:
            return r.status


    def assertSummary(self, r, want, rc=0):
        self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout), want)
        for text in (r.stdout, r.stderr):  # N10: usernames and counts only
            self.assertNotRegex(text, r"[0-9a-f]{8}-[0-9a-f]{4}-")
            self.assertNotIn("@", text)
            for v in self.secrets.values():
                self.assertNotIn(v, text)

    def people_state(self):
        bind = cfg.V["authelia_ldap_bind_user"]
        st = self.lldap().state()
        users = [u for u in st["users"] if u["id"] != bind]
        bind_groups = [u["groups"] for u in st["users"] if u["id"] == bind]
        return st["groups"], users, bind_groups, st["schema"]

    def add_person(self, uid, groups):
        ld = self.lldap()
        ld.gql("mutation($u: CreateUserInput!) { createUser(user: $u) { id } }", {"u": {"id": uid, "email": f"{uid}@example.test"}})
        ids = {g["displayName"]: g["id"] for g in ld.state()["groups"]}
        for g in groups:
            ld.gql("mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }", {"u": uid, "g": ids[g]})
        password = "-" + secrets.token_urlsafe(24)
        self.set_password(uid, password)
        return password

    def set_password(self, uid, password):
        ld = self.lldap()
        subprocess.run(["docker", "compose", "-f", str(self.dir / "compose.yml"), "exec", "-T", "-e", "LLDAP_USER_PASSWORD", "lldap",
                        "/app/lldap_set_password", "--base-url", "http://localhost:17170", f"--token={ld.token}", "--username", uid],
                       env=child_env({"LLDAP_USER_PASSWORD": password}), capture_output=True, check=True, timeout=60)
        ld.logout()

    def sub_in_lldap(self, uid):
        u = next(u for u in self.lldap().state()["users"] if u["id"] == uid)
        return next((a["value"][0] for a in u["attributes"] if a["name"] == sso_sync.SUB_ATTRIBUTE), None)

    def set_sub_in_lldap(self, uid, sub):
        self.lldap().gql("mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }",
                         {"u": {"id": uid, "insertAttributes": [{"name": sso_sync.SUB_ATTRIBUTE, "value": [sub]}]}})

    def export(self):
        return sso_sync.authelia_export(str(self.dir / "compose.yml"))

    def first_factor(self, username, password):
        req = urllib.request.Request(f"http://127.0.0.1:{cfg.V['authelia_port']}/api/firstfactor", method="POST",
                                     data=json.dumps({"username": username, "password": password, "keepMeLoggedIn": False}).encode(),
                                     headers={"Content-Type": "application/json", "Host": cfg.AUTH, "X-Forwarded-Proto": "https"})
        try:
            with NO_PROXY.open(req, timeout=10) as r:
                return r.status, json.load(r).get("status")
        except urllib.error.HTTPError as e:
            return e.code, json.load(e).get("status")

    def wipe_authelia_data(self):
        self.compose("down")
        self.docker("volume", "rm", f"{PROJECT}_authelia-data")
        self.compose("create", "--no-recreate", "lldap", "authelia")
        data = self.docker("volume", "inspect", "--format", "{{.Mountpoint}}", f"{PROJECT}_authelia-data").stdout.strip()
        subprocess.run(["sudo", "-n", "chown", "10001:10001", data], check=True, env=child_env())
        subprocess.run(["sudo", "-n", "chmod", "0700", data], check=True, env=child_env())
        self.compose("up", "-d", "--wait", "--wait-timeout", "120", "lldap")

    def authorize(self, browser, client, scope, secret=None):
        """The authorization code flow with PKCE and explicit consent, as a relying party runs it; returns the token
        response, or {"error": <code>} when the authorization request is refused."""
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        redirect_uri = client["redirect_uris"][0]
        query = urllib.parse.urlencode({"client_id": client["client_id"], "response_type": "code", "redirect_uri": redirect_uri,
                                        "scope": scope, "state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16),
                                        "code_challenge": challenge, "code_challenge_method": "S256"})
        status, headers, body = browser.call("GET", f"/api/oidc/authorization?{query}")
        if status not in (302, 303):  # an error the response mode cannot redirect is a JSON body
            return {"error": json.loads(body).get("error")}
        location = urllib.parse.urlsplit(headers["Location"])
        params = urllib.parse.parse_qs(location.query)
        if "error" in params:
            return {"error": params["error"][0]}
        self.assertEqual(location.path, "/consent/openid/decision", headers["Location"])  # consent_mode: explicit
        status, _, body = browser.call("POST", "/api/oidc/consent", json_body={
            "flow_id": params["flow_id"][0], "client_id": client["client_id"], "consent": True, "pre_configure": False})
        self.assertEqual(status, 200, body)
        again = urllib.parse.urlsplit(json.loads(body)["data"]["redirect_uri"])
        status, headers, body = browser.call("GET", f"{again.path}?{again.query}")
        self.assertIn(status, (302, 303), body)
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)
        self.assertIn("code", params, headers["Location"])
        form = {"grant_type": "authorization_code", "code": params["code"][0], "redirect_uri": redirect_uri, "code_verifier": verifier}
        auth = {}
        if secret is None:  # public client
            form["client_id"] = client["client_id"]
        else:  # client_secret_basic
            pair = f"{urllib.parse.quote(client['client_id'], safe='')}:{urllib.parse.quote(secret, safe='')}"
            auth["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        status, _, body = Browser().call("POST", "/api/oidc/token", form=form, headers=auth)
        self.assertEqual(status, 200, body)
        return json.loads(body)

    def userinfo(self, access_token):
        status, _, body = Browser().call("GET", "/api/oidc/userinfo", headers={"Authorization": f"Bearer {access_token}"})
        self.assertEqual(status, 200, body)
        return json.loads(body)


@unittest.skipUnless(REQUIRE or docker_ready(), "docker is required")
class HardenedStart(SsoStack):
    def test_both_start_healthy_read_only_as_10001_and_again_after_a_restart(self):
        self.assertEqual(self.up.returncode, 0, self.up.stdout + self.up.stderr)
        self.assertLessEqual(self.up_seconds, 120)
        print(f"\nhealthy after up: {self.up_seconds:.0f}s", file=sys.stderr)
        for name in SERVICES:
            c = self.inspect(name)
            self.assertEqual(c["State"]["Health"]["Status"], "healthy", name)
            self.assertEqual(c["Config"]["Image"], cfg.V[f"{name}_image"], name)  # the pins in versions.yml
            self.assertEqual(c["Config"]["Healthcheck"]["Test"], cfg.S[name]["healthcheck"]["test"], name)
            self.assertEqual(c["Config"]["User"], "10001:10001", name)
            self.assertEqual(self.compose("exec", "-T", name, "id", "-u").stdout.strip(), "10001", name)
            self.assertIs(c["HostConfig"]["ReadonlyRootfs"], True, name)
            self.assertEqual(c["HostConfig"]["CapDrop"], ["ALL"], name)
            self.assertEqual(c["HostConfig"]["SecurityOpt"], ["no-new-privileges:true"], name)
            self.assertEqual(self.get(HEALTH_URLS[name]), 200, name)
        self.assertEqual(self.inspect("authelia")["Config"]["Healthcheck"]["Test"],
                         ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:9091/api/health"])  # not the image's healthcheck.sh
        self.compose("restart", *SERVICES)
        print(f"healthy after restart: {self.wait_healthy():.0f}s", file=sys.stderr)
        for name in SERVICES:
            self.assertEqual(self.get(HEALTH_URLS[name]), 200, name)

    @tenant_test_vars.home_only
    def test_role_groups_exist_after_the_sync_and_only_clients_that_ask_receive_groups(self):
        r = self.compose("up", "-d", "--wait", "--wait-timeout", "120", *SERVICES, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(ROLE_GROUPS, ["ok-admin", "ok-member", "ok-mcp-reader"])
        self.assertLessEqual(set(ROLE_GROUPS), {g["displayName"] for g in self.lldap().state()["groups"]})  # made by the ensure
        groups = ["sso_people", "ok", "ok-mcp", CORE_GROUP, "ok-admin", "ok-mcp-reader"]
        password = self.add_person("t8person", groups)
        # the sync test counts sso_people members: leave the stack as this test found it
        self.addCleanup(lambda: self.lldap().gql("mutation($u: String!) { deleteUser(userId: $u) { ok } }", {"u": "t8person"}))
        seed = base64.b32encode(os.urandom(32)).decode().rstrip("=")
        r = self.compose("run", "--rm", "--no-deps", "-T", "authelia", "authelia", "storage", "user", "totp", "generate", "t8person",
                         "--secret", seed, "--config", "/config/configuration.yml", check=False)
        self.assertEqual(r.returncode, 0, "totp generate failed")
        browser = Browser()
        status, _, body = browser.call("POST", "/api/firstfactor",
                                       json_body={"username": "t8person", "password": password, "keepMeLoggedIn": False})
        self.assertEqual((status, json.loads(body)["status"]), (200, "OK"), body)
        status, _, body = browser.call("POST", "/api/secondfactor/totp", json_body={"token": totp(seed)})  # policies are two_factor
        self.assertEqual((status, json.loads(body)["status"]), (200, "OK"), body)
        clients = {c["client_id"]: c for c in cfg.parse((self.dir / "authelia/config/configuration.yml").read_text())
                   ["identity_providers"]["oidc"]["clients"]}

        # A web client that asks: the ID token and userinfo carry every group the person is in, other tenants' too.
        web = self.authorize(browser, clients["ok"], "openid profile email groups", self.secrets["authelia_client_secret_ok"])
        self.assertEqual(sorted(jwt_claims(web["id_token"])["groups"]), sorted(groups))
        self.assertEqual(sorted(self.userinfo(web["access_token"])["groups"]), sorted(groups))
        # A web client that does not ask cannot request the scope, and nothing it receives carries the claim.
        self.assertEqual(self.authorize(browser, clients[PLAIN_WEB["id"]], "openid profile email groups"), {"error": "invalid_scope"})
        plain = self.authorize(browser, clients[PLAIN_WEB["id"]], "openid profile email",
                               self.secrets[PLAIN_WEB["key"].removesuffix("_pbkdf2")])
        self.assertNotIn("groups", jwt_claims(plain["id_token"]))
        self.assertNotIn("groups", self.userinfo(plain["access_token"]))
        # An MCP client that asks: its JWT access token carries them.
        mcp = self.authorize(browser, clients["ok-mcp-claude-roles"], "ok-mcp groups")
        self.assertEqual(sorted(jwt_claims(mcp["access_token"])["groups"]), sorted(groups))
        # An MCP client that does not ask.
        self.assertEqual(self.authorize(browser, clients["ok-mcp-claude"], "ok-mcp groups"), {"error": "invalid_scope"})
        self.assertNotIn("groups", jwt_claims(self.authorize(browser, clients["ok-mcp-claude"], "ok-mcp")["access_token"]))
        print("\ngroups claim: released to ok (ID token, userinfo) and ok-mcp-claude-roles (access token) only", file=sys.stderr)

    @tenant_test_vars.home_only
    def test_the_sync_ensures_lldap_and_reconciles_each_sub_on_the_live_pair(self):
        self.assertEqual(self.up.returncode, 0, self.up.stdout + self.up.stderr)
        self.assertSummary(self.ensure_first, {"created_groups": SSO_GROUPS, "created_attribute": True,
                                               "created_bind_user": True})
        self.assertSummary(self.reconcile_first, {"copied_to_lldap": [], "added_to_authelia": [], "mismatched": [], "unchanged": 0})
        person_pw = self.add_person("t6person", ["sso_people"])
        outsider_pw = self.add_person("t6outsider", [CORE_GROUP])

        before = self.people_state()  # S22: a second ensure changes no person, membership, group or attribute
        self.assertSummary(self.sync("ensure"), {"created_groups": [], "created_attribute": False, "created_bind_user": False})
        self.assertEqual(self.people_state(), before)
        print("\nensure twice: second run changed nothing", file=sys.stderr)

        execs = [e for e in map(json.loads, self.ensure_events.splitlines()) if e.get("Action", "").startswith("exec_")
                 and "lldap_set_password" in e["Action"]]
        self.assertTrue(execs, "no exec event recorded for lldap_set_password")
        for name in ("lldap_admin_password", "authelia_ldap_bind_password"):
            self.assertFalse(self.secrets[name] in self.ensure_events, name)  # no value in the failure message
        tokens = set(re.findall(r"--token=([A-Za-z0-9._-]+)", self.ensure_events))
        self.assertTrue(tokens)
        for token in tokens:  # revoked before ensure exits
            req = urllib.request.Request(f"{LLDAP_URL}/api/graphql", method="POST", data=b'{"query":"{ groups { id } }"}',
                                         headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
            with self.assertRaises(urllib.error.HTTPError) as e:
                NO_PROXY.open(req, timeout=10)
            self.assertEqual(e.exception.code, 401)
        print(f"docker events: {len(execs)} exec events, no lldap password in them, their token rejected (401)", file=sys.stderr)

        refused = {u: self.first_factor(u, pw) for u, pw in (
            ("t6outsider", outsider_pw), ("admin", self.secrets["lldap_admin_password"]),
            (cfg.V["authelia_ldap_bind_user"], self.secrets["authelia_ldap_bind_password"]))}
        accepted = self.first_factor("t6person", person_pw)  # the control: the same call succeeds for sso_people
        print(f"firstfactor: refused {refused}, sso_people member {accepted}", file=sys.stderr)
        self.assertEqual(accepted, (200, "OK"))
        for u, (code, status) in refused.items():
            self.assertEqual((code, status), (401, "KO"), u)

        # Case 1: a first login minted the sub in Authelia; lldap has none -> copied.
        sub = str(uuid.uuid4())
        add = self.compose("run", "--rm", "--no-deps", "-T", "authelia", "authelia", "storage", "user", "identifiers", "add",
                           "t6person", "--identifier", sub, "--service", "openid", "--config", "/config/configuration.yml",
                           check=False)
        self.assertEqual(add.returncode, 0, "identifiers add failed")
        self.assertSummary(self.sync("reconcile"), {"copied_to_lldap": ["t6person"], "added_to_authelia": [], "mismatched": [],
                                                    "unchanged": 0})
        self.assertEqual(self.sub_in_lldap("t6person"), sub)
        print("reconcile case 1: copied to lldap, read back equal", file=sys.stderr)

        # Case 2: Authelia's database lost -> added back from lldap, the same sub.
        self.wipe_authelia_data()
        self.assertSummary(self.sync("reconcile"), {"copied_to_lldap": [], "added_to_authelia": ["t6person"], "mismatched": [],
                                                    "unchanged": 0})
        self.assertEqual(self.export(), {"t6person": sub})
        self.compose("up", "-d", "--wait", "--wait-timeout", "120")
        print("reconcile case 2: added back to Authelia, export shows the same sub", file=sys.stderr)

        # Case 3: both present and different -> exit 2, neither store changes.
        other = str(uuid.uuid4())
        self.set_sub_in_lldap("t6person", other)
        self.assertSummary(self.sync("reconcile"), {"copied_to_lldap": [], "added_to_authelia": [], "mismatched": ["t6person"],
                                                    "unchanged": 0}, rc=2)
        self.assertEqual((self.export(), self.sub_in_lldap("t6person")), ({"t6person": sub}, other))
        print("reconcile case 3: mismatch refused with exit 2, both stores unchanged", file=sys.stderr)



# ---------- Task 9: the directory's LDAPS for a tenant with `ldap: true` (the fixture ok-ldap beside the real tenants) ----------
LV = tenant_test_vars.with_fixtures_beside_real(cfg.load_vars(), tenant_test_vars.LDAP_FIXTURE_REGISTRY)
LM = LV["edge_tenant_model"]
OK_LDAP = next(t for t in LM["tenants"] if t["name"] == "ok-ldap")
[DIR_LINK] = [lk for lk in LM["links"] if lk["core_service"] == "lldap"]
[ACCOUNT] = LM["ldap_accounts"]
LDAPS_PROJECT = f"sso-ldaps-test-{RUN}"
TENANT_PROJECT = f"ok-ldap-t9-{RUN}"  # the rendered tenant's project, renamed for this run
LINK_NET = f"{DIR_LINK['network']}-{RUN}"  # the link's Docker name edge_<link>, for this run
STANDIN = cfg.V["lldap_image"]  # the tenant's API as a container that only sleeps, on the rendered tenant compose file


def ldap3():
    import warnings
    with warnings.catch_warnings():  # its pyasn1 imports warn at import time
        warnings.simplefilter("ignore", DeprecationWarning)
        import ldap3 as module  # requirements-dev.in, tests only
    import ldap3.core.tls as tls
    if not getattr(tls.create_default_context, "lenient", False):
        strict = tls.create_default_context

        # Python 3.13's default context wants keyUsage on a CA, which the tls_set CAs (openssl req -x509) lack; the kit's
        # client (Go) and OpenSSL verify them without it.
        def lenient(*args, **kwargs):
            ctx = strict(*args, **kwargs)
            ctx.verify_flags &= ~__import__("ssl").VERIFY_X509_STRICT
            return ctx
        lenient.lenient = True
        tls.create_default_context = lenient
    return module


@unittest.skipUnless(REQUIRE or docker_ready(), "docker is required")
class TestBindAccountCannotWrite(unittest.TestCase):
    """The core's lldap rendered with LDAPS on, its link to the fixture tenant ok-ldap, `sso_sync.py ensure` with that tenant's
    account; the tenant rendered by the model, its API a stand-in on the link. Plan Task 9's TestBindAccountCannotWrite."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.dir.chmod(0o750)
        s = stack_test_secrets()
        s[ACCOUNT["key"]] = "-" + secrets.token_urlsafe(36)
        s |= init_secrets.tls_set_pki("lldap_ldaps", LM["ldaps"]["host"])
        cls.secrets = s
        (cls.dir / "lldap").mkdir(mode=0o750)
        (cls.dir / "lldap/lldap.env").write_text(cfg.render_env(cfg.LLDAP_ENV_TASK, s))
        (cls.dir / "lldap/lldap.env").chmod(0o600)
        cls.write_pair(s["lldap_ldaps_server_crt"], s["lldap_ldaps_server_key"])
        core = yaml.safe_load(cfg.ENV.from_string(cfg.COMPOSE_TEXT).render(**LV, ansible_managed="t"))
        # The link keeps its Docker name edge_<link>, which the tenant's compose file names as external.
        nets = {"authelia": core["networks"]["authelia"], DIR_LINK["name"]: {**core["networks"][DIR_LINK["name"]], "name": LINK_NET}}
        mini = {"name": LDAPS_PROJECT, "services": {"lldap": core["services"]["lldap"]}, "networks": nets, "volumes": {"lldap-data": None}}
        (cls.dir / "compose.yml").write_text(yaml.safe_dump(mini))
        cls.compose("down", "-v", check=False)
        cls.compose("create", "--no-recreate", "lldap")
        data = cls.docker("volume", "inspect", "--format", "{{.Mountpoint}}", f"{LDAPS_PROJECT}_lldap-data").stdout.strip()
        subprocess.run(["sudo", "-n", "chown", "10001:10001", data], check=True, env=child_env())
        subprocess.run(["sudo", "-n", "chmod", "0700", data], check=True, env=child_env())
        cls.up = cls.compose("up", "-d", "--wait", "--wait-timeout", "120", "lldap", check=False)
        cls.ensure_out = cls.ensure({ACCOUNT["name"]: s[ACCOUNT["key"]]}) if cls.up.returncode == 0 else None
        cls.person_pw = cls.add_person("t9person", ["ok-ldap", "ok-ldap-member"]) if cls.up.returncode == 0 else None
        cls.write_tenant()

    @classmethod
    def write_pair(cls, crt, key):
        d = cls.dir / "lldap/ldaps"
        own = ["sudo", "-n", "install", "-o", "10001", "-g", "10001"]
        subprocess.run([*own, "-d", "-m", "0700", str(d)], check=True, env=child_env())
        for name, text, mode in (("cert.pem", crt, "0444"), ("key.pem", key, "0400")):
            staged = cls.dir / f"staged-{name}"
            SsoStack.write_owner_only(staged, text)
            subprocess.run([*own, "-m", mode, str(staged), str(d / name)], check=True, env=child_env())
            staged.unlink()

    @classmethod
    def write_tenant(cls):
        """roles/tenant's files for ok-ldap; the only test change: each service runs the stand-in, sleeping."""
        cls.tdir = cls.dir / "tenant"
        cls.tdir.mkdir(mode=0o750)
        text, _ = snapshot.environments({})
        rendered = tenant_model.render(OK_LDAP, cls.secrets | {"ok_ldap_internal_api_token": "t" * 40}, LV)
        files = snapshot.tenant_files(text, {"authelia_public_hostname": LV["authelia_public_hostname"], "ansible_managed": "t"},
                                      OK_LDAP, rendered)
        compose = yaml.safe_load(files.pop("compose.yml"))
        assert compose["networks"][DIR_LINK["name"]] == {"external": True, "name": DIR_LINK["network"]}
        compose["name"], compose["networks"][DIR_LINK["name"]]["name"] = TENANT_PROJECT, LINK_NET
        for svc in compose["services"].values():
            svc |= {"image": STANDIN, "entrypoint": ["sleep", "infinity"]}
        (cls.tdir / "compose.yml").write_text(yaml.safe_dump(compose))
        for name, content in files.items():
            SsoStack.write_owner_only(cls.tdir / name, content)
        cls.api_env = snapshot.parse_dotenv(files["ok-ldap-api.env"])
        for f in rendered["files"]:
            (cls.tdir / f["path"]).parent.mkdir(parents=True, exist_ok=True)
            SsoStack.write_owner_only(cls.tdir / f["path"], f["content"])
            subprocess.run(["sudo", "-n", "chmod", f["mode"], str(cls.tdir / f["path"])], check=True, env=child_env())
        cls.tenant_up = cls.tcompose("up", "-d", check=False)

    @classmethod
    def tearDownClass(cls):
        cls.tcompose("down", check=False)
        cls.compose("down", "-v", check=False)
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def compose(cls, *args, check=True):
        return subprocess.run(["docker", "compose", "-f", str(cls.dir / "compose.yml"), *args],
                              capture_output=True, text=True, check=check, timeout=300, env=child_env())

    @classmethod
    def tcompose(cls, *args, check=True):
        return subprocess.run(["docker", "compose", "-f", str(cls.tdir / "compose.yml"), *args],
                              capture_output=True, text=True, check=check, timeout=300, env=child_env())

    @staticmethod
    def docker(*args):
        return subprocess.run(["docker", *args], capture_output=True, text=True, check=True, timeout=60, env=child_env())

    @classmethod
    def ensure(cls, accounts):
        """The deploy's call, argv and stdin rendered from roles/stack/tasks/main.yml with the fixture model."""
        t = cfg.find_task(cfg.TASKS, cfg.SYNC["ensure"][0])["ansible.builtin.command"]
        argv = cfg.ENV.compile_expression(t["argv"].strip()[2:-2])(**{**LV, "edge_root": str(cls.dir)})
        argv[1] = str(ROOT / "scripts/sso_sync.py")
        argv[argv.index("--lldap-url") + 1] = LLDAP_URL
        argv[argv.index("--compose") + 1] = str(cls.dir / "compose.yml")
        stdin = json.loads(cfg.ENV.from_string(t["stdin"]).render(**LV, edge_secrets=cls.secrets))
        stdin["ldap_accounts"] = accounts
        return subprocess.run([sys.executable, *argv[1:]], capture_output=True, text=True, input=json.dumps(stdin), timeout=600, env=child_env())

    @classmethod
    def lldap(cls):
        return sso_sync.Lldap(LLDAP_URL, cls.secrets["lldap_admin_password"])

    def setUp(self):
        self.assertEqual(self.up.returncode, 0, self.up.stdout + self.up.stderr + self.compose("logs", "--no-color", check=False).stdout)
        self.assertEqual(self.ensure_out.returncode, 0, self.ensure_out.stderr)
        self.assertEqual(self.tenant_up.returncode, 0, self.tenant_up.stderr)

    def address(self, network):
        cid = self.compose("ps", "-q", "lldap").stdout.strip()
        return json.loads(self.docker("inspect", cid).stdout)[0]["NetworkSettings"]["Networks"][network]["IPAddress"]

    def ldaps(self, ca_pem=None):
        """A verified LDAPS server: lldap's address on the link, its certificate checked for the name in LDAP_URL."""
        l3 = ldap3()
        ca = self.dir / "client-ca.pem"
        ca.write_text(ca_pem or self.secrets["lldap_ldaps_ca_crt"])
        host = urllib.parse.urlsplit(self.api_env["LDAP_URL"]).hostname
        tls = l3.Tls(validate=__import__("ssl").CERT_REQUIRED, ca_certs_file=str(ca), valid_names=[host])
        return l3.Server(self.address(LINK_NET), port=urllib.parse.urlsplit(self.api_env["LDAP_URL"]).port,
                         use_ssl=True, tls=tls, connect_timeout=5)

    def bind(self, dn, password, server=None):
        c = ldap3().Connection(server or self.ldaps(), dn, password)
        self.addCleanup(c.unbind)
        return c, c.bind()

    def person_dn(self, uid):
        return f"uid={uid},ou=people,{LV['lldap_base_dn']}"

    def test_bind_account_cannot_write(self):
        env = self.api_env
        self.assertEqual((env["LDAP_URL"], env["LDAP_BIND_DN"]), ("ldaps://lldap:6360", f"uid=svc-ok-ldap,ou=people,{LV['lldap_base_dn']}"))
        svc, ok = self.bind(env["LDAP_BIND_DN"], env["LDAP_BIND_PASSWORD"])
        self.assertTrue(ok, svc.result)
        base = env["LDAP_BASE_DN"]
        svc.search(f"ou=people,{base}", "(uid=t9person)", attributes=["uid", "memberOf"])
        self.assertEqual(sorted(str(v) for v in svc.entries[0].memberOf),
                         [f"cn=ok-ldap,ou=groups,{base}", f"cn=ok-ldap-member,ou=groups,{base}"])
        svc.search(f"ou=groups,{base}", f"(member={self.person_dn('t9person')})", attributes=["cn"])
        self.assertEqual(sorted(str(e.cn) for e in svc.entries), ["ok-ldap", "ok-ldap-member"])
        l3 = ldap3()
        svc.modify(self.person_dn("t9person"), {"mail": [(l3.MODIFY_REPLACE, ["x@example.test"])]})
        self.assertNotEqual(svc.result["result"], 0, svc.result)
        try:
            changed = svc.extend.standard.modify_password(self.person_dn("t9person"), None, "-Changed-" + secrets.token_urlsafe(8))
        except l3.core.exceptions.LDAPException:
            changed = False
        self.assertFalse(changed)
        svc.add(self.person_dn("t9mallory"), ["inetOrgPerson"], {"uid": "t9mallory", "mail": "m@example.test"})
        self.assertNotEqual(svc.result["result"], 0, svc.result)
        svc.delete(self.person_dn("t9person"))
        self.assertNotEqual(svc.result["result"], 0, svc.result)
        svc.modify(f"cn=ok-ldap-member,ou=groups,{base}", {"member": [(l3.MODIFY_ADD, [env["LDAP_BIND_DN"]])]})
        self.assertNotEqual(svc.result["result"], 0, svc.result)
        svc.unbind()
        _, still = self.bind(self.person_dn("t9person"), self.person_pw)
        self.assertTrue(still)  # the person's password was not changed
        users = {u["id"]: u for u in self.lldap().state()["users"]}
        self.assertEqual([g["displayName"] for g in users["svc-ok-ldap"]["groups"]], ["lldap_strict_readonly"])
        self.assertNotIn("t9mallory", users)
        print("\nLDAPS verified for name lldap; the account reads memberOf and members, and modify, password change, add, "
              "delete and self-membership are refused", file=sys.stderr)

    def test_the_certificate_is_verified_for_its_name_against_the_sets_ca_only(self):
        other = init_secrets.tls_set_pki("other", "lldap")["other_ca_crt"]
        with self.assertRaises(ldap3().core.exceptions.LDAPSocketOpenError):
            self.bind(self.api_env["LDAP_BIND_DN"], self.api_env["LDAP_BIND_PASSWORD"], self.ldaps(other))
        tls = ldap3().Tls(validate=__import__("ssl").CERT_REQUIRED, ca_certs_file=str(self.dir / "client-ca.pem"), valid_names=["ldap"])
        wrong_name = ldap3().Server(self.address(LINK_NET), port=6360, use_ssl=True, tls=tls, connect_timeout=5)
        with self.assertRaises(ldap3().core.exceptions.LDAPSocketOpenError):
            self.bind(self.api_env["LDAP_BIND_DN"], self.api_env["LDAP_BIND_PASSWORD"], wrong_name)

    def api(self, script):
        return self.tcompose("exec", "-T", "ok-ldap-api", "sh", "-c", script, check=False)

    def test_from_the_api_lldap_resolves_and_its_ports_are_reachable_but_not_authelias_network(self):
        nets = self.tcompose("ps", "-q", "ok-ldap-api").stdout.strip()
        joined = sorted(json.loads(self.docker("inspect", nets).stdout)[0]["NetworkSettings"]["Networks"])
        self.assertEqual(joined, sorted([f"{TENANT_PROJECT}_ok-ldap", LINK_NET]))
        self.assertEqual(self.tcompose("ps", "-q", "ok-ldap-ui").returncode, 0)
        ui = json.loads(self.docker("inspect", self.tcompose("ps", "-q", "ok-ldap-ui").stdout.strip()).stdout)[0]
        self.assertEqual(sorted(ui["NetworkSettings"]["Networks"]), [f"{TENANT_PROJECT}_ok-ldap"])
        # Decision (docs/decisions.md): 3890 and 17170 stay reachable on the link; lldap cannot bind them apart from 6360.
        for port in (6360, 3890, 17170):
            r = self.api(f"nc -z -w 3 lldap {port}")
            self.assertEqual(r.returncode, 0, (port, r.stdout, r.stderr))
        r = self.api(f"nc -z -w 3 {self.address(f'{LDAPS_PROJECT}_authelia')} 3890")
        self.assertNotEqual(r.returncode, 0, "the API reached lldap on Authelia's network")
        self.assertNotEqual(self.api("nc -z -w 3 lldap 3891").returncode, 0)  # the control: a closed port is refused
        # curl speaks no LDAP: past a verified handshake it fails on the protocol (not 35 or 60); another CA fails it (60).
        r = self.api('curl -sS --max-time 5 --cacert "$LDAP_CA_FILE" https://lldap:6360/ -o /dev/null; echo "rc=$?"')
        rc = int(r.stdout.strip().rsplit("rc=", 1)[1])
        self.assertNotIn(rc, (6, 7, 35, 51, 60), r.stderr)
        r = self.api('curl -sS --max-time 5 https://lldap:6360/ -o /dev/null; echo "rc=$?"')
        self.assertEqual(int(r.stdout.strip().rsplit("rc=", 1)[1]), 60, r.stderr)

    def test_authelias_plain_path_still_binds(self):
        plain = ldap3().Server(self.address(f"{LDAPS_PROJECT}_authelia"), port=3890, connect_timeout=5)
        c = ldap3().Connection(plain, f"uid={LV['authelia_ldap_bind_user']},ou=people,{LV['lldap_base_dn']}",
                               self.secrets["authelia_ldap_bind_password"])
        self.addCleanup(c.unbind)
        self.assertTrue(c.bind(), c.result)

    def test_ensure_is_idempotent_rotates_and_removes_the_account_and_never_a_person(self):
        again = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]]})
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(json.loads(again.stdout)["created_ldap_accounts"], [])
        old, new = self.secrets[ACCOUNT["key"]], "-" + secrets.token_urlsafe(36)
        try:
            rotated = self.ensure({ACCOUNT["name"]: new})
            self.assertEqual(rotated.returncode, 0, rotated.stderr)
            self.assertFalse(self.bind(self.api_env["LDAP_BIND_DN"], old)[1])
            self.assertTrue(self.bind(self.api_env["LDAP_BIND_DN"], new)[1])
            gone = self.ensure({})  # the tenant stopped asking, or was retired
            self.assertEqual(gone.returncode, 0, gone.stderr)
            self.assertEqual(json.loads(gone.stdout)["deleted_ldap_accounts"], ["svc-ok-ldap"])
            users = {u["id"] for u in self.lldap().state()["users"]}
            self.assertNotIn("svc-ok-ldap", users)
            self.assertIn("t9person", users)
            self.assertTrue(self.bind(self.person_dn("t9person"), self.person_pw)[1])
        finally:
            back = self.ensure({ACCOUNT["name"]: old})
            self.assertEqual(back.returncode, 0, back.stderr)
        self.assertTrue(self.bind(self.api_env["LDAP_BIND_DN"], old)[1])

    @classmethod
    def add_person(cls, uid, groups, email=None):
        ld = cls.lldap()
        ld.gql("mutation($u: CreateUserInput!) { createUser(user: $u) { id } }", {"u": {"id": uid, "email": email or f"{uid}@example.test"}})
        ids = {g["displayName"]: g["id"] for g in ld.state()["groups"]}
        for g in groups:
            ld.gql("mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }", {"u": uid, "g": ids[g]})
        ld.logout()
        password = "-" + secrets.token_urlsafe(24)
        ld = cls.lldap()
        subprocess.run(["docker", "compose", "-f", str(cls.dir / "compose.yml"), "exec", "-T", "-e", "LLDAP_USER_PASSWORD", "lldap",
                        "/app/lldap_set_password", "--base-url", "http://localhost:17170", f"--token={ld.token}", "--username", uid],
                       env=child_env({"LLDAP_USER_PASSWORD": password}), capture_output=True, check=True, timeout=60)
        ld.logout()
        return password

    def self_service(self, uid, password, query, variables):
        """What a user may do through lldap's HTTP API (17170) with only their own password."""
        login = urllib.request.Request(f"{LLDAP_URL}/auth/simple/login", json.dumps({"username": uid, "password": password}).encode(),
                                       {"Content-Type": "application/json"})
        with NO_PROXY.open(login, timeout=10) as r:
            token = json.load(r)["token"]
        req = urllib.request.Request(f"{LLDAP_URL}/api/graphql", json.dumps({"query": query, "variables": variables}).encode(),
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        with NO_PROXY.open(req, timeout=10) as r:
            return json.load(r)

    def user(self, uid):
        return {u["id"]: u for u in self.lldap().state()["users"]}.get(uid)

    def test_a_person_holding_the_account_name_is_refused_never_adopted(self):
        pw = self.add_person("svc-intruder", [])
        before = self.user("svc-intruder")
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]], "svc-intruder": "-" + secrets.token_urlsafe(24)})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("svc-intruder exists in no group", r.stderr)
        self.assertEqual(self.user("svc-intruder"), before)
        self.assertTrue(self.bind(self.person_dn("svc-intruder"), pw)[1])  # its password unchanged
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]]})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("svc-intruder", json.loads(r.stdout)["left_ldap_accounts"])
        self.assertEqual(self.user("svc-intruder"), before)

    def test_a_removed_tenants_account_holding_a_new_tenants_marker_is_cleared_in_the_same_run(self):
        # As if svc-t9x's tenant was compromised (its account set this email) and is removed as Y arrives.
        self.add_person("svc-t9x", ["lldap_strict_readonly"], email="svc-t9y@ldap.invalid")
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]], "svc-t9y": "-" + secrets.token_urlsafe(24)})
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out["repaired_ldap_emails"], out["created_ldap_accounts"], out["deleted_ldap_accounts"]),
                         (["svc-t9x"], ["svc-t9y"], ["svc-t9x"]))
        self.assertIsNone(self.user("svc-t9x"))
        self.assertEqual(self.user("svc-t9y")["email"], "svc-t9y@ldap.invalid")
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]]})  # Y removed again: its marked account goes
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["deleted_ldap_accounts"], ["svc-t9y"])

    def test_an_administrators_own_read_only_svc_account_is_never_deleted(self):
        pw = self.add_person("svc-ops", ["lldap_strict_readonly"], email="ops@example.test")  # lldap's service-account pattern
        before = self.user("svc-ops")
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]]})
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertNotIn("svc-ops", out["deleted_ldap_accounts"])
        self.assertIn("svc-ops", out["left_ldap_accounts"])
        self.assertEqual(self.user("svc-ops"), before)
        self.assertTrue(self.bind(self.person_dn("svc-ops"), pw)[1])

    def test_a_svc_person_in_sso_people_with_the_marker_email_is_neither_deleted_nor_adopted(self):
        pw = self.add_person("svc-t9p", ["sso_people"], email="svc-t9p@ldap.invalid")
        before = self.user("svc-t9p")
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]]})
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertNotIn("svc-t9p", out["deleted_ldap_accounts"])
        self.assertIn("svc-t9p", out["left_ldap_accounts"])
        self.assertEqual(self.user("svc-t9p"), before)
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]], "svc-t9p": "-" + secrets.token_urlsafe(24)})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("svc-t9p exists in group(s) sso_people", r.stderr)
        self.assertEqual(self.user("svc-t9p"), before)
        self.assertTrue(self.bind(self.person_dn("svc-t9p"), pw)[1])

    def test_what_the_account_can_do_to_itself_and_that_a_deploy_puts_it_back(self):
        """lldap's self-service with the bind password alone: its own email and display name over HTTP and its own
        password over HTTP or LDAP, nothing about anyone else, no group and no deletion. The next ensure repairs both."""
        name, pw = ACCOUNT["name"], self.secrets[ACCOUNT["key"]]
        upd = "mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }"
        self.assertEqual(self.self_service(name, pw, upd, {"u": {"id": name, "email": "t9changed@example.test"}}),
                         {"data": {"updateUser": {"ok": True}}})
        self.assertEqual(self.user(name)["email"], "t9changed@example.test")
        for query, variables in ((upd, {"u": {"id": "t9person", "email": "x@example.test"}}),
                                 ("mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }",
                                  {"u": name, "g": next(g["id"] for g in self.lldap().state()["groups"] if g["displayName"] == "ok-ldap")}),
                                 ("mutation($u: String!) { deleteUser(userId: $u) { ok } }", {"u": name}),
                                 ("mutation($u: CreateUserInput!) { createUser(user: $u) { id } }", {"u": {"id": "t9m", "email": "m@example.test"}})):
            with self.subTest(query=query.split("(")[0]):
                out = self.self_service(name, pw, query, variables)
                self.assertIsNone(out.get("data"), out)
                self.assertRegex(out["errors"][0]["message"], r"^Unauthorized ")
        c, ok = self.bind(self.api_env["LDAP_BIND_DN"], pw)
        self.assertTrue(ok)
        self.assertTrue(c.extend.standard.modify_password(self.api_env["LDAP_BIND_DN"], None, "-own-" + secrets.token_urlsafe(12)))
        self.assertFalse(self.bind(self.api_env["LDAP_BIND_DN"], pw)[1])  # its own password changed: the tenant's sign-in breaks
        r = self.ensure({name: pw})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["repaired_ldap_emails"], [name])
        self.assertEqual(self.user(name)["email"], ACCOUNT["email"])
        self.assertTrue(self.bind(self.api_env["LDAP_BIND_DN"], pw)[1])  # the deploy set it back
        self.assertEqual([g["displayName"] for g in self.user(name)["groups"]], ["lldap_strict_readonly"])

    def test_a_squatted_marker_email_is_a_readable_refusal(self):
        squat_pw = self.add_person("t9squat", ["sso_people"])
        upd = "mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }"
        self.assertEqual(self.self_service("t9squat", squat_pw, upd, {"u": {"id": "t9squat", "email": "svc-t9new@ldap.invalid"}}),
                         {"data": {"updateUser": {"ok": True}}})  # a person may set their own email
        r = self.ensure({ACCOUNT["name"]: self.secrets[ACCOUNT["key"]], "svc-t9new": "-" + secrets.token_urlsafe(24)})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("the marker email of directory account svc-t9new is held by lldap user t9squat", r.stderr)
        self.assertIsNone(self.user("svc-t9new"))

    def test_a_certificate_change_is_served_after_a_restart(self):
        fresh = init_secrets.tls_set_pki("lldap_ldaps", "lldap")
        try:
            self.write_pair(fresh["lldap_ldaps_server_crt"], fresh["lldap_ldaps_server_key"])
            self.assertTrue(self.bind(self.api_env["LDAP_BIND_DN"], self.api_env["LDAP_BIND_PASSWORD"])[1])  # read once, at start
            self.compose("restart", "lldap")
            self.compose("up", "-d", "--wait", "--wait-timeout", "120", "lldap")
            self.assertTrue(self.bind(self.api_env["LDAP_BIND_DN"], self.api_env["LDAP_BIND_PASSWORD"],
                                      self.ldaps(fresh["lldap_ldaps_ca_crt"]))[1])
            with self.assertRaises(ldap3().core.exceptions.LDAPSocketOpenError):
                self.bind(self.api_env["LDAP_BIND_DN"], self.api_env["LDAP_BIND_PASSWORD"])
        finally:
            self.write_pair(self.secrets["lldap_ldaps_server_crt"], self.secrets["lldap_ldaps_server_key"])
            self.compose("restart", "lldap")
            self.compose("up", "-d", "--wait", "--wait-timeout", "120", "lldap")


if __name__ == "__main__":
    unittest.main()

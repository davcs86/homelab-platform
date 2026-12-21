#!/usr/bin/env python3
"""The pinned Beszel hub with the deploy's env and config.yml, a mock OIDC IdP and scripts/beszel_setup.py (plan Task 8,
Review Focus 1, 2 and 4; the spec's § Spike as CI): only the linked `sub` reaches the owner, before and after a restart;
then the pinned agent binary proves the pinned fingerprint wins over the machine. Runs on the example instance.
BESZEL_OIDC_TEST_REQUIRE_DOCKER=1 turns a skip for want of Docker or the pinned image into a failure."""
import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import child_env, flag, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

_spec = importlib.util.spec_from_file_location("beszel_config_test", ROOT / "scripts/beszel-config-test.py")
cfg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cfg)  # the example's resolved vars and the Task 4 renderer; it requires the example instance

PINS = yaml.safe_load((ROOT / "versions.yml").read_text())
IMAGE, AGENT_VERSION, AGENT_SHA256 = PINS["beszel_hub_image"], PINS["beszel_agent_version"], PINS["beszel_agent_sha256"]
AGENT_URL = f"https://github.com/henrygd/beszel/releases/download/v{AGENT_VERSION}/beszel-agent_linux_amd64.tar.gz"
REQUIRE = flag("BESZEL_OIDC_TEST_REQUIRE_DOCKER")
SETUP = ROOT / "scripts/beszel_setup.py"
SUPERUSERS_ID = "pbc_3142635823"  # Caddy hides the superuser collection by this id: a pin that changes it must fail here
OWNER_EMAIL = cfg.OWNER_EMAIL
REAL_EMAIL = f"{cfg.V['beszel_owner']}@{cfg.V['domain']}"  # the owner's address at the IdP, never the hub's
OWNER_SUB = "3f0c1d2e-4b5a-4c6d-8e7f-9a0b1c2d3e4f"
PUSH = cfg.PUSH[0]
FINGERPRINT = "5e1f0a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f"  # 48 hex, as agent/fingerprint.go writes
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
RUN = str(os.getpid())
CONTAINER = f"beszel-oidc-test-{RUN}"


def docker_ready():
    return shutil.which("docker") is not None and subprocess.run(["docker", "info"], capture_output=True, env=child_env()).returncode == 0


def image_ready():
    """The pinned hub image, pulled by digest when absent."""
    if docker("image", "inspect", IMAGE).returncode == 0:
        return True
    return docker("pull", "-q", IMAGE, timeout=300).returncode == 0


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(what, check, timeout, step=0.5):
    """check() until truthy, at most timeout seconds; returns its value or fails naming what."""
    end = time.monotonic() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() > end:
            raise AssertionError(f"timed out after {timeout} s waiting for {what}")
        time.sleep(step)


class IdP:
    """Mock OIDC IdP: the token endpoint answers access_token = code, userinfo answers the claims registered for it."""

    def __init__(self):
        self.claims, self.token_requests = {}, []
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):  # noqa: N802
                if self.path != "/token":
                    return self.reply(404, {})
                form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
                code = form.get("code", [""])[0]
                idp.token_requests.append(form)
                if code not in idp.claims:
                    return self.reply(400, {"error": "invalid_grant"})
                self.reply(200, {"access_token": code, "token_type": "Bearer", "expires_in": 300})

            def do_GET(self):  # noqa: N802
                token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                if self.path != "/userinfo" or token not in idp.claims:
                    return self.reply(401, {})
                self.reply(200, idp.claims[token])

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def code_for(self, sub, email, verified):
        code = secrets.token_hex(16)
        self.claims[code] = {"sub": sub, "email": email, "email_verified": verified, "name": "Someone"}
        return code


class Hub:
    """HTTP to the hub on 127.0.0.1. Each call claims its own client address through X-Forwarded-For, which beszel_setup.py
    makes the trusted header: the test's sign-ins never share the hub's per-client limit (10 per minute)."""

    def __init__(self, port):
        self.url, self.token, self.n = f"http://127.0.0.1:{port}", None, 0

    def call(self, method, path, body=None, auth=True):
        self.n += 1
        headers = {"Content-Type": "application/json", "X-Forwarded-For": f"198.51.100.{self.n % 250 + 1}, 203.0.113.{self.n // 250 + 1}"}
        if auth and self.token:
            headers["Authorization"] = self.token
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with NO_PROXY.open(req, timeout=15) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw) if raw else None
            except ValueError:
                return e.code, None

    def healthy(self):
        try:
            return self.call("GET", "/api/health", auth=False)[0] == 200
        except OSError:
            return False

    def records(self, collection, filter_=None):
        q = {"perPage": 200, **({"filter": filter_} if filter_ else {})}
        status, body = self.call("GET", f"/api/collections/{collection}/records?" + urllib.parse.urlencode(q))
        assert status == 200, f"listing {collection}: HTTP {status}"
        return body["items"]


def docker(*args, timeout=120):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, env=child_env())


def env_file_values(text):
    """The rendered beszel.env as Compose's env_file reads it: NAME=value, single quotes around a value dropped."""
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, value = line.split("=", 1)
            out[name] = value[1:-1] if len(value) >= 2 and value[0] == value[-1] == "'" else value
    return out


def agent_binary(cache):
    """The pinned agent, its tarball checked against beszel_agent_sha256 before anything is extracted (fail closed)."""
    tarball = cache / f"beszel-agent-{AGENT_VERSION}-linux-amd64.tar.gz"
    if not tarball.is_file():
        with urllib.request.urlopen(AGENT_URL, timeout=120) as r:
            data = r.read()
        part = tarball.with_suffix(".part")
        part.write_bytes(data)
        part.replace(tarball)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != AGENT_SHA256:
        tarball.unlink()
        raise AssertionError(f"{AGENT_URL} does not match beszel_agent_sha256")
    out = Path(tempfile.mkdtemp(prefix="beszel-agent-bin-"))
    with tarfile.open(tarball) as t:
        member = t.getmember("beszel-agent")
        if not member.isreg():
            raise AssertionError("beszel-agent in the tarball is not a regular file")
        t.extract(member, out, filter="data")
    return out / "beszel-agent"


def uts_wrapper():
    """argv that runs a command under its own hostname (a UTS namespace), or None where this machine allows none."""
    for prefix in (["unshare", "--uts"], ["unshare", "--uts", "--map-root-user"]):
        if shutil.which("unshare") and subprocess.run(prefix + ["hostname", "probe"], capture_output=True, env=child_env()).returncode == 0:
            return prefix
    return None


S = {}  # the one hub this module starts, shared by both classes


def setUpModule():
    if not (REQUIRE or docker_ready()):
        return
    if not docker_ready():
        raise AssertionError("docker is required")
    if not image_ready():
        if not REQUIRE:
            raise unittest.SkipTest(f"the pinned hub image could not be pulled: {IMAGE}")
        raise AssertionError(f"the pinned hub image could not be pulled: {IMAGE}")
    base = Path(tempfile.mkdtemp(prefix="beszel-oidc-test-"))
    unittest.addModuleCleanup(shutil.rmtree, base, True)
    data = base / "data"
    data.mkdir(mode=0o700)
    root = os.geteuid() == 0
    user = "10001:10001" if root else f"{os.getuid()}:{os.getgid()}"  # the deploy's uid where this run may chown to it
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(data / "id_ed25519")],
                   check=True, env=child_env())
    pub = (data / "id_ed25519.pub").read_text().strip()
    (data / "id_ed25519.pub").unlink()  # the deploy writes the private key only
    tokens = {n: secrets.token_hex(16) for n in cfg.PUSH}
    fake = cfg.Secrets()
    fake["beszel_user_password"] = secrets.token_urlsafe(24)
    for name, token in tokens.items():
        fake[f"beszel_token_{name.replace('-', '_')}"] = token
    (data / "config.yml").write_text(cfg.render("beszel-config.yml.j2", addresses={}, secrets=fake))  # push systems only
    env = env_file_values(cfg.render("beszel.env.j2", secrets=fake))
    env_path = base / "beszel.env"
    env_path.write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    env_path.chmod(0o600)
    for p in (data, data / "id_ed25519", data / "config.yml"):
        if root:
            os.chown(p, 10001, 10001)
        p.chmod(0o700 if p.is_dir() else 0o600)
    port = free_port()
    unittest.addModuleCleanup(docker, "rm", "-f", "-v", CONTAINER)
    r = docker("run", "-d", "--name", CONTAINER, "--network", "host", "--user", user, "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges:true", "--env-file", str(env_path), "-v", f"{data}:/beszel_data",
               IMAGE, "serve", "--http", f"127.0.0.1:{port}")
    if r.returncode:
        raise AssertionError(f"docker run failed: {r.stderr.strip()}")
    hub = Hub(port)
    wait_for("the hub's /api/health", hub.healthy, 60)
    idp = IdP()
    unittest.addModuleCleanup(idp.server.shutdown)
    S.update(base=base, hub=hub, idp=idp, port=port, pub=pub, tokens=tokens, env=env,
             provider={"clientId": "beszel", "clientSecret": secrets.token_urlsafe(32), "authURL": f"{idp.url}/authorize",
                       "tokenURL": f"{idp.url}/token", "userInfoURL": f"{idp.url}/userinfo", "displayName": "SSO"})


def run_setup():
    doc = {"url": S["hub"].url, "superuser_email": OWNER_EMAIL, "superuser_password": S["env"]["USER_PASSWORD"],
           "owner_email": OWNER_EMAIL, "owner_sub": OWNER_SUB, "provider": S["provider"]}
    r = subprocess.run([sys.executable, str(SETUP)], input=json.dumps(doc), capture_output=True, text=True, timeout=180,
                       env=child_env())
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def superuser_login():
    hub = S["hub"]
    hub.token = None
    status, body = hub.call("POST", "/api/collections/_superusers/auth-with-password",
                            {"identity": OWNER_EMAIL, "password": S["env"]["USER_PASSWORD"]})
    assert status == 200, f"superuser login: HTTP {status}"
    hub.token = body["token"]


def oauth2(sub, email, verified):
    """PocketBase's sign-in with a code, as the UI's redirect page sends it; without the superuser token."""
    verifier = secrets.token_urlsafe(48)
    code = S["idp"].code_for(sub, email, verified)
    status, body = S["hub"].call("POST", "/api/collections/users/auth-with-oauth2",
                                 {"provider": "oidc", "code": code, "codeVerifier": verifier,
                                  "redirectURL": f"https://{cfg.V['monitor_public_hostname']}/api/oauth2-redirect"}, auth=False)
    return status, body, verifier


def summary(body):
    """A sign-in answer for a failure message: its message or the record it signed in as, never a token."""
    body = body or {}
    return body.get("message") or f"signed in as record {body.get('record', {}).get('id')}"


@unittest.skipUnless(REQUIRE or docker_ready(), "docker is required")
class SubjectLinking(unittest.TestCase):
    """In order: the first start, the setup run, the sign-ins, a restart, the sign-ins again, a second setup run."""

    @classmethod
    def setUpClass(cls):
        cls.first_run = S["hub"].call("GET", "/api/beszel/first-run", auth=False)
        cls.create_user = S["hub"].call("POST", "/api/beszel/create-user", {"email": "x@example.com", "password": "x" * 12},
                                        auth=False)
        cls.setup1 = run_setup()
        superuser_login()

    def owner(self):
        [rec] = [u for u in S["hub"].records("users") if u["email"] == OWNER_EMAIL]
        return rec

    def sign_ins(self):
        owner = self.owner()
        status, body, verifier = oauth2(OWNER_SUB, REAL_EMAIL, True)
        self.assertEqual(status, 200, summary(body))
        self.assertEqual((body["record"]["id"], body["record"]["email"]), (owner["id"], OWNER_EMAIL))
        self.assertEqual(S["idp"].token_requests[-1].get("code_verifier"), [verifier])  # PKCE reached the IdP
        for name, sub, email, verified in (("an unrelated email", "unlinked-a", "someone@unrelated.example.com", True),
                                           ("the owner's real email, verified", "unlinked-b", REAL_EMAIL, True),
                                           ("the hub's .invalid owner email, unverified", "unlinked-c", OWNER_EMAIL, False)):
            with self.subTest(f"unlinked sub with {name}"):
                status, body, _ = oauth2(sub, email, verified)
                self.assertGreaterEqual(status, 400, summary(body))
                print(f"  unlinked sub with {name}: HTTP {status}", file=sys.stderr)
        status, body = S["hub"].call("POST", "/api/collections/users/auth-with-password",
                                     {"identity": OWNER_EMAIL, "password": S["env"]["USER_PASSWORD"]}, auth=False)
        self.assertGreaterEqual(status, 400, "password sign-in")
        print(f"  password sign-in: HTTP {status}", file=sys.stderr)
        self.one_user_one_link()

    def one_user_one_link(self):
        users, links = S["hub"].records("users"), S["hub"].records("_externalAuths")
        self.assertEqual([u["email"] for u in users], [OWNER_EMAIL])
        self.assertEqual([(x["provider"], x["providerId"], x["recordRef"]) for x in links], [("oidc", OWNER_SUB, users[0]["id"])])

    def test_1_first_start(self):
        self.assertEqual(self.first_run, (200, {"firstRun": False}))  # USER_EMAIL made the owner at first start
        self.assertEqual(self.create_user[0], 404)  # Review Focus 2
        self.assertEqual(S["hub"].call("GET", "/api/collections/_superusers")[1]["id"], SUPERUSERS_ID)

    def test_2_setup_links_the_owner(self):
        self.assertEqual(self.setup1[:2], (0, "provider: updated; proxy: updated; links: created, deleted 0"), self.setup1[2])
        status, settings = S["hub"].call("GET", "/api/settings")
        self.assertEqual((status, settings["trustedProxy"]["headers"]), (200, ["X-Forwarded-For"]))
        [provider] = S["hub"].call("GET", "/api/collections/users")[1]["oauth2"]["providers"]
        self.assertEqual((provider["name"], provider["pkce"]), ("oidc", True))

    def test_3_only_the_linked_sub_signs_in(self):
        self.sign_ins()

    def test_4_after_a_restart_and_a_second_setup_run(self):
        r = docker("restart", CONTAINER)
        self.assertEqual(r.returncode, 0, r.stderr)
        wait_for("the hub's /api/health after the restart", S["hub"].healthy, 60)
        self.assertEqual(S["hub"].call("GET", "/api/beszel/first-run", auth=False), (200, {"firstRun": False}))
        self.assertEqual(S["hub"].call("POST", "/api/beszel/create-user", {}, auth=False)[0], 404)
        self.sign_ins()
        rc, out, err = run_setup()
        self.assertEqual((rc, out), (0, "provider: unchanged; proxy: unchanged; links: kept, deleted 0"), err)
        self.one_user_one_link()


@unittest.skipUnless(REQUIRE or docker_ready(), "docker is required")
class FingerprintPinning(unittest.TestCase):
    """A push system's token plus the pinned fingerprint is its identity: a rebuilt machine (other hostname, fresh DATA_DIR)
    holding the same fingerprint is the same system; one without the file is refused (Review Focus 4)."""

    @classmethod
    def setUpClass(cls):
        cache = Path(tempfile.gettempdir()) / "beszel-oidc-test-cache"
        cache.mkdir(exist_ok=True)
        cls.binary = agent_binary(cache)
        cls.addClassCleanup(shutil.rmtree, cls.binary.parent, True)
        cls.uts = uts_wrapper()
        cls.agents = []
        cls.addClassCleanup(cls.stop_all)
        superuser_login()
        [cls.record] = S["hub"].records("systems", f'name="{PUSH}"')

    @classmethod
    def stop_all(cls):
        for proc, _ in cls.agents:
            if proc.poll() is None:
                proc.kill()
                proc.wait(10)

    def start_agent(self, name, fingerprint):
        d = Path(tempfile.mkdtemp(prefix=f"beszel-agent-{name}-", dir=S["base"]))
        (d / "data").mkdir(mode=0o700)
        if fingerprint:
            (d / "data/fingerprint").write_text(fingerprint)
            (d / "data/fingerprint").chmod(0o400)
        (d / "key").write_text(S["pub"] + "\n")
        (d / "token").write_text(S["tokens"][PUSH])
        (d / "token").chmod(0o600)
        env = child_env({"HUB_URL": S["hub"].url, "KEY_FILE": str(d / "key"), "TOKEN_FILE": str(d / "token"),
                         "DATA_DIR": str(d / "data"), "DISABLE_SSH": "true"})
        argv = [str(self.binary)]
        if self.uts:
            argv = self.uts + ["sh", "-c", 'hostname "$0" && exec "$@"', name] + argv
        log = open(d / "agent.log", "w")
        proc = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        log.close()
        self.agents.append((proc, d / "agent.log"))
        return proc, d / "agent.log"

    def stop(self, proc):
        proc.terminate()
        proc.wait(15)

    def system(self):
        [rec] = S["hub"].records("systems", f'id="{self.record["id"]}"')
        return rec

    def fingerprints(self):
        return [x["fingerprint"] for x in S["hub"].records("fingerprints", f'system="{self.record["id"]}"')]

    def wait_status(self, want, timeout, log):
        try:
            wait_for(f"{PUSH} {want}", lambda: self.system()["status"] == want, timeout)
        except AssertionError as e:
            raise AssertionError(f"{e}; agent log tail:\n{log.read_text()[-1500:]}") from None

    def hostname(self):
        return S["hub"].records("system_details", f'system="{self.record["id"]}"')

    def test_pinned_fingerprint_survives_a_rebuild_and_a_missing_one_is_refused(self):
        a, log_a = self.start_agent("beszel-test-a", FINGERPRINT)
        self.wait_status("up", 60, log_a)
        self.assertEqual(self.fingerprints(), [FINGERPRINT])
        if self.uts:
            wait_for("system_details of agent a", lambda: [x["hostname"] for x in self.hostname()] == ["beszel-test-a"], 30)
        self.stop(a)
        self.wait_status("down", 30, log_a)

        b, log_b = self.start_agent("beszel-test-b", FINGERPRINT)  # a rebuilt machine: another hostname, a fresh DATA_DIR
        self.wait_status("up", 60, log_b)
        self.assertEqual(self.fingerprints(), [FINGERPRINT])
        if self.uts:
            wait_for("system_details of agent b", lambda: [x["hostname"] for x in self.hostname()] == ["beszel-test-b"], 30)
        print(f"  agents a and b ran under {'their own hostnames' if self.uts else 'this machine hostname (no UTS namespace)'}",
              file=sys.stderr)
        self.stop(b)
        self.wait_status("down", 30, log_b)

        c, log_c = self.start_agent("beszel-test-c", None)  # no fingerprint file: derived from this machine
        wait_for("agent c refused for a fingerprint mismatch", lambda: "fingerprint mismatch" in log_c.read_text(), 45)
        self.assertEqual(self.system()["status"], "down")
        self.assertEqual(self.fingerprints(), [FINGERPRINT])
        self.assertNotEqual((Path(log_c.parent) / "data/fingerprint").read_text().strip(), FINGERPRINT)
        self.stop(c)


if __name__ == "__main__":
    unittest.main(verbosity=2)

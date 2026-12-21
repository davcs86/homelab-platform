#!/usr/bin/env python3
"""scripts/sso_sync.py against a fake lldap GraphQL server and a fake `docker` on PATH that records its argv
(SSO spec § 4.7, § 4.10; plan Review Focus 2 and 3)."""
import copy
import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/sso_sync.py"
sys.path.insert(0, str(ROOT / "scripts"))
import sso_sync  # noqa: E402
from child_env import child_env, isolate, caller_path  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

GROUPS = ["sso_people", "app", "app-staging", "ok-mcp", "ok-files", "ok"]  # the example instance's shape
BIND = "authelia"
ADMIN_PW, BIND_PW = "-xAdminFakeSecret0123456789", "-xBindFakeSecret0123456789"
SUB_A, SUB_B = "0f1e2d3c-4b5a-4987-8a6b-5c4d3e2f1a0b", "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d"
SUB_C = "2c3d4e5f-6a7b-4c8d-9e0f-1a2b3c4d5e6f"
V1_UUID = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
GOOD_ATTR = {"name": "sso-sub", "attributeType": "STRING", "isList": False, "isVisible": False, "isEditable": False}
BASE_ATTRS = [{"name": n, "attributeType": t, "isList": False, "isVisible": True, "isEditable": e}
              for n, t, e in (("mail", "STRING", True), ("display_name", "STRING", True), ("uuid", "STRING", False))]

FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_DOCKER_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
with open(os.environ["FAKE_DOCKER_LOG"] + ".env", "a") as f:
    f.write(json.dumps(os.environ.get("LLDAP_USER_PASSWORD")) + "\n")
args = sys.argv[1:]
if "sh" in args and "-c" in args:
    text = os.environ.get("FAKE_EXPORT", "")
    if text:
        sys.stdout.write(text)
    else:
        sys.stderr.write(os.environ.get("FAKE_EXPORT_STDERR") or "Error: no data to export\n")
        sys.exit(1)
elif "identifiers" in args and "add" in args:
    with open(os.environ["FAKE_DOCKER_LOG"]) as f:
        n = sum(1 for line in f if '"identifiers", "add"' in line)
    if str(n) == os.environ.get("FAKE_ADD_FAIL_AT"):
        sys.stderr.write("Error: error inserting user opaque id: UNIQUE constraint failed\n")
        sys.exit(1)
elif "lldap_set_password" in " ".join(args):
    sys.exit(int(os.environ.get("FAKE_SET_PASSWORD_RC", "0")))
elif "migrate" in args:
    sys.stderr.write("Error: schema already up to date\n")
    sys.exit(1)
'''


def user(uid, groups=(), sub=None, email=None):
    attrs = [{"name": "mail", "value": [email or f"{uid}@example.test"]}, {"name": "uuid", "value": ["b653b1c3-d9ef-3a6e-a6a2-6145eea8ecad"]}]
    if sub is not None:
        attrs.append({"name": "sso-sub", "value": [sub]})
    return {"id": uid, "email": email or f"{uid}@example.test", "groups": [{"displayName": g} for g in groups], "attributes": attrs}


def lldap_state(groups=(), attr=None, users=()):
    names = ["lldap_admin", "lldap_password_manager", "lldap_strict_readonly", *groups]
    return {"groups": [{"id": i + 1, "displayName": n} for i, n in enumerate(names)],
            "users": [user("admin", ["lldap_admin"]), *users],
            "schema": {"userSchema": {"attributes": BASE_ATTRS + ([attr] if attr else [])}}}


class FakeLldap:
    """Answers the login and the GraphQL calls sso_sync.py makes; mutations change the state and are recorded."""

    def __init__(self, state):
        self.state, self.mutations, self.events, self.revoked = state, [], [], False
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/auth/simple/login":
                    ok = body == {"username": "admin", "password": ADMIN_PW}
                    fake.revoked = fake.revoked and not ok  # a new session's token is valid
                    return self.reply({"token": "fake-jwt"} if ok else {}, 200 if ok else 401,
                                      cookies=["token=fake-jwt; HttpOnly", "refresh_token=fake-refresh+abc; HttpOnly"])
                if self.headers.get("Authorization") != "Bearer fake-jwt" or fake.revoked:
                    return self.reply({}, 401)
                self.reply(fake.graphql(body["query"], body.get("variables") or {}))

            def do_GET(self):
                if self.path == "/auth/logout" and "refresh_token=fake-refresh+abc" in self.headers.get("Cookie", ""):
                    fake.revoked = True
                    fake.events.append("logout")
                    return self.reply({})
                self.reply({}, 404)

            def reply(self, obj, code=200, cookies=()):
                data = json.dumps(obj).encode()
                self.send_response(code)
                for c in cookies:
                    self.send_header("Set-Cookie", c)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def graphql(self, query, v):
        s = self.state
        op = re.search(r"\{\s*(\w+)", query.split("mutation", 1)[1]).group(1) if query.lstrip().startswith("mutation") else None
        if op is None:
            return {"data": copy.deepcopy(s)}
        self.mutations.append((op, v, query))
        if op == "createGroup":
            s["groups"].append({"id": len(s["groups"]) + 1, "displayName": v["name"]})
            return {"data": {op: {"id": len(s["groups"])}}}
        if op == "addUserAttribute":
            m = dict(re.findall(r"(attributeType|isList|isVisible|isEditable): (\w+)", query))
            s["schema"]["userSchema"]["attributes"].append({
                "name": v["name"], "attributeType": m["attributeType"],
                **{k: m[k] == "true" for k in ("isList", "isVisible", "isEditable")}})
        elif op == "createUser":
            s["users"].append(user(v["user"]["id"], email=v["user"]["email"]))
        elif op == "addUserToGroup":
            name = next(g["displayName"] for g in s["groups"] if g["id"] == v["group"])
            next(u for u in s["users"] if u["id"] == v["user"])["groups"].append({"displayName": name})
        elif op == "deleteUser":
            s["users"] = [u for u in s["users"] if u["id"] != v["user"]]
        elif op == "updateUser":
            u = next(u for u in s["users"] if u["id"] == v["user"]["id"])
            if "email" in v["user"]:
                u["email"] = v["user"]["email"]
            for a in v["user"].get("insertAttributes", []):
                u["attributes"] = [x for x in u["attributes"] if x["name"] != a["name"]] + [a]
        return {"data": {op: {"ok": True}}}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "bin").mkdir()
        docker = self.tmp / "bin/docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.log = self.tmp / "docker.log"
        self.export = ""
        self.fake_env = {}
        self.lldap = None

    def tearDown(self):
        if self.lldap:
            self.lldap.close()

    def serve(self, state):
        self.lldap = FakeLldap(state)
        return self.lldap

    def run_sync(self, *args, stdin=None):
        env = child_env({"PATH": f"{self.tmp / 'bin'}:{caller_path()}", "FAKE_DOCKER_LOG": str(self.log),
                         "FAKE_EXPORT": self.export, **self.fake_env})
        if stdin is None:
            stdin = {"admin_password": ADMIN_PW} | ({"bind_password": BIND_PW} if args[0] == "ensure" else {})
        common = ["--lldap-url", self.lldap.url] + ([] if args[0] == "sub" else ["--compose", "/srv/edge/compose.yml"])
        r = subprocess.run([sys.executable, str(SCRIPT), args[0], *common, *args[1:]], capture_output=True, text=True,
                           env=env, timeout=60, input=stdin if isinstance(stdin, str) else json.dumps(stdin))
        self.assertNotIn("Traceback", r.stderr)
        return r

    def ensure(self, stdin=None):
        return self.run_sync("ensure", "--groups", *GROUPS, "--bind-user", BIND, "--bind-email", "authelia@ldap.invalid",
                             stdin=stdin)

    def docker_env(self):
        p = Path(str(self.log) + ".env")
        return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []

    def docker_calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def assertNoValues(self, r, *values):
        for text in (r.stdout, r.stderr):
            self.assertIsNone(UUID_RE.search(text), text)
            self.assertNotIn("@", text)
            for v in (ADMIN_PW, BIND_PW, *values):
                self.assertNotIn(v, text)


class Ensure(Base):
    def test_ensure_creates_only_the_missing_groups_and_the_attribute(self):
        fake = self.serve(lldap_state(groups=["sso_people", "ok-files"]))
        r = self.ensure()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {
            "created_groups": ["app", "app-staging", "ok-mcp", "ok"],
            "created_attribute": True, "created_bind_user": True})
        self.assertEqual([m[0] for m in fake.mutations],
                         ["createGroup"] * 4 + ["addUserAttribute", "createUser", "addUserToGroup"])
        self.assertIn(GOOD_ATTR, fake.state["schema"]["userSchema"]["attributes"])
        bind = next(u for u in fake.state["users"] if u["id"] == BIND)
        self.assertEqual(bind["groups"], [{"displayName": "lldap_password_manager"}])

    def test_a_second_ensure_changes_nothing(self):
        fake = self.serve(lldap_state())
        self.assertEqual(self.ensure().returncode, 0)
        before, sent = copy.deepcopy(fake.state), len(fake.mutations)
        r = self.ensure()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"created_groups": [], "created_attribute": False, "created_bind_user": False})
        self.assertEqual(len(fake.mutations), sent)
        self.assertEqual(fake.state, before)

    def test_a_missing_role_group_is_created_and_an_existing_one_keeps_its_members_and_nothing_is_deleted(self):
        alice = user("alice", ["sso_people", "ok", "ok-admin"])
        fake = self.serve(lldap_state(groups=[*GROUPS, "ok", "ok-admin", "ok-retired"], attr=GOOD_ATTR,
                                      users=[alice, user(BIND, ["lldap_password_manager"])]))
        before = copy.deepcopy(fake.state)
        r = self.run_sync("ensure", "--groups", *GROUPS, "ok", "ok-admin", "ok-member", "--bind-user", BIND,
                          "--bind-email", "authelia@ldap.invalid")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"created_groups": ["ok-member"], "created_attribute": False, "created_bind_user": False})
        self.assertEqual([(op, v) for op, v, _ in fake.mutations], [("createGroup", {"name": "ok-member"})])
        self.assertEqual(fake.state["groups"], before["groups"] + [{"id": len(before["groups"]) + 1, "displayName": "ok-member"}])
        self.assertEqual(fake.state["users"], before["users"])  # ok-retired, not asked for, stays; alice keeps ok-admin

    def test_a_group_that_differs_only_in_case_counts_as_present_and_is_never_renamed(self):
        fake = self.serve(lldap_state(groups=[*GROUPS, "OK-Admin"], attr=GOOD_ATTR, users=[user(BIND, ["lldap_password_manager"])]))
        before = copy.deepcopy(fake.state)
        r = self.run_sync("ensure", "--groups", *GROUPS, "ok-admin", "ok-member", "--bind-user", BIND,
                          "--bind-email", "authelia@ldap.invalid")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["created_groups"], ["ok-member"])  # lldap's unique index is case-insensitive
        self.assertEqual([(op, v) for op, v, _ in fake.mutations], [("createGroup", {"name": "ok-member"})])
        self.assertEqual(fake.state["groups"][:len(before["groups"])], before["groups"])  # OK-Admin keeps its name

    def test_ensure_refuses_an_editable_visible_list_or_non_string_sub_attribute(self):
        for bad in ({"isEditable": True}, {"isVisible": True}, {"isList": True}, {"attributeType": "INTEGER"}):
            with self.subTest(bad=bad):
                fake = self.serve(lldap_state(attr=GOOD_ATTR | bad))
                r = self.ensure()
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(fake.mutations, [])
                self.assertEqual(self.docker_calls(), [])
                fake.close()
                self.lldap = None

    def test_ensure_refuses_a_bind_user_in_any_sso_group(self):
        for group in GROUPS:
            with self.subTest(group=group):
                fake = self.serve(lldap_state(groups=GROUPS, attr=GOOD_ATTR,
                                              users=[user(BIND, ["lldap_password_manager", group])]))
                r = self.ensure()
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(group, r.stderr)
                self.assertEqual(fake.mutations, [])
                self.assertEqual(self.docker_calls(), [])
                fake.close()
                self.lldap = None

    def test_ensure_never_mutates_another_user(self):
        fake = self.serve(lldap_state(users=[user("alice", ["sso_people"]), user("bob")]))
        people = copy.deepcopy([u for u in fake.state["users"] if u["id"] != BIND])
        self.assertEqual(self.ensure().returncode, 0)
        pm = next(g["id"] for g in fake.state["groups"] if g["displayName"] == "lldap_password_manager")
        for op, v, _ in fake.mutations:
            if op == "createGroup":
                self.assertIn(v["name"], GROUPS)
            elif op == "addUserAttribute":
                self.assertEqual(v["name"], "sso-sub")
            elif op == "createUser":
                self.assertEqual(v["user"]["id"], BIND)
            elif op == "addUserToGroup":
                self.assertEqual((v["user"], v["group"]), (BIND, pm))
            else:
                self.fail(f"unexpected mutation {op}")
        self.assertEqual([u for u in fake.state["users"] if u["id"] != BIND], people)

    def test_the_bind_password_reaches_lldap_set_password_and_nothing_is_printed(self):
        self.serve(lldap_state())
        r = self.ensure()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.docker_calls()
        self.assertEqual(calls, [["compose", "-f", "/srv/edge/compose.yml", "exec", "-T", "-e", "LLDAP_USER_PASSWORD", "lldap",
                                  "/app/lldap_set_password", "--base-url", "http://localhost:17170", "--token=fake-jwt",
                                  "--username", BIND]])
        self.assertEqual(self.docker_env(), [BIND_PW])  # a dash-leading value is safe in env
        self.assertEqual(self.lldap.events, ["logout"])
        self.assertTrue(self.lldap.revoked)
        self.assertNoValues(r)

    def test_no_password_is_in_the_exec_argv_and_its_token_is_revoked(self):
        self.serve(lldap_state())
        self.assertEqual(self.ensure().returncode, 0)
        argv = self.docker_calls()[0]
        self.assertTrue(ADMIN_PW.startswith("-") and BIND_PW.startswith("-"))
        for pw in (ADMIN_PW, BIND_PW):  # docker's exec events record argv
            self.assertFalse([a for a in argv if pw in a], argv)
        self.assertLess(argv.index("-e"), argv.index("lldap"))  # compose exec's option, not the tool's
        self.assertIn("--token=fake-jwt", argv)
        self.assertTrue(self.lldap.revoked)
        self.lldap.close()
        self.log.unlink()
        Path(str(self.log) + ".env").unlink()
        self.fake_env = {"FAKE_SET_PASSWORD_RC": "1"}
        fake = self.serve(lldap_state())
        r = self.ensure()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(fake.events, ["logout"])  # revoked on failure too
        self.assertNoValues(r)

    def test_the_secrets_come_on_stdin_only(self):
        src = SCRIPT.read_text()
        self.assertNotRegex(src, r"os\.environ(\[|\.get)")  # passed through to docker, never read
        self.assertNotIn("LLDAP_ADMIN_PASSWORD", src)
        fake = self.serve(lldap_state())
        for cmd, stdin, key in (("ensure", {"admin_password": ADMIN_PW}, "bind_password"),
                                ("ensure", {"bind_password": BIND_PW}, "admin_password"),
                                ("reconcile", {}, "admin_password"), ("reconcile", "not json", None),
                                ("reconcile", '["x"]', None), ("ensure", {"admin_password": "", "bind_password": BIND_PW}, "admin_password")):
            with self.subTest(cmd=cmd, stdin=stdin):
                r = self.ensure(stdin=stdin) if cmd == "ensure" else self.run_sync("reconcile", stdin=stdin)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(key or "not a JSON object", r.stderr)
                self.assertEqual(r.stdout, "")
                self.assertNoValues(r)
        self.assertEqual((fake.mutations, self.docker_calls()), ([], []))


def export_yaml(*rows):
    return "identifiers:\n" + "".join(
        f"    - service: {s}\n      sector_id: \"{sec}\"\n      username: {u}\n      identifier: {i}\n" for s, sec, u, i in rows)


class Parse(unittest.TestCase):
    def test_parse_export_keeps_openid_without_sector_and_lowercases(self):
        text = "# yaml-language-server: $schema=https://www.authelia.com/schemas/v4.40/json-schema/export.identifiers.json\n\n" + export_yaml(
            ("openid", "", "Alice", SUB_A), ("openid", "example.com", "bob", SUB_B), ("other", "", "carol", V1_UUID))
        self.assertEqual(sso_sync.parse_export(text), {"alice": SUB_A})
        self.assertEqual(sso_sync.parse_export(""), {})
        with self.assertRaises(sso_sync.SyncError):
            sso_sync.parse_export(export_yaml(("openid", "", "Alice", SUB_A), ("openid", "", "alice", SUB_B)))

    def test_lldap_subs_reads_sso_people_only_and_lowercases(self):
        users = lldap_state(users=[user("Alice", ["sso_people"], SUB_A), user("bob", ["sso_people"]),
                                   user("carol", ["ok-files"], SUB_B)])["users"]
        self.assertEqual(sso_sync.lldap_subs(users), {"alice": SUB_A, "bob": None})


class Reconcile(Base):
    def reconcile(self, users, export_rows=()):
        fake = self.serve(lldap_state(groups=GROUPS, attr=GOOD_ATTR, users=users))
        self.export = export_yaml(*export_rows) if export_rows else ""
        before = copy.deepcopy(fake.state)
        r = self.run_sync("reconcile")
        return fake, r, before

    def adds(self):
        return [c for c in self.docker_calls() if "add" in c]

    def sub_of(self, fake, uid):
        u = next(u for u in fake.state["users"] if u["id"] == uid)
        return next((a["value"][0] for a in u["attributes"] if a["name"] == "sso-sub"), None)

    def test_reconcile_copies_a_first_login_sub_to_lldap(self):
        fake, r, _ = self.reconcile([user("alice", ["sso_people"])], [("openid", "", "alice", SUB_A)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"copied_to_lldap": ["alice"], "added_to_authelia": [], "mismatched": [], "unchanged": 0})
        self.assertEqual(self.sub_of(fake, "alice"), SUB_A)
        self.assertEqual([m[0] for m in fake.mutations], ["updateUser"])
        self.assertEqual(self.adds(), [])

    def test_reconcile_restores_an_authelia_sub_from_lldap(self):
        fake, r, _ = self.reconcile([user("alice", ["sso_people"], SUB_A)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"copied_to_lldap": [], "added_to_authelia": ["alice"], "mismatched": [], "unchanged": 0})
        self.assertEqual(self.adds(), [["compose", "-f", "/srv/edge/compose.yml", "run", "--rm", "--no-deps", "-T", "authelia",
                                        "authelia", "storage", "user", "identifiers", "add", "alice", "--identifier", SUB_A,
                                        "--service", "openid", "--config", "/config/configuration.yml"]])
        self.assertEqual(fake.mutations, [])
        migrate = ["compose", "-f", "/srv/edge/compose.yml", "run", "--rm", "--no-deps", "-T", "authelia",
                   "authelia", "storage", "migrate", "up", "--config", "/config/configuration.yml"]
        self.assertEqual(self.docker_calls()[0], migrate)  # before the export, on the image the stack will run

    def test_reconcile_leaves_matching_subs_alone(self):
        fake, r, before = self.reconcile([user("alice", ["sso_people"], SUB_A), user("bob", ["sso_people"])],
                                         [("openid", "", "alice", SUB_A)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"copied_to_lldap": [], "added_to_authelia": [], "mismatched": [], "unchanged": 2})
        self.assertEqual((fake.mutations, self.adds(), fake.state), ([], [], before))

    def test_reconcile_matches_usernames_case_insensitively(self):
        fake, r, before = self.reconcile([user("alice", ["sso_people"], SUB_A), user("Bob", ["sso_people"])],
                                         [("openid", "", "Alice", SUB_A), ("openid", "", "bob", SUB_B)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"copied_to_lldap": ["bob"], "added_to_authelia": [], "mismatched": [], "unchanged": 1})
        self.assertEqual(self.sub_of(fake, "Bob"), SUB_B)
        self.assertEqual(self.adds(), [])

    def test_reconcile_ignores_users_outside_sso_people(self):
        fake, r, before = self.reconcile([user("carol", ["ok-files"], SUB_B), user("dave")], [("openid", "", "dave", SUB_A)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"copied_to_lldap": [], "added_to_authelia": [], "mismatched": [], "unchanged": 0})
        self.assertEqual((fake.mutations, self.adds(), fake.state), ([], [], before))

    def test_a_mismatch_or_a_non_v4_uuid_writes_nothing_and_exits_2(self):
        for bad in (SUB_B, "not-a-uuid", V1_UUID):
            with self.subTest(bad=bad):
                self.log.unlink(missing_ok=True)
                fake, r, before = self.reconcile(
                    [user("alice", ["sso_people"], bad), user("bob", ["sso_people"]), user("carol", ["sso_people"], SUB_C)],
                    [("openid", "", "alice", SUB_A), ("openid", "", "bob", "1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e")])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(json.loads(r.stdout)["mismatched"], ["alice"])
                self.assertIn("alice", r.stderr)
                self.assertEqual((fake.mutations, self.adds(), fake.state), ([], [], before))  # bob's copy, carol's add: neither
                self.assertNoValues(r, bad)
                fake.close()
                self.lldap = None

    def test_the_export_is_one_run_that_removes_a_stale_file_first(self):
        self.reconcile([user("alice", ["sso_people"])], [("openid", "", "alice", SUB_A)])
        runs = [c for c in self.docker_calls() if "sh" in c]
        self.assertEqual(len(runs), 1)
        argv = runs[0]
        self.assertEqual(argv[:argv.index("sh")], ["compose", "-f", "/srv/edge/compose.yml", "run", "--rm", "--no-deps", "-T", "authelia"])
        self.assertEqual(argv[argv.index("sh"):-1], ["sh", "-c"])
        steps = [s.strip() for s in argv[-1].split(";")]
        m = re.fullmatch(r"rm -f (/data/\S+)", steps[0])
        self.assertTrue(m, steps)
        f = m.group(1)
        self.assertEqual(steps[1:], [  # the export's own status is the run's exit code, after the cleanup
            f"authelia storage user identifiers export --file {f} --config /config/configuration.yml >/dev/null && cat {f}",
            "rc=$?", f"rm -f {f}", "exit $rc"])

    def test_a_failed_export_that_is_not_no_data_is_an_error(self):
        self.fake_env = {"FAKE_EXPORT_STDERR": "Error: failed to decrypt: encryption key mismatch\n"}
        fake, r, before = self.reconcile([user("alice", ["sso_people"], SUB_A)])
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("export", r.stderr)
        self.assertEqual((fake.mutations, self.adds(), fake.state), ([], [], before))
        self.assertNoValues(r)

    def test_a_sub_held_by_two_usernames_writes_nothing_and_exits_2(self):
        cases = (([user("aaron", ["sso_people"], SUB_A), user("alice", ["sso_people"], SUB_A), user("carol", ["sso_people"], SUB_C)],
                  [], ["aaron", "alice"]),
                 ([user("alice", ["sso_people"]), user("bob", ["sso_people"], SUB_A), user("carol", ["sso_people"])],
                  [("openid", "", "alice", SUB_A), ("openid", "", "carol", SUB_C)], ["alice", "bob"]),
                 ([user("bob", ["sso_people"], SUB_A), user("carol", ["sso_people"], SUB_C)],  # an offboarded person's row
                  [("openid", "", "dave", SUB_A)], ["bob", "dave"]))
        for users, rows, shared in cases:
            with self.subTest(shared=shared):
                self.log.unlink(missing_ok=True)
                fake, r, before = self.reconcile(users, rows)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(json.loads(r.stdout)["mismatched"], shared)
                for name in shared:
                    self.assertIn(name, r.stderr)
                self.assertEqual((fake.mutations, self.adds(), fake.state), ([], [], before))  # carol's write waits too
                self.assertNoValues(r)
                fake.close()
                self.lldap = None

    def test_a_failed_write_still_prints_what_was_written(self):
        self.fake_env = {"FAKE_ADD_FAIL_AT": "2"}
        fake, r, _ = self.reconcile([user("alice", ["sso_people"], SUB_A), user("bob", ["sso_people"], SUB_B),
                                     user("carol", ["sso_people"])], [("openid", "", "carol", SUB_C)])
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"copied_to_lldap": ["carol"], "added_to_authelia": ["alice"], "mismatched": [],
                                                "unchanged": 0})
        self.assertIn("bob", r.stderr)
        self.assertEqual(len(self.adds()), 2)
        self.assertNoValues(r, SUB_A, SUB_B, SUB_C)

    def test_an_empty_authelia_store_is_no_data_not_an_error(self):
        _, r, _ = self.reconcile([user("alice", ["sso_people"])])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["unchanged"], 1)

    def test_the_summary_holds_usernames_and_counts_only(self):
        _, r, _ = self.reconcile([user("alice", ["sso_people"]), user("bob", ["sso_people"], SUB_B)], [("openid", "", "alice", SUB_A)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNoValues(r, SUB_A, SUB_B)
        summary = json.loads(r.stdout)
        self.assertEqual(set(summary), {"copied_to_lldap", "added_to_authelia", "mismatched", "unchanged"})
        self.assertIsInstance(summary["unchanged"], int)
        self.log.unlink()
        self.lldap.close()
        self.serve(lldap_state())
        e = self.ensure()
        self.assertEqual(set(json.loads(e.stdout)), {"created_groups", "created_attribute", "created_bind_user"})
        self.assertNoValues(e)


PREFIX, DOMAIN = "svc-", "ldap.invalid"
SVC_PW, SVC2_PW = "-xSvcOkFakeSecret0123456789", "-xSvcTwoFakeSecret0123456789"


def account(uid, groups=("lldap_strict_readonly",), email=None):
    return user(uid, groups, email=email or f"{uid}@{DOMAIN}")


class Sub(Base):
    def test_sub_prints_attribute(self):
        fake = self.serve(lldap_state(GROUPS, GOOD_ATTR, [user("ops_admin", ["sso_people"], SUB_A), user("bob", ["sso_people"], SUB_B)]))
        r = self.run_sync("sub", "--user", "Ops_Admin")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, SUB_A + "\n", ""))
        self.assertEqual((fake.mutations, self.docker_calls()), ([], []))

    def test_sub_absent_exits_3(self):
        for users, name in (([user("ops_admin", ["sso_people"])], "ops_admin"), ([user("bob", ["sso_people"], SUB_B)], "ops_admin"),
                            ([user("ops_admin", ["monitor"], SUB_B)], "ops_admin")):  # a sub outside sso_people is not reconciled
            with self.subTest(name=name, users=[u["id"] for u in users]):
                fake = self.serve(lldap_state(GROUPS, GOOD_ATTR, users))
                r = self.run_sync("sub", "--user", name)
                self.assertEqual((r.returncode, r.stdout), (3, ""), r.stderr)
                self.assertIn(name, r.stderr)
                self.assertEqual((fake.mutations, self.docker_calls()), ([], []))
                self.assertNoValues(r, SUB_B)
                fake.close()
                self.lldap = None


class DirectoryAccounts(Base):
    """A read-only account per LDAP tenant. The sync's own: the derived name, in lldap_strict_readonly and no other group
    (only an administrator sets groups; a person can change their own email). Created, its marker email and password set
    on every run, deleted when no tenant asks for it; a person or a leftover holding the name is refused, never adopted."""

    def ldap_ensure(self, accounts, *, bind=BIND, prefix=True):
        stdin = {"admin_password": ADMIN_PW, "bind_password": BIND_PW, "ldap_accounts": accounts}
        extra = ["--ldap-prefix", PREFIX, "--ldap-domain", DOMAIN] if prefix else []
        return self.run_sync("ensure", "--groups", *GROUPS, "--bind-user", bind, "--bind-email", "authelia@ldap.invalid",
                             *extra, stdin=stdin)

    def settled(self, *users):
        return lldap_state(groups=[*GROUPS, "ok", "ok-admin"], attr=GOOD_ATTR, users=[user(BIND, ["lldap_password_manager"]), *users])

    def refused(self, state, accounts, *needles, bind=BIND):
        fake = self.serve(state)
        r = self.ldap_ensure(accounts, bind=bind)
        self.assertEqual(r.returncode, 2, r.stderr)
        for needle in needles:
            self.assertIn(needle, r.stderr)
        self.assertEqual((fake.mutations, self.docker_calls()), ([], []))
        self.assertNoValues(r, SVC_PW)
        fake.close()
        self.lldap = None
        return r

    def test_a_missing_account_is_created_in_strict_readonly_alone_with_its_marker(self):
        fake = self.serve(self.settled())
        r = self.ldap_ensure({"svc-ok": SVC_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"created_groups": [], "created_attribute": False, "created_bind_user": False,
                                                "created_ldap_accounts": ["svc-ok"], "deleted_ldap_accounts": [],
                                                "repaired_ldap_emails": [], "left_ldap_accounts": []})
        ro = next(g["id"] for g in fake.state["groups"] if g["displayName"] == "lldap_strict_readonly")
        self.assertEqual([(op, v) for op, v, _ in fake.mutations],
                         [("createUser", {"user": {"id": "svc-ok", "email": "svc-ok@ldap.invalid"}}),
                          ("addUserToGroup", {"user": "svc-ok", "group": ro})])
        self.assertEqual(next(u for u in fake.state["users"] if u["id"] == "svc-ok")["groups"],
                         [{"displayName": "lldap_strict_readonly"}])
        self.assertEqual([c[-1] for c in self.docker_calls()], [BIND, "svc-ok"])
        self.assertEqual(self.docker_env(), [BIND_PW, SVC_PW])
        self.assertNoValues(r, SVC_PW)

    def test_a_second_run_writes_nothing_but_sets_each_password_again(self):
        fake = self.serve(self.settled(account("svc-ok")))
        r = self.ldap_ensure({"svc-ok": SVC_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["created_ldap_accounts"], [])
        self.assertEqual(fake.mutations, [])
        self.assertEqual(self.docker_env(), [BIND_PW, SVC_PW])  # a changed SOPS value, or one the account set itself, is put back

    def test_an_email_the_account_changed_itself_is_put_back(self):
        fake = self.serve(self.settled(account("svc-ok", email="me@example.test")))
        r = self.ldap_ensure({"svc-ok": SVC_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["repaired_ldap_emails"], ["svc-ok"])
        self.assertEqual([(op, v) for op, v, _ in fake.mutations],
                         [("updateUser", {"user": {"id": "svc-ok", "email": "svc-ok@ldap.invalid"}})])
        self.assertEqual(next(u for u in fake.state["users"] if u["id"] == "svc-ok")["email"], "svc-ok@ldap.invalid")

    def test_a_wanted_name_held_by_a_person_or_a_leftover_is_refused_never_adopted(self):
        cases = ((user("svc-ok", ["sso_people"], email="svc-ok@ldap.invalid"), "sso_people"),  # a person, even with the marker
                 (user("svc-ok", ["sso_people", "lldap_strict_readonly"]), "sso_people"),
                 (account("svc-ok", groups=("lldap_strict_readonly", "lldap_admin")), "lldap_admin"),
                 (account("svc-ok", groups=("lldap_strict_readonly", "ok-admin")), "ok-admin"),
                 (account("svc-ok", groups=()), "in no group"),  # what a run interrupted between create and add leaves
                 (user("svc-ok"), "in no group"))
        for existing, needle in cases:
            with self.subTest(existing=existing):
                r = self.refused(self.settled(existing), {"svc-ok": SVC_PW}, "svc-ok", needle)
                self.assertIn("lldap's UI", r.stderr)  # says what the owner does

    def test_a_marker_email_held_by_another_user_is_refused_naming_that_user(self):
        squatter = user("alice", ["sso_people"], email="SVC-OK@ldap.invalid")  # lldap compares emails lower-cased
        self.refused(self.settled(squatter), {"svc-ok": SVC_PW}, "marker email of directory account svc-ok", "held by lldap user alice")
        self.refused(self.settled(squatter, account("svc-ok", email="other@example.test")), {"svc-ok": SVC_PW}, "alice")

    def test_a_hand_made_read_only_svc_account_survives_a_deploy_with_no_ldap_tenant(self):
        fake = self.serve(self.settled(account("svc-ops", email="ops@example.test")))
        r = self.ldap_ensure({})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((json.loads(r.stdout)["deleted_ldap_accounts"], json.loads(r.stdout)["left_ldap_accounts"]), ([], ["svc-ops"]))
        self.assertEqual(fake.mutations, [])

    def test_a_wanted_marker_held_by_another_own_wanted_account_is_repaired_first(self):
        fake = self.serve(self.settled(account("svc-a", email="SVC-B@ldap.invalid")))  # svc-a took svc-b's marker
        r = self.ldap_ensure({"svc-a": SVC_PW, "svc-b": SVC2_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out["repaired_ldap_emails"], out["created_ldap_accounts"]), (["svc-a"], ["svc-b"]))
        self.assertEqual([(op, v["user"]["id"] if op != "addUserToGroup" else v["user"]) for op, v, _ in fake.mutations],
                         [("updateUser", "svc-a"), ("createUser", "svc-b"), ("addUserToGroup", "svc-b")])
        emails = {u["id"]: u["email"] for u in fake.state["users"]}
        self.assertEqual((emails["svc-a"], emails["svc-b"]), ("svc-a@ldap.invalid", "svc-b@ldap.invalid"))

    def test_repairs_run_in_an_order_that_frees_each_marker_and_a_cycle_is_refused(self):
        fake = self.serve(self.settled(account("svc-a", email="svc-b@ldap.invalid"), account("svc-b", email="x@example.test")))
        r = self.ldap_ensure({"svc-a": SVC_PW, "svc-b": SVC2_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([v["user"]["id"] for op, v, _ in fake.mutations], ["svc-a", "svc-b"])  # svc-a first frees svc-b's
        fake.close()
        self.lldap = None
        self.log.unlink()
        self.refused(self.settled(account("svc-a", email="svc-b@ldap.invalid"), account("svc-b", email="svc-a@ldap.invalid")),
                     {"svc-a": SVC_PW, "svc-b": SVC2_PW}, "svc-a, svc-b hold each other's marker emails")

    def test_a_wanted_marker_held_by_an_own_account_no_tenant_asks_for_is_repaired_then_deleted(self):
        # svc-x's tenant was removed after its account took svc-y's marker: left on that deploy, cleared when Y arrives.
        fake = self.serve(self.settled(account("svc-x", email="svc-y@ldap.invalid")))
        r = self.ldap_ensure({})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((json.loads(r.stdout)["left_ldap_accounts"], fake.mutations), (["svc-x"], []))
        r = self.ldap_ensure({"svc-y": SVC_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out["repaired_ldap_emails"], out["created_ldap_accounts"], out["deleted_ldap_accounts"], out["left_ldap_accounts"]),
                         (["svc-x"], ["svc-y"], ["svc-x"], []))
        self.assertEqual([(op, v["user"]["id"] if isinstance(v["user"], dict) else v["user"]) for op, v, _ in fake.mutations],
                         [("updateUser", "svc-x"), ("createUser", "svc-y"), ("addUserToGroup", "svc-y"), ("deleteUser", "svc-x")])
        self.assertEqual({u["id"]: u["email"] for u in fake.state["users"]}.get("svc-y"), "svc-y@ldap.invalid")
        self.assertNotIn("svc-x", {u["id"] for u in fake.state["users"]})

    def test_the_same_run_removes_x_and_adds_y(self):
        fake = self.serve(self.settled(account("svc-ok"), account("svc-x", email="svc-y@ldap.invalid")))
        r = self.ldap_ensure({"svc-ok": SVC_PW, "svc-y": SVC2_PW})  # X dropped from the registry, Y added, one deploy
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out["created_ldap_accounts"], out["deleted_ldap_accounts"], out["left_ldap_accounts"]), (["svc-y"], ["svc-x"], []))
        self.assertEqual(sorted(u["id"] for u in fake.state["users"] if u["id"].startswith("svc-")), ["svc-ok", "svc-y"])

    def test_a_holder_that_is_not_the_syncs_own_is_still_refused(self):
        for holder in (user("svc-x", ["sso_people"], email="svc-y@ldap.invalid"), account("svc-x", groups=(), email="svc-y@ldap.invalid"),
                       user("bob", ["lldap_strict_readonly"], email="svc-y@ldap.invalid")):
            with self.subTest(holder=holder["id"]):
                self.refused(self.settled(holder), {"svc-y": SVC_PW}, f"held by lldap user {holder['id']}")
                self.log.unlink(missing_ok=True)

    def test_a_holder_whose_own_marker_someone_else_holds_is_refused(self):
        self.refused(self.settled(account("svc-x", email="svc-y@ldap.invalid"), user("alice", ["sso_people"], email="svc-x@ldap.invalid")),
                     {"svc-y": SVC_PW}, "svc-x needs its marker email back", "lldap user alice holds it")

    def test_an_account_that_is_the_bind_user_is_refused(self):
        self.refused(self.settled(), {"svc-ok": SVC_PW}, "bind user", bind="svc-ok")

    def test_only_the_syncs_own_accounts_no_tenant_asks_for_are_deleted(self):
        people = [user("alice", ["sso_people"]), user("svc-person", ["sso_people"], email="svc-person@ldap.invalid"),
                  user("svc-plain"), account("svc-leftover", groups=()), account("svc-admin", groups=("lldap_strict_readonly", "lldap_admin"))]
        # svc-ops: an administrator's own read-only account; svc-renamed: one of ours whose email was changed
        people += [account("svc-ops", email="ops@example.test"), account("svc-renamed", email="x@example.test")]
        fake = self.serve(self.settled(account("svc-ok"), account("svc-gone"), *people))
        r = self.ldap_ensure({"svc-ok": SVC_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["deleted_ldap_accounts"], ["svc-gone"])  # its name, strict_readonly alone, and its marker email
        self.assertEqual(out["left_ldap_accounts"], ["svc-admin", "svc-leftover", "svc-ops", "svc-person", "svc-plain", "svc-renamed"])
        self.assertEqual([(op, v["user"]) for op, v, _ in fake.mutations], [("deleteUser", "svc-gone")])
        for p in people:
            self.assertIn(p, fake.state["users"])

    def test_the_last_account_goes_when_no_tenant_asks(self):
        self.serve(self.settled(account("svc-ok")))
        r = self.ldap_ensure({})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["deleted_ldap_accounts"], ["svc-ok"])
        self.assertEqual([c[-1] for c in self.docker_calls()], [BIND])

    def test_two_accounts_each_get_their_own_password_by_env_only(self):
        self.serve(self.settled())
        r = self.ldap_ensure({"svc-a": SVC_PW, "svc-b": SVC2_PW})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.docker_env(), [BIND_PW, SVC_PW, SVC2_PW])
        for argv in self.docker_calls():
            self.assertFalse([a for a in argv if SVC_PW in a or SVC2_PW in a], argv)
        self.assertNoValues(r, SVC_PW, SVC2_PW)

    def test_accounts_need_the_prefix_and_a_password(self):
        for accounts, prefix, needle in (({"svc-ok": SVC_PW}, False, "--ldap-prefix"), ({"ok": SVC_PW}, True, "ok"),
                                         ({"svc-ok": ""}, True, "ldap_accounts"), ([], True, "ldap_accounts")):
            with self.subTest(accounts=accounts, prefix=prefix):
                fake = self.serve(self.settled())
                r = self.ldap_ensure(accounts, prefix=prefix)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(needle, r.stderr)
                self.assertEqual((fake.mutations, self.docker_calls()), ([], []))
                self.assertNoValues(r, SVC_PW)
                fake.close()
                self.lldap = None

    def test_without_the_prefix_nothing_of_this_runs(self):
        fake = self.serve(self.settled(account("svc-ok")))
        r = self.ensure()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(set(json.loads(r.stdout)), {"created_groups", "created_attribute", "created_bind_user"})
        self.assertEqual(fake.mutations, [])

if __name__ == "__main__":
    unittest.main()

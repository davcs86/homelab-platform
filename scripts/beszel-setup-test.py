#!/usr/bin/env python3
"""scripts/beszel_setup.py against a fake PocketBase superuser API on 127.0.0.1 that records every request
(plan Task 5; Review Focus 3: a deploy before the owner's first SSO login)."""
import copy
import hashlib
import json
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/beszel_setup.py"
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

USERS_ID = "_pb_users_auth_"
OWNER_EMAIL, OTHER_EMAIL = "ops_admin@monitor.invalid", "guest@monitor.invalid"
OWNER_ID, OTHER_ID = "k7der01y604901i", "p0t8r2m1x9q4z7a"
SU_PASSWORD, CLIENT_SECRET, NEW_SECRET = "-xHubFakePassw0rd123456", "-xClientFakeSecret0123456789", "-xRotatedFakeSecret987654"
SUB_A, SUB_B = "0f1e2d3c-4b5a-4987-8a6b-5c4d3e2f1a0b", "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d"
TOKEN = "fake-superuser-jwt-5d41402abc4b2a76"
AUTHELIA = "https://auth.public.example.test/api/oidc"
PROVIDER = {"clientId": "beszel", "clientSecret": CLIENT_SECRET, "authURL": f"{AUTHELIA}/authorization",
            "tokenURL": f"{AUTHELIA}/token", "userInfoURL": f"{AUTHELIA}/userinfo", "displayName": "SSO"}
WRITES = ("PATCH", "POST", "DELETE")


def link(rid, record, sub, provider="oidc", collection=USERS_ID):
    return {"id": rid, "collectionRef": collection, "recordRef": record, "provider": provider, "providerId": sub}


class FakePocketBase:
    """The endpoints beszel_setup.py uses, shaped as Beszel 0.21.2's PocketBase 0.42.2 answers them: a GET of a collection
    omits each provider's clientSecret, and a PATCH without one keeps the stored one."""

    def __init__(self, links=(), users=None):
        self.requests, self.secret = [], None
        self.oauth2 = {"providers": [], "mappedFields": {"id": "", "name": "name", "username": "", "avatarURL": "avatar"},
                       "enabled": False}
        self.users = users if users is not None else [{"id": OWNER_ID, "email": OWNER_EMAIL}, {"id": OTHER_ID, "email": OTHER_EMAIL}]
        self.links = [dict(x) for x in links]
        self.fail_on = None  # (method, path prefix): answered 500
        self.settings = {"meta": {"appName": "Beszel"}, "trustedProxy": {"headers": [], "useLeftmostIP": False},
                         "rateLimits": {"enabled": True, "rules": [{"label": "*:auth", "maxRequests": 10, "duration": 60}]}}
        self.limited, self.retry_after = 0, "1"  # the next `limited` logins answer 429 with this Retry-After
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def handle_any(self, method):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                url = urllib.parse.urlsplit(self.path)
                query = urllib.parse.parse_qs(url.query)
                fake.requests.append((method, url.path, query, copy.deepcopy(body)))
                if fake.fail_on and method == fake.fail_on[0] and url.path.startswith(fake.fail_on[1]):
                    return self.reply({"message": "boom"}, 500)
                if (method, url.path) == ("POST", "/api/collections/_superusers/auth-with-password") and fake.limited:
                    fake.limited -= 1
                    return self.reply({"message": "Too Many Requests."}, 429, {"Retry-After": fake.retry_after})
                if (method, url.path) == ("POST", "/api/collections/_superusers/auth-with-password"):
                    ok = body == {"identity": OWNER_EMAIL, "password": SU_PASSWORD}
                    return self.reply({"token": TOKEN, "record": {"email": OWNER_EMAIL}} if ok else {"message": "Failed"}, 200 if ok else 400)
                if self.headers.get("Authorization") != TOKEN:
                    return self.reply({"message": "unauthorized"}, 401)
                code, obj = fake.route(method, url.path, query, body)
                self.reply(obj, code)

            def do_GET(self):
                self.handle_any("GET")

            def do_POST(self):
                self.handle_any("POST")

            def do_PATCH(self):
                self.handle_any("PATCH")

            def do_DELETE(self):
                self.handle_any("DELETE")

            def reply(self, obj, code=200, headers=None):
                data = b"" if code == 204 else json.dumps(obj).encode()
                self.send_response(code)
                for k, v in (headers or {}).items():
                    if v is not None:
                        self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def collection(self):
        return {"id": USERS_ID, "name": "users", "type": "auth", "oauth2": copy.deepcopy(self.oauth2)}

    def route(self, method, path, query, body):
        if path == "/api/collections/users" and method == "GET":
            return 200, self.collection()
        if path == "/api/settings" and method == "GET":
            return 200, copy.deepcopy(self.settings)
        if path == "/api/settings" and method == "PATCH":
            for k, v in body.items():
                self.settings[k] = self.settings[k] | v if isinstance(v, dict) else v
            return 200, copy.deepcopy(self.settings)
        if path == "/api/collections/users" and method == "PATCH":
            o = body.get("oauth2", {})
            providers = o.get("providers", self.oauth2["providers"])
            for p in providers:
                if p.get("clientSecret"):
                    self.secret = p["clientSecret"]
                elif self.secret is None:
                    return 400, {"message": "clientSecret: cannot be blank"}
            self.oauth2 |= {k: v for k, v in o.items() if k != "providers"}
            self.oauth2["providers"] = [{k: v for k, v in p.items() if k != "clientSecret"} | {"extra": p.get("extra", {})}
                                        for p in providers]
            return 200, self.collection()
        if path == "/api/collections/users/records" and method == "GET":
            f = query.get("filter", [""])[0]
            if not (f.startswith('email="') and f.endswith('"')):
                return 400, {"message": "invalid filter"}
            want = f[len('email="'):-1]
            items = [u for u in self.users if u["email"] == want]
            return 200, {"items": items, "page": 1, "perPage": 30, "totalItems": len(items), "totalPages": 1}
        if path == "/api/collections/_externalAuths/records" and method == "GET":
            page, per = int(query.get("page", ["1"])[0]), int(query.get("perPage", ["30"])[0])
            per = min(per, 2)  # small pages, so a script that reads only the first page is caught
            items = self.links[(page - 1) * per:page * per]
            return 200, {"items": items, "page": page, "perPage": per, "totalItems": len(self.links),
                         "totalPages": -(-len(self.links) // per)}
        if path == "/api/collections/_externalAuths/records" and method == "POST":
            if any((x["collectionRef"], x["recordRef"], x["provider"]) == (body["collectionRef"], body["recordRef"], body["provider"])
                   or (x["collectionRef"], x["provider"], x["providerId"]) == (body["collectionRef"], body["provider"], body["providerId"])
                   for x in self.links):
                return 400, {"message": "unique"}
            rec = {"id": f"new{len(self.requests):012d}", **body}
            self.links.append(rec)
            return 200, rec
        if path.startswith("/api/collections/_externalAuths/records/") and method == "DELETE":
            rid = path.rsplit("/", 1)[1]
            if rid not in {x["id"] for x in self.links}:
                return 404, {"message": "not found"}
            self.links = [x for x in self.links if x["id"] != rid]
            return 204, None
        return 404, {"message": "not found"}

    def writes(self):
        return [r for r in self.requests if r[0] in WRITES and not r[1].startswith("/api/collections/_superusers/")]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Base(unittest.TestCase):
    def serve(self, **kw):
        fake = FakePocketBase(**kw)
        self.addCleanup(fake.close)
        return fake

    def stdin(self, fake, sub=SUB_A, **provider):
        return {"url": fake.url, "superuser_email": OWNER_EMAIL, "superuser_password": SU_PASSWORD,
                "provider": {**PROVIDER, **provider}, "owner_email": OWNER_EMAIL, "owner_sub": sub}

    def run_setup(self, doc):
        r = subprocess.run([sys.executable, str(SCRIPT)], input=doc if isinstance(doc, str) else json.dumps(doc),
                           capture_output=True, text=True, env=child_env(), timeout=60)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNoValues(r)
        return r

    def assertNoValues(self, r):
        for text in (r.stdout, r.stderr):
            for v in (SUB_A, SUB_B, OWNER_EMAIL, OTHER_EMAIL, "@", SU_PASSWORD, CLIENT_SECRET, NEW_SECRET, TOKEN,
                      hashlib.sha256(CLIENT_SECRET.encode()).hexdigest()):
                self.assertNotIn(v, text)

    def assertProvider(self, fake, secret=CLIENT_SECRET, **changed):
        want = {**PROVIDER, **changed}
        self.assertIs(fake.oauth2["enabled"], True)
        self.assertEqual(len(fake.oauth2["providers"]), 1)
        p = fake.oauth2["providers"][0]
        self.assertEqual({k: p.get(k) for k in ("name", "pkce", *want)} | {"clientSecret": fake.secret},
                         {"name": "oidc", "pkce": True, **want, "clientSecret": secret})
        self.assertEqual(fake.oauth2["mappedFields"]["avatarURL"], "avatar")  # not ours: left as the hub set it


class Setup(Base):
    def test_sets_provider_once_and_is_idempotent(self):
        fake = self.serve()
        r = self.run_setup(self.stdin(fake))
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "provider: updated; proxy: updated; links: created, deleted 0\n", ""))
        self.assertProvider(fake)
        patches = [w for w in fake.writes() if w[0] == "PATCH" and w[1] == "/api/collections/users"]
        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0][1], "/api/collections/users")
        self.assertEqual(set(patches[0][3]), {"oauth2"})
        fake.requests.clear()
        r = self.run_setup(self.stdin(fake))
        self.assertEqual((r.returncode, r.stdout), (0, "provider: unchanged; proxy: unchanged; links: kept, deleted 0\n"), r.stderr)
        self.assertEqual(fake.writes(), [])

    def test_a_changed_field_or_a_rotated_secret_is_written_again(self):
        fake = self.serve()
        self.assertEqual(self.run_setup(self.stdin(fake)).returncode, 0)
        for change, secret in (({"displayName": "Sign in"}, CLIENT_SECRET), ({"clientSecret": NEW_SECRET}, NEW_SECRET),
                               ({"tokenURL": "https://other.example.test/api/oidc/token"}, CLIENT_SECRET)):
            with self.subTest(change=sorted(change)):
                self.assertEqual(self.run_setup(self.stdin(fake)).returncode, 0)  # settled on PROVIDER first
                fake.requests.clear()
                r = self.run_setup(self.stdin(fake, **change))
                self.assertEqual((r.returncode, r.stdout), (0, "provider: updated; proxy: unchanged; links: kept, deleted 0\n"), r.stderr)
                self.assertEqual([w[0] for w in fake.writes()], ["PATCH"])
                self.assertEqual(fake.writes()[0][3]["oauth2"]["providers"][0]["clientSecret"], secret)
                self.assertProvider(fake, secret, **change)
        fake.oauth2["providers"].append({"name": "github", "clientId": "x", "extra": {}})  # someone added one by hand
        fake.requests.clear()
        r = self.run_setup(self.stdin(fake, tokenURL="https://other.example.test/api/oidc/token"))
        self.assertEqual(r.stdout, "provider: updated; proxy: unchanged; links: kept, deleted 0\n", r.stderr)
        self.assertEqual([p["name"] for p in fake.oauth2["providers"]], ["oidc"])

    def test_userinfo_url_is_required(self):
        fake = self.serve()
        for provider in ({k: v for k, v in PROVIDER.items() if k != "userInfoURL"}, {**PROVIDER, "userInfoURL": ""},
                         {**PROVIDER, "userInfoURL": None}):
            with self.subTest(provider=sorted(k for k, v in provider.items() if v)):
                doc = self.stdin(fake)
                doc["provider"] = provider
                r = self.run_setup(doc)
                self.assertEqual((r.returncode, r.stdout), (1, ""))
                self.assertIn("userInfoURL", r.stderr)
                self.assertEqual(fake.writes(), [])

    def test_creates_the_one_link(self):
        fake = self.serve()
        r = self.run_setup(self.stdin(fake))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([{k: v for k, v in x.items() if k != "id"} for x in fake.links],
                         [{"collectionRef": USERS_ID, "recordRef": OWNER_ID, "provider": "oidc", "providerId": SUB_A}])
        lookups = [q["filter"] for m, p, q, _ in fake.requests if (m, p) == ("GET", "/api/collections/users/records")]
        self.assertEqual(lookups, [[f'email="{OWNER_EMAIL}"']])

    def test_deletes_foreign_links(self):
        keep = link("keep00000000001", OWNER_ID, SUB_A)
        foreign = [link("old000000000001", OWNER_ID, SUB_B), link("oth000000000001", OTHER_ID, "other-sub"),
                   link("gh0000000000001", OWNER_ID, "12345", provider="github"),
                   link("su0000000000001", "su1", SUB_B, collection="pbc_3142635823")]
        for before, out in (([keep, *foreign[1:]], "links: kept, deleted 3"), (foreign, "links: created, deleted 4")):
            with self.subTest(out=out):
                fake = self.serve(links=before)
                r = self.run_setup(self.stdin(fake))
                self.assertEqual((r.returncode, r.stdout), (0, f"provider: updated; proxy: updated; {out}\n"), r.stderr)
                self.assertEqual([{k: v for k, v in x.items() if k != "id"} for x in fake.links],
                                 [{"collectionRef": USERS_ID, "recordRef": OWNER_ID, "provider": "oidc", "providerId": SUB_A}])
                deleted = {p.rsplit("/", 1)[1] for m, p, _, _ in fake.requests if m == "DELETE"}
                self.assertEqual(deleted, {x["id"] for x in before} - {keep["id"]})

    def test_missing_sub_links_nothing_and_exits_3(self):
        fake = self.serve(links=[link("old000000000001", OWNER_ID, SUB_B), link("oth000000000001", OTHER_ID, SUB_A)])
        r = self.run_setup(self.stdin(fake, sub=None))
        self.assertEqual((r.returncode, r.stdout), (3, "provider: updated; proxy: updated; links: deleted 2\n"), r.stderr)
        self.assertEqual(fake.links, [])
        self.assertProvider(fake)
        self.assertFalse([w for w in fake.writes() if w[0] == "POST"])
        r = self.run_setup(self.stdin(fake, sub=None))
        self.assertEqual((r.returncode, r.stdout), (3, "provider: unchanged; proxy: unchanged; links: deleted 0\n"), r.stderr)

    def test_trusts_the_forwarded_header_once(self):
        fake = self.serve()
        self.assertEqual(self.run_setup(self.stdin(fake)).returncode, 0)
        self.assertEqual(fake.settings["trustedProxy"], {"headers": ["X-Forwarded-For"], "useLeftmostIP": False})
        self.assertEqual(fake.settings["rateLimits"]["rules"][0]["maxRequests"], 10)  # nothing else is written
        self.assertEqual([w[3] for w in fake.writes() if w[1] == "/api/settings"],
                         [{"trustedProxy": {"headers": ["X-Forwarded-For"], "useLeftmostIP": False}}])
        for drift in ({"headers": ["X-Real-IP"], "useLeftmostIP": False}, {"headers": ["X-Forwarded-For"], "useLeftmostIP": True}):
            with self.subTest(drift=drift):
                fake.settings["trustedProxy"] = drift
                fake.requests.clear()
                r = self.run_setup(self.stdin(fake))
                self.assertEqual(r.stdout, "provider: unchanged; proxy: updated; links: kept, deleted 0\n", r.stderr)
                self.assertEqual([w[1] for w in fake.writes()], ["/api/settings"])
        fake.requests.clear()
        r = self.run_setup(self.stdin(fake))
        self.assertEqual(r.stdout, "provider: unchanged; proxy: unchanged; links: kept, deleted 0\n", r.stderr)
        self.assertEqual(fake.writes(), [])

    def test_a_rate_limited_login_is_retried_then_given_up(self):
        # (429s before success, Retry-After, exit, least and most seconds waited); no header waits the 20 s cap.
        for limited, retry_after, rc, least, most in ((3, "1", 0, 3, 10), (5, "1", 1, 4, 12), (1, None, 0, 19, 30)):
            with self.subTest(limited=limited, retry_after=retry_after):
                fake = self.serve()
                fake.limited, fake.retry_after = limited, retry_after
                started = time.monotonic()
                r = self.run_setup(self.stdin(fake))
                waited = time.monotonic() - started
                self.assertEqual(r.returncode, rc, r.stderr)
                logins = [q for m, p, q, _ in fake.requests if p == "/api/collections/_superusers/auth-with-password"]
                self.assertEqual(len(logins), min(limited + 1, 5))
                self.assertTrue(least <= waited < most, waited)
                self.assertEqual(r.stderr.count("rate-limited"), min(limited, 4))
                if rc:
                    self.assertIn("superuser login failed (HTTP 429)", r.stderr)
                    self.assertEqual(fake.writes(), [])

    def test_an_ambiguous_owner_deletes_every_link_and_exits_1(self):
        for users in ([{"id": OTHER_ID, "email": OTHER_EMAIL}],
                      [{"id": OWNER_ID, "email": OWNER_EMAIL}, {"id": "dup000000000001", "email": OWNER_EMAIL}]):
            with self.subTest(owners=len([u for u in users if u["email"] == OWNER_EMAIL])):
                fake = self.serve(users=users, links=[link("keep00000000001", OWNER_ID, SUB_A), link("oth000000000001", OTHER_ID, SUB_B)])
                r = self.run_setup(self.stdin(fake))
                self.assertEqual((r.returncode, r.stdout), (1, ""), r.stderr)
                self.assertIn("identity links deleted: 2", r.stderr)
                self.assertEqual(fake.links, [])
                self.assertFalse([w for w in fake.writes() if w[0] == "POST"])

    def test_any_api_error_exits_1(self):
        for fail_on in (("POST", "/api/collections/_superusers"), ("GET", "/api/collections/users"),
                        ("PATCH", "/api/collections/users"), ("GET", "/api/settings"), ("PATCH", "/api/settings"),
                        ("GET", "/api/collections/_externalAuths"),
                        ("DELETE", "/api/collections/_externalAuths"), ("POST", "/api/collections/_externalAuths")):
            with self.subTest(fail_on=fail_on):
                fake = self.serve(links=[link("old000000000001", OWNER_ID, SUB_B)])
                fake.fail_on = fail_on
                r = self.run_setup(self.stdin(fake))
                self.assertEqual((r.returncode, r.stdout), (1, ""), r.stderr)
                self.assertIn("error", r.stderr)

    def test_output_never_contains_sub_email_or_secret(self):
        """run_setup scans stdout and stderr of every run for the sub, the emails, the secrets, the password and the token."""
        cases = [
            ({}, {}, 0), ({"owner_sub": None}, {}, 3),
            ({"superuser_password": "-xWrongPassword000"}, {}, 1),  # refused login
            ({"owner_email": OTHER_EMAIL.replace("guest", "nobody")}, {}, 1),  # no owner record
            ({}, {"users": [{"id": OWNER_ID, "email": OWNER_EMAIL}, {"id": "dup", "email": OWNER_EMAIL}]}, 1),
            ({"owner_sub": ""}, {}, 1), ({"provider": {**PROVIDER, "clientSecret": ""}}, {}, 1),
            ({"url": "http://127.0.0.1:1"}, {}, 1),  # nothing listens
        ]
        for change, kw, rc in cases:
            with self.subTest(change=sorted(change), kw=sorted(kw)):
                fake = self.serve(links=[link("old000000000001", OWNER_ID, SUB_B)], **kw)
                r = self.run_setup(self.stdin(fake) | change)
                self.assertEqual(r.returncode, rc, r.stderr)
        for raw in ("not json", "[1]", json.dumps({"url": "x"})):
            with self.subTest(raw=raw):
                r = self.run_setup(raw)
                self.assertEqual((r.returncode, r.stdout), (1, ""))


if __name__ == "__main__":
    unittest.main()

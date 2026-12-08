#!/usr/bin/env python3
"""scripts/verify-external.py: every target comes from the instance, each check judges as stated, a real TLS request is
made under the URL's name (pinned to an address when asked), and platform-verify runs it with no tenant named."""
import importlib.util
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import child_env, isolate  # noqa: E402

isolate()

import instance  # noqa: E402
import tenant_model  # noqa: E402
import tenant_test_vars  # noqa: E402

tenant_test_vars.require_example()

_spec = importlib.util.spec_from_file_location("verify_external", ROOT / "scripts/verify-external.py")
ve = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ve)

VARS = tenant_model.load_vars(*instance.edge_vars_files())
MODEL = tenant_model.build(VARS, instance.instance_dir())
IP = "192.0.2.7"


def checks(vars=VARS, model=MODEL):
    return ve.plan(vars, model, IP)


class Plan(unittest.TestCase):
    def test_each_public_probe_of_the_model_is_checked_as_declared(self):
        got = {(c["method"], c["url"], tuple(c["status"])) for c in checks() if c["what"].startswith("probe ")}
        want = {(p["method"], p["url"], (p["status"],)) for p in MODEL["probes"] if p["group"] == "public" and p["kind"] == "http"}
        self.assertTrue(want)
        self.assertEqual(got, want)

    def test_one_limit_check_per_request_shape_at_the_lowest_limit_plus_one(self):
        route = {"tenant": "t", "name": "ui", "hostname": "t.example.org", "rate_limits": [
            {"zone": "t_login", "like": "login", "methods": ["POST"], "paths": ["/login", "/x/*"]},
            {"zone": "t_hourly", "like": "login_hourly", "methods": ["POST"], "paths": ["/login"]},
            {"zone": "t_wild", "like": "login", "methods": ["POST"], "paths": ["/y/*"]},
            {"zone": "t_any", "like": "mcp", "methods": [], "paths": []}]}
        rl = {"ratelimit": {"login": {"events": 5}, "login_hourly": {"events": 30}, "mcp": {"events": 120}}}
        self.assertEqual(ve._limit_checks(route, rl), [{"what": "t ui: POST /login is rate limited", "method": "POST",
                                                         "url": "https://t.example.org/login", "repeat": 6, "any": 429}])

    def test_each_public_app_site_gets_the_route_contract(self):
        sites = [{"name": "s1", "kind": "app", "hostname": "{{ public_zone }}", "zone": "public"},
                 {"name": "s2", "kind": "app", "hostname": "h2.example.org"}]
        got = checks({**VARS, "edge_sites": sites}, {**MODEL, "probes": [], "routes": []})
        u = f"https://{VARS['public_zone']}"
        self.assertEqual([(c["method"], c["url"]) for c in got[:3]],
                         [("POST", f"{u}/agent"), ("GET", f"{u}/agent/api/tools"), ("POST", f"{u}/api/auth/login")])
        self.assertEqual(got[2]["repeat"], VARS["ratelimit"]["login"]["events"] + 1)
        self.assertNotIn("h2.example.org", {urllib.parse.urlsplit(c["url"]).hostname for c in got}, "a site outside the public zone is not checked")

    def test_a_site_kind_without_checks_stops_the_plan(self):
        with self.assertRaises(SystemExit):
            checks({**VARS, "edge_sites": [{"name": "s", "kind": "static", "hostname": "h", "zone": "public"}]})

    def test_the_unknown_name_is_pinned_to_the_edge(self):
        last = checks()[-1]
        self.assertEqual((last["url"], last["resolve"], last["status"]), (f"https://verify-unknown.{VARS['public_zone']}/", IP, [404, 0]))

    def test_the_script_names_no_tenant_app_or_owner(self):
        text = (ROOT / "scripts/verify-external.py").read_text()
        for name in [t["name"] for t in MODEL["tenants"]] + ["xstockstrat", "commsgun", "happyba", "webhooks", "trader"]:
            self.assertNotRegex(text, rf"\b{re.escape(name)}")


class Judge(unittest.TestCase):
    def test_outcomes(self):
        cases = [({"status": [200]}, [200], True), ({"status": [200]}, [502], False), ({"status": [404, 0]}, [0], True),
                 ({"not": [404, 0]}, [502], True), ({"not": [404, 0]}, [404], False), ({"not": [404, 0]}, [0], False),
                 ({"any": 429}, [400, 400, 429], True), ({"any": 429}, [400] * 6, False)]
        for check, codes, ok in cases:
            with self.subTest(check=check, codes=codes):
                self.assertEqual(ve.judge(check, codes), ok)

    def test_run_repeats_and_counts_failures(self):
        calls = []

        def get(method, url, resolve):
            calls.append((method, url, resolve))
            return 429 if len(calls) == 3 else 200

        failed = ve.run([{"what": "a", "method": "POST", "url": "https://h/l", "repeat": 3, "any": 429},
                         {"what": "b", "method": "GET", "url": "https://h/", "resolve": IP, "status": [404]}], get)
        self.assertEqual(failed, 1)
        self.assertEqual(calls, [("POST", "https://h/l", None)] * 3 + [("GET", "https://h/", IP)])


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(204 if self.headers["Host"].startswith("good.test") else 421)
        self.end_headers()

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("content-length", 0))
        self.send_response(201 if self.rfile.read(n) == b"{}" and self.headers["content-type"] == "application/json" else 400)
        self.end_headers()

    def log_message(self, *args):
        pass


class Fetch(unittest.TestCase):
    """A local TLS server with a throwaway CA: the name in the URL is what the certificate must match."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        d = Path(cls.dir.name)
        run = lambda *a: subprocess.run(a, cwd=d, check=True, capture_output=True, env=child_env())  # noqa: E731
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
            "-subj", "/CN=test-ca", "-keyout", "ca.key", "-out", "ca.crt", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign")
        run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=good.test",
            "-keyout", "leaf.key", "-out", "leaf.csr")
        (d / "ext").write_text("subjectAltName=DNS:good.test\n")
        run("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
            "-extfile", "ext", "-out", "leaf.crt")
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.minimum_version = ssl.TLSVersion.TLSv1_2
        sctx.load_cert_chain(d / "leaf.crt", d / "leaf.key")
        cls.server.socket = sctx.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        real = ssl.create_default_context
        cls.trust = mock.patch.object(ve.ssl, "create_default_context", lambda: real(cafile=str(d / "ca.crt")))
        cls.trust.start()

    @classmethod
    def tearDownClass(cls):
        cls.trust.stop()
        cls.server.shutdown()
        cls.dir.cleanup()

    def test_a_trusted_name_pinned_to_an_address_answers(self):
        self.assertEqual(ve.fetch("GET", f"https://good.test:{self.port}/x", "127.0.0.1"), 204)

    def test_a_post_carries_an_empty_json_object(self):
        self.assertEqual(ve.fetch("POST", f"https://good.test:{self.port}/login", "127.0.0.1"), 201)

    def test_a_name_the_certificate_does_not_hold_is_no_answer(self):
        self.assertEqual(ve.fetch("GET", f"https://other.test:{self.port}/", "127.0.0.1"), ve.NO_ANSWER)

    def test_a_closed_port_is_no_answer(self):
        with socket_free_port() as port:
            self.assertEqual(ve.fetch("GET", f"https://good.test:{port}/", "127.0.0.1"), ve.NO_ANSWER)


class socket_free_port:
    def __enter__(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        return self.port

    def __exit__(self, *exc):
        return False


class Workflow(unittest.TestCase):
    def test_the_external_job_runs_the_script_and_names_no_tenant(self):
        text = (ROOT / ".github/workflows/platform-verify.yml").read_text()
        job = yaml.safe_load(text)["jobs"]["external"]
        runs = [s.get("run", "") for s in job["steps"]]
        self.assertTrue(any(re.search(r"python3 scripts/verify-external\.py --ip \"\$\{\{ steps\.t\.outputs\.ip \}\}\"", r) for r in runs))
        for name in ["xstockstrat", "commsgun", "happyba", "webhooks", "trader", "/agent", "_old"]:
            self.assertNotIn(name, text)


if __name__ == "__main__":
    unittest.main()

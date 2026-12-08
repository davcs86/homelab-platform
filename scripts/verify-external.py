#!/usr/bin/env python3
"""From the internet, what the edge's Caddy promises for the instance's public names: each public `kind: app` site's route
shape and login limit, each tenant's public probes and exact-path rate limits, and a 404 for an unknown public name.
Every target comes from the instance (edge_sites, the tenant model); `--plan` prints them without a request."""
import argparse
import http.client
import json
import socket
import ssl
import sys
import urllib.parse
from pathlib import Path

import jinja2

sys.path.insert(0, str(Path(__file__).resolve().parent))
import instance  # noqa: E402
import tenant_model  # noqa: E402

TIMEOUT = 15
UNKNOWN_LABEL = "verify-unknown"  # a name under the public zone no site or tenant may take
NO_ANSWER = 0  # connection refused, timed out or a certificate the runner does not trust


def _render(value, vars):
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    if isinstance(value, str):
        return env.from_string(value).render(**vars)
    if isinstance(value, list):
        return [_render(v, vars) for v in value]
    if isinstance(value, dict):
        return {k: _render(v, vars) for k, v in value.items()}
    return value


def _site_checks(site, vars):
    if site["kind"] != "app":
        raise SystemExit(f"edge_sites {site['name']}: kind {site['kind']} has no external checks; add them here")
    u, n = f"https://{site['hostname']}", site["name"]
    return [
        {"what": f"{n}: POST /agent reaches the app route", "method": "POST", "url": f"{u}/agent", "not": [404, NO_ANSWER]},
        {"what": f"{n}: the rest of /agent stays tailnet-only", "method": "GET", "url": f"{u}/agent/api/tools", "status": [404]},
        {"what": f"{n}: login is rate limited", "method": "POST", "url": f"{u}/api/auth/login",
         "repeat": vars["ratelimit"]["login"]["events"] + 1, "any": 429},
    ]


def _limit_checks(route, vars):
    """A zone counts per client across its paths, so one request shape per zone: its first method and exact path.
    Zones that share that shape (a per-minute and an hourly limit) are one check, at the lowest limit plus one."""
    shapes = [((z["methods"][0], p[0]), z) for z in route["rate_limits"]
              if z["methods"] and (p := [p for p in z["paths"] if "*" not in p])]
    limits = {}
    for key, _ in shapes:
        limits[key] = min(vars["ratelimit"][z["like"]]["events"] for _, z in shapes if key[0] in z["methods"] and key[1] in z["paths"])
    return [{"what": f"{route['tenant']} {route['name']}: {m} {p} is rate limited", "method": m,
             "url": f"https://{route['hostname']}{p}", "repeat": events + 1, "any": 429}
            for (m, p), events in sorted(limits.items())]


def plan(vars, model, ip):
    checks = []
    for site in _render(vars["edge_sites"], vars):
        if site.get("zone") == "public":
            checks += _site_checks(site, vars)
    for p in model["probes"]:
        if p["group"] == "public" and p["kind"] == "http":
            checks.append({"what": f"probe {p['name']}", "method": p["method"], "url": p["url"], "status": [p["status"]]})
    for r in model["routes"]:
        if r["zone"] == "public":
            checks += _limit_checks(r, vars)
    checks.append({"what": "an unknown public name answers 404 or nothing", "method": "GET",
                   "url": f"https://{UNKNOWN_LABEL}.{vars['public_zone']}/", "resolve": ip, "status": [404, NO_ANSWER]})
    return checks


def fetch(method, url, resolve=None):
    """The status code, or NO_ANSWER; TLS is verified against the runner's trust store under the URL's name."""
    u, ctx = urllib.parse.urlsplit(url), ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=TIMEOUT, context=ctx)
    body = b"{}" if method == "POST" else None
    try:
        if resolve:
            conn.sock = ctx.wrap_socket(socket.create_connection((resolve, u.port or 443), timeout=TIMEOUT), server_hostname=u.hostname)
        conn.request(method, u.path or "/", body=body, headers={"content-type": "application/json"} if body else {})
        return conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return NO_ANSWER
    finally:
        conn.close()


def judge(check, codes):
    if "any" in check:
        return check["any"] in codes
    if "not" in check:
        return codes[-1] not in check["not"]
    return codes[-1] in check["status"]


def run(checks, get=fetch):
    failed = 0
    for c in checks:
        codes = [get(c["method"], c["url"], c.get("resolve")) for _ in range(c.get("repeat", 1))]
        passed = judge(c, codes)
        failed += not passed
        print(f"{'PASS' if passed else 'FAIL'}: {c['what']}: {c['method']} {c['url']} -> {' '.join(map(str, codes))}")
    return failed


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--ip", required=True, help="the edge's public IPv4, for the unknown-name check")
    a.add_argument("--plan", action="store_true", help="print the checks as JSON and send nothing")
    args = a.parse_args(argv)
    vars = tenant_model.load_vars(*instance.edge_vars_files())
    checks = plan(vars, tenant_model.build(vars, instance.instance_dir()), args.ip)
    if args.plan:
        print(json.dumps(checks, indent=1))
        return 0
    failed = run(checks)
    print(f"{len(checks) - failed} of {len(checks)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Checks the *.public / *.private zone names, their first tenants, and the tailnet-side wiring of the private zone."""
import re
import unittest
from pathlib import Path

import jinja2
import yaml

import instance
import tenant_test_vars
from child_env import isolate

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

ROOT = Path(__file__).resolve().parent.parent


def load_vars():
    raw = {}
    for f in instance.edge_vars_files():
        raw.update(yaml.safe_load(f.read_text()) or {})
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    resolved = dict(raw)
    for _ in range(10):  # values reference each other ("xstockstrat.{{ domain }}")
        nxt = {k: env.from_string(v).render(**resolved) if isinstance(v, str) else v for k, v in resolved.items()}
        if nxt == resolved:
            break
        resolved = nxt
    return resolved


V = tenant_test_vars.with_model(load_vars())


def render(path, vars=None):
    return jinja2.Environment(undefined=jinja2.StrictUndefined).from_string((ROOT / path).read_text()).render(
        **(V if vars is None else vars), ansible_managed="test")


def resolved_sites():
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    return [{k: env.from_string(v).render(**V) if isinstance(v, str) else v for k, v in s.items()} for s in V["edge_sites"]]


class PortalZones(unittest.TestCase):
    def test_zone_and_tenant_names(self):
        d = V["domain"]
        self.assertEqual((V["public_zone"], V["private_zone"]), (f"public.{d}", f"private.{d}"))
        routes = {t: [r["hostname"] for r in V["edge_tenant_model"]["routes"] if r["tenant"] == t] for t in ("ok", "ok-mcp", "ok-files")}
        self.assertEqual(routes, {"ok": [f"ok.public.{d}"], "ok-mcp": [f"ok-mcp.public.{d}", f"hooks.private.{d}"],
                                  "ok-files": [f"files.private.{d}"]})
        self.assertEqual(V["lldap_ui_private_hostname"], f"lldap.private.{d}")
        self.assertEqual(V["authelia_public_hostname"], f"auth.public.{d}")
        self.assertEqual(V["status_private_hostname"], f"status.private.{d}")
        self.assertEqual(V["ntfy_private_hostname"], f"ntfy.private.{d}")
        self.assertEqual(V["public_app_hostname"], f"app.public.{d}")

    @tenant_test_vars.home_only
    def test_staging_lives_under_the_public_zone_with_one_view_for_everyone(self):
        sites = {s["name"]: s for s in resolved_sites()}
        app = sites["app-staging-portal"]
        self.assertEqual(V["staging_public_hostname"], f"app-staging.public.{V['domain']}")
        self.assertEqual((app["kind"], app["zone"], app["hostname"]), ("app", "public", V["staging_public_hostname"]))
        self.assertIs(app["ui_public"], True)
        # No exemption for the staging VM and no tailnet bypass: the template drops the bypass for every zone entry.
        self.assertNotIn("isolate_staging_vm", app)
        self.assertEqual([s["name"] for s in V["edge_sites"] if s.get("zone")], ["app-portal", "app-staging-portal"])

    @tenant_test_vars.home_only
    def test_production_mimics_staging_under_the_public_zone(self):
        sites = {s["name"]: s for s in resolved_sites()}
        prod, staging = sites["app-portal"], sites["app-staging-portal"]
        self.assertEqual((prod["hostname"], prod["upstream"]), (V["public_app_hostname"], V["app_tailnet_host"]))
        self.assertEqual({k: prod[k] for k in prod if k not in ("name", "hostname", "upstream")},
                         {k: staging[k] for k in staging if k not in ("name", "hostname", "upstream")})

    def test_no_app_site_has_a_tailnet_bypass(self):
        template = (ROOT / "roles/stack/templates/Caddyfile.j2").read_text()
        self.assertEqual([s["name"] for s in V["edge_sites"] if s["kind"] == "app" and "zone" not in s], [])
        self.assertNotIn("@tailnet remote_ip", template)
        self.assertNotIn("isolate_staging_vm", template)

    def test_a_tenant_mcp_route_is_served_only_under_the_public_zone(self):
        self.assertFalse([s for s in resolved_sites() if s["name"].startswith("ok-mcp")])
        mcp = next(r for r in V["edge_tenant_model"]["routes"] if r["tenant"] == "ok-mcp" and r["name"] == "mcp")
        self.assertEqual((mcp["kind"], mcp["zone"], mcp["hostname"], mcp["path"]), ("mcp", "public", f"ok-mcp.{V['public_zone']}", "/mcp"))

    def test_every_public_site_is_served_under_the_public_wildcard(self):
        self.assertEqual([s["name"] for s in V["edge_sites"] if s.get("zone") != "public"], [])
        template = (ROOT / "roles/stack/templates/Caddyfile.j2").read_text()
        self.assertNotIn("site.zone is not defined", template)

    @tenant_test_vars.home_only
    def test_app_sites_are_apps_and_nothing_redirects(self):
        self.assertEqual({s["kind"] for s in V["edge_sites"]}, {"app"})
        self.assertNotIn("redirect", (ROOT / "roles/stack/templates/Caddyfile.j2").read_text().replace("Referer and redirects", ""))

    def test_public_zone_names_get_no_split_horizon_record(self):
        names = re.search(r"_names: >-\n(.*?)\n    _records", (ROOT / "roles/tailscale/tasks/main.yml").read_text(), re.S).group(1)
        self.assertNotIn("edge_sites", names)
        self.assertNotIn("authelia_public_hostname", names)
        self.assertNotIn("monitor_public_hostname", names)

    def test_existing_names_are_unchanged(self):
        d = V["domain"]
        self.assertEqual(V["headscale_hostname"], f"hs.{d}")

    def test_headscale_routes_the_private_zone_and_nothing_else(self):
        dns = yaml.safe_load(render("roles/stack/templates/headscale-config.yaml.j2"))["dns"]
        self.assertEqual(dns["nameservers"]["split"], {V["private_zone"]: ["1.1.1.1"]})
        self.assertEqual(dns["nameservers"]["global"], [])
        self.assertIs(dns["override_local_dns"], False)

    def test_the_embedded_derp_region_takes_the_instance_name(self):
        for name in (V["edge_derp_region_name"], "Other (embedded)"):
            derp = yaml.safe_load(render("roles/stack/templates/headscale-config.yaml.j2", {**V, "edge_derp_region_name": name}))["derp"]
            self.assertEqual(derp["server"]["region_name"], name)

    def test_nothing_listens_on_a_second_port(self):
        self.assertNotIn("staging_edge_port", V)
        self.assertNotIn("staging_edge_port", (ROOT / "roles/stack/templates/Caddyfile.j2").read_text())
        self.assertNotIn("8443", instance.policy_file().read_text())

    def test_ntfy_names_itself_by_its_private_name(self):
        # iOS wake-ups hash base-url + topic, so an iOS subscriber must use exactly this name.
        secrets = {k: "x" for k in ("ntfy_admin_password_bcrypt", "ntfy_alerts_password_bcrypt", "ntfy_alerts_token")}
        text = jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(
            (ROOT / "roles/stack/templates/ntfy-server.yml.j2").read_text()).render(**V, edge_secrets=secrets, ansible_managed="test")
        self.assertEqual(yaml.safe_load(text)["base-url"], f"https://{V['ntfy_private_hostname']}")

    def test_private_name_gets_a_record_and_a_certificate_probe(self):
        names = re.search(r"_names: >-\n(.*?)\n    _records", (ROOT / "roles/tailscale/tasks/main.yml").read_text(), re.S).group(1)
        self.assertIn("lldap_ui_private_hostname", names)
        self.assertIn("status_private_hostname", names)
        self.assertIn("ntfy_private_hostname", names)
        self.assertIn("monitor_private_hostname", names)
        self.assertIn("edge_tenant_model.private_names", names)
        self.assertEqual(sorted(V["edge_tenant_model"]["private_names"]), [f"files.{V['private_zone']}", f"hooks.{V['private_zone']}"])
        self.assertNotIn(f"ok.{V['public_zone']}", V["edge_tenant_model"]["private_names"])  # *.public: no record
        check = re.search(r"_cert_check: >-\n(.*?)\n  block:", (ROOT / "roles/stack/tasks/main.yml").read_text(), re.S).group(1)
        self.assertIn("status_private_hostname", check)  # one SNI under the *.private wildcard


def site_block(text, header):
    """The lines of the site block that starts with `header {`."""
    lines = text.splitlines()
    start = lines.index(header + " {")
    end = lines.index("}", start)
    return lines[start + 1:end]


def handle(block, host):
    """(position of the host matcher, the stripped non-comment lines of its handle) in a site block."""
    at = next(i for i, ln in enumerate(block) if re.fullmatch(rf"\t@\S+ host {re.escape(host)}", ln))
    name = block[at].split()[0]
    first = block.index(f"\thandle {name} {{", at)
    last = block.index("\t}", first)
    return at, [ln.strip() for ln in block[first + 1:last] if ln.strip() and not ln.strip().startswith("#")]


class TenantRoutes(unittest.TestCase):
    """Routes from the tenant model: the example instance's fixture tenants."""

    @classmethod
    def setUpClass(cls):
        text = render("roles/stack/templates/Caddyfile.j2", {**V, "edge_sites": resolved_sites()})
        cls.public = site_block(text, f"*.{V['public_zone']}")
        cls.private = site_block(text, f"*.{V['private_zone']}")

    def test_fixture_route_renders_a_handle(self):
        pz, vz = V["public_zone"], V["private_zone"]
        strip_cookie = 'header_up Cookie "^(\\s*authelia_session=[^;]*(;\\s*|$))+|;\\s*authelia_session=[^;]*" ""'
        def zone(name, window, events, match=()):
            return [f"zone {name} {{", *match, "key {remote_host}", f"window {window}", f"events {events}", "ipv6_prefix 64", "}"]
        login = ("match {", "method POST", "path /login /account", "}")
        _, ui = handle(self.public, f"ok.{pz}")
        self.assertEqual(ui, ["import deny_staging_vm", "rate_limit {", *zone("ok_general", "1m", 3000),
                              *zone("ok_login", "1m", 5, login), *zone("ok_login_hourly", "1h", 30, login), "}",
                              "reverse_proxy 127.0.0.1:9312 {", strip_cookie, "}"])
        _, mcp = handle(self.public, f"ok-mcp.{pz}")
        self.assertEqual(mcp, ["import deny_staging_vm", "@mcp path /mcp /.well-known/oauth-protected-resource/mcp", "handle @mcp {",
                               "rate_limit {", *zone("ok-mcp_mcp", "1m", 120), "}", "request_body {", "max_size 1MB", "}",
                               "reverse_proxy 127.0.0.1:9300 {", strip_cookie, "flush_interval -1", "}", "}",
                               "handle {", 'respond "Not Found" 404', "}"])
        deny = self.private.index("\timport deny_staging_vm")
        at, hooks = handle(self.private, f"hooks.{vz}")
        self.assertLess(at, deny)  # staging_vm: allow
        self.assertEqual(hooks, ["request_body {", "max_size 262144", "}", "reverse_proxy 127.0.0.1:9301"])
        at, files = handle(self.private, f"files.{vz}")
        self.assertGreater(at, deny)
        self.assertEqual(files, ["request_body {", "max_size 262144", "}", "reverse_proxy 127.0.0.1:9302"])
        for lines in (ui, mcp, hooks, files):  # EDGE-02
            self.assertFalse([ln for ln in lines if "trusted_proxies" in ln or "X-Forwarded" in ln])
        sites = sum(1 for s in V["edge_sites"] if s.get("zone") == "public")
        tenants = sum(1 for r in V["edge_tenant_model"]["routes"] if r["zone"] == "public")
        self.assertEqual(sum(1 for ln in self.public if " host " in ln), sites + tenants + 2)  # + the portal and the monitor

    def test_an_mcp_metadata_path_is_derived_from_its_route_path(self):  # RFC 9728
        route = next(r for r in V["edge_tenant_model"]["routes"] if r["tenant"] == "ok-mcp" and r["name"] == "mcp")
        self.assertEqual(route["path"], "/mcp")
        lines = handle(self.public, f"ok-mcp.{V['public_zone']}")[1]
        self.assertEqual([ln for ln in lines if "oauth-protected-resource" in ln],
                         ["@mcp path /mcp /.well-known/oauth-protected-resource/mcp"])

    def test_two_public_routes_of_one_tenant_get_their_own_general_zone(self):  # EDGE-12
        def api(m):
            m["routes"]["api"] = {"service": "api", "port": 9210}

        def registry(r):
            r["edge_tenants"][0]["routes"]["api"] = {"zone": "public", "label": "ok-api", "host_port": 9313}
        fv = tenant_test_vars.with_edited_fixtures(load_vars(), {"ok": api}, registry)
        block = site_block(render("roles/stack/templates/Caddyfile.j2", {**fv, "edge_sites": resolved_sites()}), f"*.{fv['public_zone']}")
        zones = {h: [ln.split()[1] for ln in handle(block, f"{h}.{fv['public_zone']}")[1] if ln.startswith("zone ")] for h in ("ok", "ok-api")}
        self.assertEqual(zones, {"ok": ["ok_ui_general", "ok_login", "ok_login_hourly"], "ok-api": ["ok_api_general"]})

    def test_public_tenant_names_get_a_certificate_check(self):
        tasks = yaml.safe_load((ROOT / "roles/stack/tasks/main.yml").read_text())
        check = next(t for t in tasks if "_cert_check" in (t.get("vars") or {}))["vars"]["_cert_check"]
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        names = env.from_string(check).render(**V, playbook_dir="/p").split()[1:]
        self.assertEqual(names[-3:], [V["status_private_hostname"], f"ok.{V['public_zone']}", f"ok-mcp.{V['public_zone']}"])

    def test_fixture_private_names_get_a_record(self):
        names = re.search(r"_names: >-\n(.*?)\n    _records", (ROOT / "roles/tailscale/tasks/main.yml").read_text(), re.S).group(1)
        expr = names.strip().removeprefix("{{").removesuffix("}}")
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        names = env.compile_expression(expr)(**V)
        self.assertEqual(names[-2:], [f"hooks.{V['private_zone']}", f"files.{V['private_zone']}"])


# Service names under the machine zone. Empty since the *.ts services were retired; it must stay empty.
LEGACY_TS_SERVICES = set()


def under(value, zone):
    return isinstance(value, str) and value.endswith("." + zone)


class ZoneRules(unittest.TestCase):
    """*.ts holds machines; *.private tailnet-only and *.public internet services, served by the edge wherever they run."""

    def test_only_machines_and_the_legacy_services_live_under_the_machine_zone(self):
        services = {k for k, v in V.items() if under(v, V["magicdns_base_domain"]) and not k.endswith("_tailnet_host")}
        self.assertEqual(services, LEGACY_TS_SERVICES)

    def test_caddy_serves_nothing_under_the_machine_zone(self):
        self.assertNotIn("magicdns_base_domain", (ROOT / "roles/stack/templates/Caddyfile.j2").read_text())
        names = re.search(r"_names: >-\n(.*?)\n    _records", (ROOT / "roles/tailscale/tasks/main.yml").read_text(), re.S).group(1)
        self.assertEqual(sorted(re.findall(r"[a-z_]+_hostname", names)), sorted(k for k, v in V.items() if under(v, V["private_zone"])))

    def test_no_machine_lives_under_a_portal_zone(self):
        machines = {k: v for k, v in V.items() if k.endswith("_tailnet_host")}
        self.assertTrue(machines or not tenant_test_vars.HOME)  # the trimmed example names no home machine
        for name, value in machines.items():
            self.assertTrue(under(value, V["magicdns_base_domain"]), name)
        hosts = instance.inventory_file().read_text()
        for zone in ("public_zone", "private_zone"):
            self.assertNotIn(zone, hosts)

    def test_the_three_zones_are_distinct_and_headscale_names_only_machines(self):
        zones = [V["magicdns_base_domain"], V["public_zone"], V["private_zone"]]
        for a in zones:
            for b in zones:
                if a is not b:
                    self.assertFalse(a == b or a.endswith("." + b), (a, b))
        dns = yaml.safe_load(render("roles/stack/templates/headscale-config.yaml.j2"))["dns"]
        self.assertEqual(dns["base_domain"], V["magicdns_base_domain"])


if __name__ == "__main__":
    unittest.main()

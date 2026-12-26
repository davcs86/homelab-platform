#!/usr/bin/env python3
"""Renders roles/stack/templates/gatus-config.yaml.j2 with the instance's group_vars and checks the endpoint set, URLs and alerts."""
import json
import subprocess
import sys
import unittest
from urllib.parse import urlsplit
from pathlib import Path

import jinja2
import yaml

import instance
import tenant_test_vars
from child_env import child_env, isolate

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

ROOT = Path(__file__).resolve().parent.parent


def load_vars():
    raw = {}
    for f in instance.edge_vars_files():
        raw.update(yaml.safe_load(f.read_text()) or {})
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)

    def walk(v, ctx):
        if isinstance(v, str):
            return env.from_string(v).render(**ctx)
        if isinstance(v, list):
            return [walk(x, ctx) for x in v]
        return {k: walk(x, ctx) for k, x in v.items()} if isinstance(v, dict) else v

    resolved = dict(raw)
    for _ in range(10):  # values reference each other ("xstockstrat.{{ domain }}")
        nxt = {k: walk(v, resolved) if k == "edge_monitors" or isinstance(v, str) else v for k, v in resolved.items()}
        if nxt == resolved:
            break
        resolved = nxt
    return resolved


def render(vars):
    return jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(
        (ROOT / "roles/stack/templates/gatus-config.yaml.j2").read_text()).render(**vars, ansible_managed="test")


V = tenant_test_vars.with_model(load_vars())
TEXT = render(V)
CONFIG = yaml.safe_load(TEXT)
ENDPOINTS = {e["name"]: e for e in CONFIG["endpoints"]}
EXTERNAL = {e["name"]: e for e in CONFIG["external-endpoints"]}
ON = yaml.safe_load(render({**V, "pgbackrest_repo_enabled": True}))
OFF = yaml.safe_load(render({**V, "pgbackrest_repo_enabled": False}))
NO_MONITORS = yaml.safe_load(render({**V, "edge_monitors": []}))


class Gatus(unittest.TestCase):
    @unittest.skipIf(tenant_test_vars.HOME, "the trimmed example only: the home variant probes its peers")
    def test_no_endpoint_targets_a_home_peer(self):
        links = {link["address"] for link in V["edge_tenant_model"]["links"]}
        hosts = {urlsplit(e["url"]).hostname for e in OFF["endpoints"]}
        stray = {h for h in hosts if h not in links and not h.endswith((f".{V['domain']}", V["headscale_hostname"]))}
        self.assertEqual(stray, set())
        self.assertFalse([h for h in hosts if h.endswith("." + V["magicdns_base_domain"])])
        self.assertEqual({e["group"] for e in OFF["external-endpoints"]}, {"edge"})
        self.assertEqual({e["name"] for e in OFF["external-endpoints"]}, {"nightly-backup"})

    def test_each_tenant_probe_renders_in_full(self):
        pz, vz, smtp = V["public_zone"], V["private_zone"], V["edge_tenant_model"]["links"][0]["address"]
        public = {"group": "public", "interval": "1m", "client": {"dns-resolver": "tcp://1.1.1.1:53", "timeout": "10s"},
                  "alerts": [{"type": "ntfy"}]}
        private = {"group": "edge", "interval": "1m", "conditions": ["[STATUS] == 200"], "alerts": [{"type": "ntfy"}],
                   "client": {"dns-resolver": "udp://100.100.100.100:53", "timeout": "10s", "ignore-redirect": True}}
        want = {
            "ok-ui-public": {**public, "url": f"https://ok.{pz}/healthz", "conditions": ["[STATUS] == 200", "[CERTIFICATE_EXPIRATION] > 336h"]},
            "ok-api-public": {**public, "url": f"https://ok.{pz}/healthz/api", "conditions": ["[STATUS] == 200"]},
            "ok-mcp-portal-requires-auth": {**public, "url": f"https://ok-mcp.{pz}/mcp", "method": "POST", "interval": "2m",
                                            "conditions": ["[STATUS] == 401"]},
            "ok-mcp-ingest-private": {**private, "url": f"https://hooks.{vz}/healthz"},
            "ok-files-backlog": {**private, "url": f"https://files.{vz}/healthz/backlog"},
            "ok-files-api-private": {**private, "url": f"https://files.{vz}/healthz"},
            # private CA: Gatus skips verification but still reads the expiry, which a silent notifier would otherwise hide
            "ok-files-smtp": {"group": "edge", "url": f"starttls://{smtp}:9203", "interval": "1m",
                              "client": {"insecure": True, "timeout": "10s"},
                              "conditions": ["[CONNECTED] == true", "[CERTIFICATE_EXPIRATION] > 720h"], "alerts": [{"type": "ntfy"}]},
        }
        self.assertEqual({p["name"] for p in V["edge_tenant_model"]["probes"]}, set(want))
        for name, endpoint in want.items():
            with self.subTest(name):
                self.assertEqual(ENDPOINTS[name], {"name": name, **endpoint})

    @tenant_test_vars.home_only
    def test_no_monitors_renders_no_app_or_home_probe(self):
        moved = {m["name"] for m in V["edge_monitors"] if m.get("kind", "probe") == "probe"}
        self.assertEqual(len(moved), 11)
        names = {e["name"] for e in NO_MONITORS["endpoints"]}
        self.assertEqual(names & moved, set())
        self.assertLessEqual({"headscale", "authelia-public", "lldap-private", "public-default-404"}, names)
        self.assertEqual({e["name"] for e in CONFIG["endpoints"]}, names | moved)

    @tenant_test_vars.home_only
    def test_a_home_heartbeat_renders_from_its_entry_and_none_without_one(self):
        self.assertEqual({m["name"] for m in V["edge_monitors"] if m.get("kind") == "heartbeat"}, {"proxmox-heartbeat", "db-heartbeat"})
        self.assertEqual(EXTERNAL["proxmox-heartbeat"]["token"], "${HEARTBEAT_PVE_TOKEN}")
        self.assertEqual(EXTERNAL["db-heartbeat"]["token"], "${HEARTBEAT_DB_TOKEN}")
        self.assertEqual(EXTERNAL["proxmox-heartbeat"]["heartbeat"], {"interval": V["heartbeat_pve_interval"]})
        self.assertEqual({e["name"] for e in NO_MONITORS["external-endpoints"]},
                         {"nightly-backup"} | ({"pgbackrest-backup"} if V["pgbackrest_repo_enabled"] else set()))

    def test_a_tenant_probe_is_expanded_in_full_with_no_anchor_across_the_loop(self):
        empty = render({**V, "edge_tenant_model": {**V["edge_tenant_model"], "probes": []}})
        self.assertEqual(TEXT.count("<<:"), empty.count("<<:"))

    def test_keys_are_unique_across_polled_and_pushed_endpoints(self):
        keys = [f"{e['group']}_{e['name']}" for e in CONFIG["endpoints"] + CONFIG["external-endpoints"]]
        self.assertEqual(len(keys), len(set(keys)), keys)

    @tenant_test_vars.home_only
    def test_app_probes_follow_the_workload_tags_and_no_app_names_remain(self):
        for name in ("xstockstrat-ui-vm", "xstockstrat-agent-vm", "xstockstrat-staging-ui-vm", "xstockstrat-staging-agent-vm"):
            self.assertIn(name, ENDPOINTS)
            self.assertEqual(ENDPOINTS[name]["group"], "machines")
        self.assertFalse([n for n in {*ENDPOINTS, *EXTERNAL} if n.startswith("app-")])

    @tenant_test_vars.home_only
    def test_prod_and_staging_probe_their_own_node_on_the_same_ports(self):
        d = V["magicdns_base_domain"]
        self.assertEqual(ENDPOINTS["xstockstrat-ui-vm"]["url"], f"http://app.{d}:3000/trader/api/health")
        self.assertEqual(ENDPOINTS["xstockstrat-staging-ui-vm"]["url"], f"http://app-staging.{d}:3000/trader/api/health")
        self.assertTrue(ENDPOINTS["xstockstrat-agent-vm"]["url"].startswith(f"http://app.{d}:9000/"))
        self.assertTrue(ENDPOINTS["xstockstrat-staging-agent-vm"]["url"].startswith(f"http://app-staging.{d}:9000/"))

    @tenant_test_vars.home_only
    def test_staging_is_probed_over_the_tailnet_resolver_like_prod(self):
        for name in ("xstockstrat-ui-vm", "xstockstrat-staging-ui-vm", "xstockstrat-agent-vm", "xstockstrat-staging-agent-vm"):
            self.assertEqual(ENDPOINTS[name]["client"]["dns-resolver"], "udp://100.100.100.100:53", name)

    @tenant_test_vars.home_only
    def test_ui_probes_require_the_health_json_and_never_follow_a_login_redirect(self):
        for name in ("xstockstrat-ui-vm", "xstockstrat-staging-ui-vm"):
            self.assertIs(ENDPOINTS[name]["client"].get("ignore-redirect"), True, name)
            self.assertIn("[STATUS] == 200", ENDPOINTS[name]["conditions"], name)
            self.assertIn("[BODY].status == ok", ENDPOINTS[name]["conditions"], name)

    @tenant_test_vars.home_only
    def test_agent_probes_pin_each_environments_public_resource_url(self):
        self.assertIn(f"[BODY].resource == https://{V['public_app_hostname']}/agent",
                      ENDPOINTS["xstockstrat-agent-vm"]["conditions"])
        self.assertIn(f"[BODY].resource == https://{V['staging_public_hostname']}/agent",
                      ENDPOINTS["xstockstrat-staging-agent-vm"]["conditions"])

    @tenant_test_vars.home_only
    def test_staging_public_route_is_probed_from_the_internet_resolver(self):
        base = f"https://{V['staging_public_hostname']}"
        for name in ("staging-mcp-oauth-metadata", "staging-mcp-requires-auth"):
            self.assertEqual(ENDPOINTS[name]["group"], "public", name)
            self.assertEqual(ENDPOINTS[name]["client"]["dns-resolver"], "tcp://1.1.1.1:53", name)
            self.assertTrue(ENDPOINTS[name]["url"].startswith(base + "/"), name)
        self.assertIn(f"[BODY].resource == {base}/agent", ENDPOINTS["staging-mcp-oauth-metadata"]["conditions"])
        self.assertIn("[STATUS] == 401", ENDPOINTS["staging-mcp-requires-auth"]["conditions"])

    @tenant_test_vars.home_only
    def test_each_app_ui_is_probed_publicly_for_its_health_body(self):
        for name, host in (("xstockstrat-ui-public", V["public_app_hostname"]),
                           ("xstockstrat-staging-ui-public", V["staging_public_hostname"])):
            e = ENDPOINTS[name]
            self.assertEqual(e["group"], "public", name)
            self.assertEqual(e["url"], f"https://{host}/trader/api/health", name)
            self.assertEqual(e["client"]["dns-resolver"], "tcp://1.1.1.1:53", name)
            self.assertNotIn("ignore-redirect", e["client"], name)
            self.assertEqual(e["conditions"], ["[STATUS] == 200", "[BODY].status == ok", "[CERTIFICATE_EXPIRATION] > 336h"], name)

    def test_each_wildcard_certificate_has_an_expiry_check(self):
        for zone in (V["public_zone"], V["private_zone"]):
            probed = [n for n, e in ENDPOINTS.items() if e["url"].startswith("https://") and e["url"].split("/")[2].split(":")[0].endswith("." + zone)
                      and "[CERTIFICATE_EXPIRATION] > 336h" in e["conditions"]]
            self.assertTrue(probed, zone)

    # Probes aimed at a *.ts service name. Empty since the *.ts services were retired; it must stay empty.
    LEGACY_TS_PROBES = set()

    def test_no_probe_targets_a_ts_service_name_except_the_listed_ones(self):
        machines = {v for k, v in V.items() if k.endswith("_tailnet_host")}
        on_ts = set()
        for name, e in ENDPOINTS.items():
            host = e["url"].split("//", 1)[1].split("/")[0].split(":")[0]
            if host.endswith("." + V["magicdns_base_domain"]) and host not in machines:
                on_ts.add(name)
        self.assertEqual(on_ts, self.LEGACY_TS_PROBES)

    @tenant_test_vars.home_only
    def test_probes_aimed_at_a_machine_are_marked_by_group_and_suffix(self):
        machines = {v for k, v in V.items() if k.endswith("_tailnet_host")}
        direct = {n for n, e in ENDPOINTS.items() if e["url"].split("//", 1)[1].split("/")[0].split(":")[0] in machines}
        self.assertEqual(direct, {"xstockstrat-ui-vm", "xstockstrat-agent-vm", "xstockstrat-staging-ui-vm",
                                  "xstockstrat-staging-agent-vm", "proxmox-host"})
        self.assertEqual({n for n, e in ENDPOINTS.items() if e["group"] == "machines"}, direct)
        for name in direct:
            self.assertTrue(name.endswith(("-vm", "-host")), name)
        self.assertEqual({e["group"] for e in CONFIG["external-endpoints"]}, {"home", "edge"})

    def test_the_lldap_name_is_probed_over_the_tailnet(self):
        e = ENDPOINTS["lldap-private"]
        self.assertEqual((e["group"], e["url"], e["interval"]), ("edge", f"https://{V['lldap_ui_private_hostname']}/health", "1m"))
        self.assertEqual(e["conditions"], ["[STATUS] == 200", "[CERTIFICATE_EXPIRATION] > 336h"])
        self.assertEqual(e["client"]["dns-resolver"], "udp://100.100.100.100:53")
        self.assertEqual(e["alerts"], [{"type": "ntfy"}])

    def test_each_public_name_and_headscale_resolve_to_the_edge_itself(self):
        compose = yaml.safe_load(jinja2.Environment(undefined=jinja2.ChainableUndefined, trim_blocks=True).from_string(
            (ROOT / "roles/stack/templates/compose.yml.j2").read_text()).render(**V))
        gatus = compose["services"]["gatus"]
        self.assertEqual(gatus["network_mode"], "host")
        want = {urlsplit(e["url"]).hostname for n, e in ENDPOINTS.items() if e["group"] == "public" or n == "headscale"}
        self.assertEqual(sorted(gatus["extra_hosts"]), sorted(f"{h}:127.0.0.1" for h in want))

    def test_the_monitor_names_are_probed(self):
        pub, priv = ENDPOINTS["monitor-public"], ENDPOINTS["monitor-private"]
        self.assertEqual((pub["group"], pub["url"], pub["client"]["dns-resolver"]), ("public", f"https://{V['monitor_public_hostname']}/", "tcp://1.1.1.1:53"))
        self.assertEqual(pub["conditions"], ["[STATUS] == 200", "[CERTIFICATE_EXPIRATION] > 336h"])
        # A GET without an upgrade reaches the hub's WebSocket handler, which answers 400 (measured on the pinned image).
        self.assertEqual((priv["group"], priv["url"], priv["client"]["dns-resolver"]),
                         ("edge", f"https://{V['monitor_private_hostname']}/api/beszel/agent-connect", "udp://100.100.100.100:53"))
        self.assertEqual(priv["conditions"], ["[STATUS] == 400", "[CERTIFICATE_EXPIRATION] > 336h"])
        for e in (pub, priv):
            self.assertEqual(e["alerts"], [{"type": "ntfy"}])

    def test_no_probe_targets_healthz_reminders(self):
        # /healthz/reminders does not exist until the reminder worker ships.
        self.assertEqual([n for n, e in ENDPOINTS.items() if "/healthz/reminders" in e["url"]], [])

    def test_alerts_link_to_the_status_page_under_the_private_zone(self):
        self.assertEqual(CONFIG["alerting"]["ntfy"]["click"], f"https://{V['status_private_hostname']}")

    def test_the_portal_is_probed_from_the_internet_resolver(self):
        e = ENDPOINTS["authelia-public"]
        self.assertEqual((e["group"], e["url"], e["interval"]), ("public", f"https://{V['authelia_public_hostname']}/api/health", "2m"))
        self.assertEqual(e["conditions"], ["[STATUS] == 200"])
        self.assertEqual(e["client"]["dns-resolver"], "tcp://1.1.1.1:53")

    def test_the_discovery_probe_pins_the_exact_issuer(self):
        auth = f"https://{V['authelia_public_hostname']}"
        e = ENDPOINTS["authelia-discovery"]
        self.assertEqual((e["group"], e["url"]), ("public", f"{auth}/.well-known/openid-configuration"))
        self.assertEqual(e["client"]["dns-resolver"], "tcp://1.1.1.1:53")
        self.assertIn(f"[BODY].issuer == {auth}", e["conditions"])
        self.assertFalse(auth.endswith("/"))
        self.assertIn(f"[BODY].jwks_uri == {auth}/jwks.json", e["conditions"])

    def test_the_jwks_probe_requires_a_key(self):
        e = ENDPOINTS["authelia-jwks"]
        self.assertEqual((e["group"], e["url"]), ("public", f"https://{V['authelia_public_hostname']}/jwks.json"))
        self.assertEqual(e["client"]["dns-resolver"], "tcp://1.1.1.1:53")
        self.assertIn("len([BODY].keys) > 0", e["conditions"])

    def test_an_unknown_public_zone_name_is_probed_for_404(self):
        e = ENDPOINTS["public-default-404"]
        self.assertEqual((e["group"], e["url"]), ("public", f"https://unknown.{V['public_zone']}/"))
        self.assertEqual(e["conditions"], ["[STATUS] == 404"])

    @tenant_test_vars.home_only
    def test_production_is_probed_on_its_public_zone_name(self):
        for name in ("xstockstrat-ui-public", "mcp-oauth-metadata", "mcp-requires-auth"):
            self.assertTrue(ENDPOINTS[name]["url"].startswith(f"https://{V['public_app_hostname']}/"), name)

    @tenant_test_vars.home_only
    def test_staging_is_probed_once_per_check_on_its_public_zone_name(self):
        for name in ("xstockstrat-staging-ui-public", "staging-mcp-oauth-metadata", "staging-mcp-requires-auth"):
            self.assertTrue(ENDPOINTS[name]["url"].startswith(f"https://{V['staging_public_hostname']}/"), name)

    def test_every_polled_endpoint_alerts_through_ntfy(self):
        for name, e in ENDPOINTS.items():
            self.assertEqual(e["alerts"], [{"type": "ntfy"}], name)

    @tenant_test_vars.home_only
    def test_probed_ports_are_ones_the_edge_may_reach_on_both_tags(self):
        policy = json.loads(subprocess.run([sys.executable, str(ROOT / "scripts/hujson2json.py"), str(instance.policy_file())],
                                           capture_output=True, text=True, check=True, env=child_env()).stdout)
        accepted = {a for t in policy["tests"] if t["src"] == "tag:edge" for a in t["accept"]}
        for tag in (f"tag:{V[h].split('.')[0]}" for h in ("app_tailnet_host", "staging_tailnet_host")):  # hostname = tag name
            for port in (V["app_ui_port"], V["app_agent_port"]):
                self.assertIn(f"{tag}:{port}", accepted)

    def test_the_pgbackrest_heartbeat_waits_longer_than_a_daily_backup(self):
        pgb = {e["name"]: e for e in ON["external-endpoints"]}["pgbackrest-backup"]
        self.assertEqual(pgb["group"], "edge")
        self.assertEqual(pgb["heartbeat"]["interval"], V["heartbeat_pgbackrest_interval"])
        self.assertGreater(int(V["heartbeat_pgbackrest_interval"].rstrip("h")), 24)
        self.assertEqual(pgb["token"], "${HEARTBEAT_PGBACKREST_TOKEN}")

    @tenant_test_vars.home_only
    def test_heartbeats_are_unchanged(self):
        self.assertEqual({e["name"] for e in ON["external-endpoints"]},
                         {"proxmox-heartbeat", "db-heartbeat", "nightly-backup", "pgbackrest-backup"})

    def test_the_pgbackrest_heartbeat_exists_only_with_the_repository(self):
        self.assertNotIn("pgbackrest-backup", {e["name"] for e in OFF["external-endpoints"]})
        self.assertIn("nightly-backup", {e["name"] for e in OFF["external-endpoints"]})  # the local backup still reports

    def test_the_switches_are_booleans(self):
        for name in ("backup_remote_enabled", "pgbackrest_repo_enabled"):
            self.assertIsInstance(V[name], bool, name)  # the templates test truthiness: a string "false" would count as on


if __name__ == "__main__":
    unittest.main()

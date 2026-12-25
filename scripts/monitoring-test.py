#!/usr/bin/env python3
"""Renders roles/monitoring's dead-man script and playbooks/diag-boot.yml's evidence script for the core project and
each tenant project, and runs the dead-man against a fake docker and curl; runs the stack role's key-expiry check against a
stub key list."""
import json
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import jinja2
import yaml

import instance
import tenant_model
import tenant_test_vars
from child_env import child_env, isolate, caller_path

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

ROOT = Path(__file__).resolve().parent.parent
TASKS = yaml.safe_load((ROOT / "roles/monitoring/tasks/main.yml").read_text())
DEADMAN = next(t for t in TASKS if t.get("name") == "Dead-man check script")["ansible.builtin.copy"]["content"]
BOOT = next((t for t in TASKS if t.get("name") == "Boot-time start script"), {"ansible.builtin.copy": {"content": ""}})["ansible.builtin.copy"]["content"]
UNITS = next((t for t in TASKS if t.get("name") == "Boot-time start unit"), {"loop": []})["loop"]
DIAG = next(p for p in yaml.safe_load((ROOT / "playbooks/diag-boot.yml").read_text()) if "hosts" in p)
DIAG_SCRIPT = next(t for t in DIAG["tasks"] if t.get("name") == "Collect evidence")["ansible.builtin.shell"]
V = tenant_test_vars.with_model(tenant_model.load_vars(*instance.edge_vars_files()))
FV = tenant_test_vars.with_model(tenant_model.load_vars(*instance.edge_vars_files()), tenant_test_vars.FIXTURE_REGISTRY)
EMPTY = {**V, "edge_tenants": [], "edge_links": [], "edge_tenant_model": tenant_model.build({**V, "edge_tenants": [], "edge_links": []}, instance.instance_dir())}
J = jinja2.Environment(undefined=jinja2.StrictUndefined, trim_blocks=True)  # as Ansible templates module arguments

FAKE_DOCKER = """#!/bin/bash
# compose -f F config --services | compose -f F ps --status running --services | ps -q --filter label=...project=P ...
key() { echo "$1" | tr '/.' '__'; }
if [ "$1" = compose ]; then
  if [ -e "$STATE/$(key "$3").fail" ]; then echo "Error: docker raw failure" >&2; exit 1; fi
  case "$4" in
    config) cat "$STATE/$(key "$3").expected";;
    ps) cat "$STATE/$(key "$3").running";;
    *) exit 1;;
  esac
elif [ "$1" = ps ]; then
  p="${4#label=com.docker.compose.project=}"
  if [ -e "$STATE/ps.fail.$p" ]; then echo "Error: docker raw failure" >&2; exit 1; fi
  cat "$STATE/unhealthy.$p" 2>/dev/null || true
else
  exit 1
fi
"""
FAKE_CURL = '#!/bin/bash\necho "$@" >> "$STATE/pings"\n'


def deadman(vars, edge_root):
    return J.from_string(DEADMAN).render(**{**vars, "edge_root": str(edge_root)})


def projects(vars):
    """(project, compose file) pairs in the order the dead-man checks them."""
    root = vars["edge_root"]
    return [("edge", f"{root}/compose.yml")] + [(t["name"], f"{root}/tenants/{t['name']}/compose.yml")
                                                for t in vars["edge_tenant_model"]["tenants"]]


def tenant_lines(text, name):
    return [ln for ln in text.splitlines() if f"/tenants/{name}/" in ln or f"project={name} " in ln or ln.startswith(f'echo "{name} ')]


class Rendered(unittest.TestCase):
    def test_each_real_tenant_project_is_checked(self):
        text = deadman(V, "/opt/edge")
        for t in V["edge_tenant_model"]["tenants"]:
            with self.subTest(t["name"]):
                self.assertIn(f"f=/opt/edge/tenants/{t['name']}/compose.yml", text)
                self.assertIn(f"--filter label=com.docker.compose.project={t['name']} --filter health=unhealthy", text)

    def test_an_empty_registry_renders_the_core_check_only(self):  # byte-identical to the script before tenants existed
        lines = deadman(EMPTY, "/opt/edge").splitlines()
        self.assertFalse([ln for ln in lines if "tenants/" in ln or "Tenant project" in ln or "{%" in ln], lines)
        at = next(i for i, ln in enumerate(lines) if ln.startswith('unhealthy="$(docker ps -q --filter label=com.docker.compose.project=edge'))
        self.assertEqual(lines[at + 1], 'if [ -n "$missing$unhealthy" ]; then')

    def test_a_fixture_registry_checks_each_tenant_project(self):
        text = deadman(FV, "/opt/edge")
        for name in ("ok", "ok-mcp", "ok-files"):
            with self.subTest(name):
                self.assertEqual(len(tenant_lines(text, name)), 2)  # its compose file and its unhealthy filter

    def test_the_scripts_pass_shellcheck(self):
        if not shutil.which("shellcheck"):
            self.skipTest("shellcheck not installed")
        with tempfile.TemporaryDirectory() as d:
            expiry = J.from_string((ROOT / "roles/stack/templates/headscale-key-expiry.sh.j2").read_text()).render(edge_root="/opt/edge")
            for name, text in (("deadman", deadman(FV, "/opt/edge")), ("diag", DiagBoot.render(FV)), ("expiry", expiry)):
                p = Path(d) / name
                p.write_text("#!/usr/bin/env bash\n" + text if name == "diag" else text)
                r = subprocess.run(["shellcheck", "-s", "bash", "-S", "warning", str(p)], capture_output=True, text=True, env=child_env())
                self.assertEqual(r.returncode, 0, name + "\n" + r.stdout + r.stderr)


class DiagBoot(unittest.TestCase):
    @staticmethod
    def render(vars):
        ctx = {**vars, **{k: J.from_string(v).render(**vars) for k, v in DIAG["vars"].items()}}
        return J.from_string(DIAG_SCRIPT).render(**ctx)

    def test_every_project_is_listed_and_its_containers_inspected(self):
        for vars, names in ((V, [t["name"] for t in V["edge_tenant_model"]["tenants"]]), (FV, ["ok", "ok-mcp", "ok-files"]), (EMPTY, [])):
            with self.subTest(names):
                text = self.render(vars)
                root = vars["edge_root"]
                inspect = "".join(f"; docker compose -f {root}/tenants/{n}/compose.yml ps -a -q" for n in names)
                self.assertIn(f"for c in $(docker compose -f {root}/compose.yml ps -a -q{inspect}); do", text)
                for n in names:
                    self.assertIn(f'echo "{n} expected: $(docker compose -f {root}/tenants/{n}/compose.yml config --services', text)
                    self.assertIn(f'echo "{n} running:  $(docker compose -f {root}/tenants/{n}/compose.yml ps --status running', text)
                if not names:
                    self.assertNotIn("tenants/", text)

    def test_its_tenant_names_are_the_models(self):  # diag-boot reads the registry: it never builds the model, never fails
        names = [e["name"] for e in FV["edge_tenants"]]
        self.assertEqual(names, ["ok", "ok-mcp", "ok-files"])
        self.assertEqual(names, [t["name"] for t in FV["edge_tenant_model"]["tenants"]])


class Behaviour(unittest.TestCase):
    """The rule stays the core's: any expected service not running, or any unhealthy container, withholds the ping."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.state, self.bin, self.edge = self.d / "state", self.d / "bin", self.d / "edge"
        for p in (self.state, self.bin, self.edge):
            p.mkdir()
        for name, text in (("docker", FAKE_DOCKER), ("curl", FAKE_CURL)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(stat.S_IRWXU)
        (self.state / "notify.env").write_text("HC_PING_URL=https://hc.example/ping\n")

    def run_deadman(self, vars, services, running=None, unhealthy=None, absent=(), failing=(), ps_failing=()):
        vars = {**vars, "edge_root": str(self.edge)}
        key = lambda f: f.replace("/", "_").replace(".", "_")  # noqa: E731
        shutil.rmtree(self.edge)
        for old in [*self.state.glob("unhealthy.*"), *self.state.glob("*.fail"), *self.state.glob("ps.fail.*")]:
            old.unlink()
        for project, f in projects(vars):
            if project in absent:
                continue
            Path(f).parent.mkdir(parents=True, exist_ok=True)
            Path(f).write_text("")
            (self.state / f"{key(f)}.expected").write_text("".join(s + "\n" for s in services[project]))
            (self.state / f"{key(f)}.running").write_text("".join(s + "\n" for s in (running or services)[project]))
            if project in failing:
                (self.state / f"{key(f)}.fail").write_text("")
            if project in ps_failing:
                (self.state / f"ps.fail.{project}").write_text("")
        for project, ids in (unhealthy or {}).items():
            (self.state / f"unhealthy.{project}").write_text("".join(i + "\n" for i in ids))
        script = self.d / "edge-deadman"
        script.write_text(deadman(vars, self.edge).replace(". /etc/edge-notify.env", f". {self.state}/notify.env"))
        (self.state / "pings").unlink(missing_ok=True)
        r = subprocess.run(["bash", str(script)], capture_output=True, text=True,
                           env=child_env({"PATH": f"{self.bin}:{caller_path()}", "STATE": str(self.state)}))
        return r.returncode, r.stderr.strip(), (self.state / "pings").exists()

    def test_core_only_behaves_as_before(self):
        core = {"edge": ["caddy", "headscale"]}
        self.assertEqual(self.run_deadman(EMPTY, core), (0, "", True))
        self.assertEqual(self.run_deadman(EMPTY, core, running={"edge": ["caddy"]}),
                         (1, "not running: headscale; unhealthy: none", False))
        self.assertEqual(self.run_deadman(EMPTY, core, unhealthy={"edge": ["abc123"]}), (1, "not running: none; unhealthy: abc123", False))

    def test_a_tenant_container_that_exited_or_is_unhealthy_withholds_the_ping(self):
        services = {"edge": ["caddy"], "ok": ["ok-api", "ok-ui"], "ok-mcp": ["ok-mcp-app"], "ok-files": ["ok-files-api"]}
        self.assertEqual(self.run_deadman(FV, services, running={**services, "ok": ["ok-ui"]}),
                         (1, "not running: ok-api; unhealthy: none", False))
        self.assertEqual(self.run_deadman(FV, services, unhealthy={"ok": ["def456"]}), (1, "not running: none; unhealthy: def456", False))
        self.assertEqual(self.run_deadman(FV, services, unhealthy={"other": ["0ff"]}), (0, "", True))  # not a project it checks

    def test_every_fixture_project_counts_and_a_missing_compose_file_withholds_the_ping(self):
        services = {"edge": ["caddy"], "ok": ["ok-api", "ok-ui"], "ok-mcp": ["ok-mcp-app"], "ok-files": ["ok-files-api"]}
        self.assertEqual(self.run_deadman(FV, services), (0, "", True))
        self.assertEqual(self.run_deadman(FV, services, running={**services, "ok-files": []}),
                         (1, "not running: ok-files-api; unhealthy: none", False))
        self.assertEqual(self.run_deadman(FV, services, absent=("ok-mcp",)),
                         (1, "not running: ok-mcp (no compose file); unhealthy: none", False))


    def test_a_tenant_whose_docker_calls_fail_is_reported_in_the_scripts_own_words(self):
        services = {"edge": ["caddy"], "ok": ["ok-api", "ok-ui"], "ok-mcp": ["ok-mcp-app"], "ok-files": ["ok-files-api"]}
        self.assertEqual(self.run_deadman(FV, services, failing=("ok-mcp",)),
                         (1, "not running: ok-mcp (docker compose failed); unhealthy: none", False))
        self.assertEqual(self.run_deadman(FV, services, ps_failing=("ok",)),
                         (1, "not running: ok (docker ps failed); unhealthy: none", False))


BOOT_DOCKER = """#!/bin/bash
# compose -f F config|ps|up, and inspect. A service is running if listed in F.running; up lists them all.
key() { echo "$1" | tr '/.' '__'; }
if [ "$1" = inspect ]; then shift 3; for id in "$@"; do echo "$id status=exited exit=255 error=stub"; done; exit 0; fi
[ "$1" = compose ] || exit 9
k="$STATE/$(key "$3")"; shift 3
case "$*" in
  "config --services") cat "$k.expected";;
  "ps --status running --services") cat "$k.running";;
  "ps -a -q "*) echo "id-$4";;
  "up -d --no-recreate --no-build --wait --wait-timeout 300")
    echo "$k" >> "$STATE/ups"
    if [ -e "$k.upfail" ]; then echo "up failed" >&2; exit 1; fi
    cp "$k.expected" "$k.running";;
  *) exit 9;;
esac
"""


class BootUp(unittest.TestCase):
    """After a boot, whatever Docker left down is recorded, started and reported."""

    SERVICES = {"edge": ["caddy", "headscale"], "ok": ["ok-api", "ok-ui"], "ok-mcp": ["ok-mcp-app"], "ok-files": ["ok-files-api"]}

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)

    def boot(self, running=None, upfail=(), absent=()):
        state, bin_, edge = self.d / "state", self.d / "bin", self.d / "edge"
        for p in (state, bin_, edge):
            shutil.rmtree(p, ignore_errors=True)
            p.mkdir()
        (bin_ / "docker").write_text(BOOT_DOCKER)
        (self.d / "notify").write_text('#!/bin/bash\nprintf "%s|%s\\n" "$1" "$2" >> "$STATE/sent"\n')
        for f in (bin_ / "docker", self.d / "notify"):
            f.chmod(stat.S_IRWXU)
        vars = {**FV, "edge_root": str(edge)}
        for project, f in projects(vars):
            if project in absent:
                continue
            Path(f).parent.mkdir(parents=True, exist_ok=True)
            Path(f).write_text("")
            k = state / f.replace("/", "_").replace(".", "_")
            Path(f"{k}.expected").write_text("".join(s + "\n" for s in self.SERVICES[project]))
            Path(f"{k}.running").write_text("".join(s + "\n" for s in (running or {}).get(project, self.SERVICES[project])))
            if project in upfail:
                Path(f"{k}.upfail").write_text("")
        script = self.d / "edge-boot-up"
        script.write_text(J.from_string(BOOT).render(**vars).replace("/usr/local/sbin/edge-notify", str(self.d / "notify")))
        r = subprocess.run(["bash", str(script)], capture_output=True, text=True,
                           env=child_env({"PATH": f"{bin_}:{caller_path()}", "STATE": str(state)}))
        read = lambda n: (state / n).read_text().splitlines() if (state / n).exists() else []  # noqa: E731
        return r.returncode, r.stdout + r.stderr, read("sent"), len(read("ups"))

    def test_nothing_down_starts_and_sends_nothing(self):
        code, _, sent, ups = self.boot()
        self.assertEqual((code, sent, ups), (0, [], 0))

    def test_a_down_service_is_recorded_started_and_reported(self):
        code, out, sent, ups = self.boot(running={"edge": ["caddy"]})
        self.assertEqual((code, ups), (0, 1), out)
        self.assertIn("id-headscale status=exited exit=255 error=stub", out)
        self.assertEqual(len(sent), 1, sent)
        self.assertIn("headscale", sent[0])
        self.assertNotIn("error=stub", sent[0])  # container state stays in the journal

    def test_one_project_failing_does_not_stop_the_others(self):
        code, out, sent, ups = self.boot(running={"edge": ["caddy"], "ok-files": []}, upfail=("edge",))
        self.assertEqual((code, ups), (1, 2), out)
        self.assertIn("ok-files-api", sent[0])
        self.assertIn("still down: headscale", sent[0])

    def test_a_missing_compose_file_fails_and_the_rest_still_start(self):
        code, out, sent, ups = self.boot(running={"ok-files": []}, absent=("ok-mcp",))
        self.assertEqual((code, ups), (1, 1), out)
        self.assertIn("ok-mcp (no compose file)", sent[0])

    def test_it_runs_once_at_boot_after_docker_and_alerts_when_it_fails(self):
        unit = next(u for u in UNITS if u["name"] == "edge-boot-up.service")["content"]
        for line in ("Type=oneshot", "After=docker.service network-online.target", "Requires=docker.service",
                     "OnFailure=edge-notify@%n.service", "ExecStart=/usr/local/sbin/edge-boot-up", "WantedBy=multi-user.target"):
            self.assertIn(line, unit.splitlines())
        enable = next(t for t in TASKS if t.get("name") == "Enable the boot-time start")["ansible.builtin.systemd_service"]
        self.assertEqual(enable, {"name": "edge-boot-up.service", "enabled": True, "daemon_reload": True})  # never started by a deploy


class KeyExpiry(unittest.TestCase):
    """roles/stack's daily check: one ntfy message per tag:ci-* tag whose newest reusable key expires within 14 days."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "bin").mkdir()
        (self.d / "bin/docker").write_text('#!/bin/bash\n[ "$*" = "compose -f /opt/edge/compose.yml exec -T headscale '
                                            'headscale preauthkeys list -o json" ] || exit 9\ncat "$STATE/keys.json"\n')
        (self.d / "notify").write_text('#!/bin/bash\nprintf "%s|%s\\n" "$1" "$2" >> "$STATE/sent"\n')
        for f in (self.d / "bin/docker", self.d / "notify"):
            f.chmod(stat.S_IRWXU)
        text = (ROOT / "roles/stack/templates/headscale-key-expiry.sh.j2").read_text()
        self.script = self.d / "headscale-key-expiry"
        self.script.write_text(J.from_string(text).render(edge_root="/opt/edge").replace("/usr/local/sbin/edge-notify", str(self.d / "notify")))

    def run_with(self, keys):
        (self.d / "keys.json").write_text(json.dumps(keys))
        (self.d / "sent").unlink(missing_ok=True)
        r = subprocess.run(["bash", str(self.script)], capture_output=True, text=True,
                           env=child_env({"PATH": f"{self.d / 'bin'}:{caller_path()}", "STATE": str(self.d)}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout, "")
        return (self.d / "sent").read_text().splitlines() if (self.d / "sent").exists() else []

    @staticmethod
    def key(tag, days, reusable=True, id_=1):
        k = {"id": str(id_), "key": "tskey-STUB", "ephemeral": True, "acl_tags": [tag],
             "expiration": {"seconds": int(time.time() + days * 86400)}}
        return {**k, "reusable": True} if reusable else k

    def test_key_expiry_script(self):
        sent = self.run_with([self.key("tag:ci-a", 13)])
        self.assertEqual(len(sent), 1, sent)
        self.assertIn("tag:ci-a", sent[0])
        self.assertIn(time.strftime("%Y-%m-%d", time.gmtime(time.time() + 13 * 86400)), sent[0])
        self.assertNotIn("tskey", sent[0])
        self.assertEqual(self.run_with([self.key("tag:ci-a", 15)]), [])
        self.assertEqual(self.run_with([self.key("tag:deploy", 13), self.key("tag:ci", 13)]), [])  # not a tag:ci-* tag
        self.assertEqual(self.run_with([self.key("tag:ci-a", -1)]), [])  # expired
        self.assertEqual(self.run_with([self.key("tag:ci-a", 13, id_=1), self.key("tag:ci-a", 89, id_=2)]), [])  # rotated
        self.assertEqual(self.run_with([self.key("tag:ci-a", 13, reusable=False)]), [])
        self.assertEqual(self.run_with([]), [])
        self.assertEqual(self.run_with(None), [])  # headscale prints null when it holds no key
        sent = self.run_with([self.key("tag:ci-a", 3), self.key("tag:ci-b", 10, id_=2), self.key("tag:ci-c", 30, id_=3)])
        self.assertEqual([("tag:ci-a" in m, "tag:ci-b" in m) for m in sent], [(True, False), (False, True)])

    def test_the_units_run_it_daily_and_alert_when_it_fails(self):
        units = {n: (ROOT / f"roles/stack/templates/headscale-key-expiry.{n}.j2").read_text() for n in ("service", "timer")}
        self.assertIn("ExecStart=/usr/local/sbin/headscale-key-expiry", units["service"])
        self.assertIn("OnFailure=edge-notify@%n.service", units["service"])
        self.assertIn("OnCalendar=daily", units["timer"])

    def test_a_plan_on_a_host_without_the_units_passes(self):
        """The role's tasks verbatim under --check, where the units were never written and systemctl knows none of them."""
        names = ("Headscale key expiry check and its daily timer", "Enable the key expiry timer",
                 "Restart the key expiry timer when its unit changed")
        tasks = yaml.safe_load((ROOT / "roles/stack/tasks/main.yml").read_text())
        shutil.copytree(ROOT / "roles/stack/templates", self.d / "templates")
        (self.d / "bin/systemctl").write_text('#!/bin/sh\n'
                                             'case "$1" in show) echo LoadState=not-found; echo ActiveState=inactive ;; *) exit 1 ;; esac\n')
        (self.d / "bin/systemctl").chmod(stat.S_IRWXU)
        play = [{"name": "Plan", "hosts": "localhost", "gather_facts": False,
                 "tasks": [next(t for t in tasks if t.get("name") == n) for n in names]}]
        (self.d / "play.yml").write_text(yaml.safe_dump(play, sort_keys=False))
        (self.d / "vars.json").write_text(json.dumps({"edge_root": "/opt/edge", "ansible_python_interpreter": shutil.which("python3")}))
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", "--check", str(self.d / "play.yml"),
                            "-e", f"@{self.d / 'vars.json'}"], capture_output=True, text=True, timeout=300, cwd=self.d,
                           env=child_env({"PATH": f"{self.d / 'bin'}:{caller_path()}", "ANSIBLE_NOCOLOR": "1",
                                          "ANSIBLE_LOCALHOST_WARNING": "false"}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()

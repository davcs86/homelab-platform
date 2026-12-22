#!/usr/bin/env python3
"""Renders the fixture tenants through roles/tenant and checks the result.

Without a Docker daemon: the compose template's structure and hardening, `docker compose config` on the rendered files
(the CLI alone), the secret-file hash command, a role run with an empty registry, and a role run whose every tenant
fails (DOCKER_HOST points nowhere). With a daemon: the role against real projects on stand-in images (the pinned lldap
image, its entrypoint replaced by sleep), a tenant with a digest that does not exist beside healthy ones, the
running containers' hardening and uid, and the restart on a secret-file change. A registered tenant's own pinned
images are started by `scripts/check-instance.sh --start-images`. Core: the stack role, as site.yml runs it, starts the
core from the example with every switch off, its `public_names` tasks skipped (example.com has no DNS or CA here).
TENANT_STACK_TEST_REQUIRE_DOCKER=1 turns a skip for want of Docker, ansible-playbook or root into a failure.
TENANT_STACK_TEST_CADDY_LOADED=1 says ci.yml's caddy-image job built the core's Caddy image and it is loaded under the
role's name: the role's `caddy_build` task is skipped. Either way the rendered build must be that job's build."""
import copy
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import instance  # noqa: E402
import tenant_test_vars  # noqa: E402
import tenant_model  # noqa: E402
from child_env import caller_path, child_env, flag, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


snapshot = _load("tenant_snapshot", "scripts/tenant-snapshot.py")
mt = _load("tenant_manifest_test", "scripts/tenant-manifest-test.py")
FIXTURES = mt.FIXTURES  # the example instance's tenants beside ok-ldap, as one model root

REQUIRE = flag("TENANT_STACK_TEST_REQUIRE_DOCKER")
CADDY_LOADED = flag("TENANT_STACK_TEST_CADDY_LOADED")
PLATFORM = mt.PLATFORM
FIXTURE_VALUES = mt.SECRETS
AUTH = PLATFORM["authelia_public_hostname"]
STANDIN = yaml.safe_load(instance.core_versions().read_text())["lldap_image"]
STANDIN_REPO = STANDIN.split("@")[0].rsplit(":", 1)[0]
MISSING_DIGEST = STANDIN.split("@")[0] + "@sha256:" + "0" * 64
TENANT_TASKS = ROOT / "roles/tenant/tasks/tenant.yml"


def run(*args, check=False, timeout=300, env=None, **kw):
    return subprocess.run(list(args), capture_output=True, text=True, check=check, timeout=timeout, env=env or child_env(), **kw)


def compose_cli():
    return shutil.which("docker") is not None and run("docker", "compose", "version").returncode == 0


def docker_ready():
    return compose_cli() and run("docker", "info").returncode == 0


def ansible_playbook():
    found = shutil.which("ansible-playbook") or str(Path(sys.executable).parent / "ansible-playbook")
    return found if Path(found).exists() else None


def can_be_root():
    return os.geteuid() == 0 or (shutil.which("sudo") is not None and run("sudo", "-n", "true").returncode == 0)


def as_root(cmd, env):
    if os.geteuid() == 0:
        return cmd, child_env(env)
    return ["sudo", "-n", "env", "-i", *(f"{k}={v}" for k, v in child_env(env).items()), *cmd], None


def remove_tree(path):
    cmd, env = as_root(["rm", "-rf", str(path)], {})
    run(*cmd, env=env)


def standin_fixtures(dest: Path, broken=(), registry_edit=None):
    """A copy of the fixtures whose images are the stand-in; tenants in `broken` get a digest that does not exist."""
    shutil.copytree(FIXTURES, dest, dirs_exist_ok=True)
    v = {**PLATFORM, **tenant_test_vars.registry_vars(tenant_test_vars.FIXTURE_REGISTRY)}
    for entry in v["edge_tenants"]:
        path = dest / tenant_model.manifest_path(entry)
        manifest = yaml.safe_load(path.read_text())
        for image in manifest["images"].values():
            image["repository"] = STANDIN_REPO
        path.write_text(yaml.safe_dump(manifest, sort_keys=False))
        for image in entry["images"].values():
            v[image["pin"]] = MISSING_DIGEST if entry["name"] in broken else STANDIN
    if registry_edit:
        registry_edit(v)
    return tenant_model.build(v, dest)


def tenant_of(model, name):
    return next(t for t in model["tenants"] if t["name"] == name)


def rendered_files(model, fixture_values=None):
    """{tenant: {file: text}} as tenant-snapshot.py renders roles/tenant's compose file and env files."""
    text, _ = snapshot.environments({})
    ctx = {"authelia_public_hostname": AUTH, "ansible_managed": "tenant-stack-test"}
    return {t["name"]: snapshot.tenant_files(text, ctx, t, tenant_model.render(t, fixture_values or FIXTURE_VALUES, PLATFORM))
            for t in model["tenants"]}


def write_files(base: Path, files):
    for tenant, by_name in files.items():
        (base / tenant).mkdir(parents=True, exist_ok=True)
        for name, text in by_name.items():  # env files hold fixture values: owner-only from the start
            path = base / tenant / name
            path.unlink(missing_ok=True)
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(text)


def role_tasks():
    tasks = yaml.safe_load(TENANT_TASKS.read_text())
    return list(snapshot.all_tasks(tasks))


def task(name):
    return next(t for t in role_tasks() if t.get("name") == name)


AFTER_TENANT = "a role after tenant ran"


def run_role(work: Path, edge_root: Path, model, fixture_values, env=None, args=()):
    """The role as site.yml runs it, on localhost, followed by a role and site.yml's post_tasks; returns (rc, output)."""
    (work / "roles/after/tasks").mkdir(parents=True, exist_ok=True)
    (work / "roles/after/tasks/main.yml").write_text(yaml.safe_dump([{"name": "After", "ansible.builtin.debug": {"msg": AFTER_TENANT}}]))
    extra = {"edge_root": str(edge_root), "edge_tenant_model": model, "edge_secrets": fixture_values,
             "authelia_public_hostname": AUTH, "ansible_python_interpreter": sys.executable}
    vars_json = work / "vars.json"
    vars_json.unlink(missing_ok=True)
    with os.fdopen(os.open(vars_json, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(extra, f)
    site = next(p for p in yaml.safe_load((ROOT / "playbooks/site.yml").read_text()) if "hosts" in p)
    play = [{"name": "Tenants", "hosts": "localhost", "gather_facts": False, "roles": ["tenant", "after"],
             "post_tasks": site["post_tasks"]}]
    (work / "play.yml").write_text(yaml.safe_dump(play, sort_keys=False))
    env = {"ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_ROLES_PATH": f"{ROOT / 'roles'}:{work / 'roles'}",
           "ANSIBLE_CALLBACK_RESULT_FORMAT": "json",
           "ANSIBLE_FILTER_PLUGINS": str(ROOT / "filter_plugins"), "ANSIBLE_COLLECTIONS_PATH": str(ROOT / "collections"),
           "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "false", **(env or {})}
    cmd, full_env = as_root([ansible_playbook(), "-i", "localhost,", "-c", "local", str(work / "play.yml"),
                             "-e", f"@{work / 'vars.json'}", *args], env)
    r = run(*cmd, env=full_env, cwd=ROOT, timeout=1200)
    return r.returncode, r.stdout + r.stderr


def failures(output):
    """The entries of the final message: "<tenant>" or "<tenant>: <key-only problems>"."""
    m = re.search(r'"msg": "Tenants that failed to deploy: ((?:[^"\\]|\\.)*)"', output)
    return json.loads(f'"{m.group(1)}"').split("; ") if m else []


def failed_tenants(output):
    return [entry.split(":")[0] for entry in failures(output)]


def root_exists(path):
    cmd, env = as_root(["test", "-e", str(path)], {})
    return run(*cmd, env=env).returncode == 0


def matcher_children():
    """Pids of running pattern-matcher children (tenant_model._CHILD) other than this process's."""
    found = []
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if b"import json, re, sys" in (proc / "cmdline").read_bytes():
                if int((proc / "stat").read_text().rsplit(")", 1)[1].split()[1]) != os.getpid():  # not this test's own
                    found.append(int(proc.name))
        except OSError:  # gone while listed
            pass
    return found


def apps_min_items(m):
    """An ok-files manifest edit: its config setting's apps need two entries, and the fixture gives one."""
    m["settings"]["config"]["schema"]["$defs"] = {"apps": {"type": "array", "minItems": 2}}
    m["settings"]["config"]["schema"]["properties"]["apps"] = {"$ref": "#/$defs/apps"}


FIXTURE_LONG_VALUES = [v for v in FIXTURE_VALUES.values() if isinstance(v, str) and len(v) >= 20]


# ---------- no daemon ----------

class Template(unittest.TestCase):
    """roles/tenant/templates/compose.yml.j2 rendered for the fixtures, parsed as YAML (merge keys resolved)."""

    @classmethod
    def setUpClass(cls):
        d = Path(tempfile.mkdtemp())
        try:
            cls.model = standin_fixtures(d)
        finally:
            shutil.rmtree(d)
        cls.files = rendered_files(cls.model)
        cls.compose = {n: yaml.safe_load(f["compose.yml"]) for n, f in cls.files.items()}

    def svc(self, tenant, name):
        return self.compose[tenant]["services"][name]

    def test_project_names_and_services(self):
        self.assertEqual({n: (c["name"], list(c["services"])) for n, c in self.compose.items()},
                         {"ok": ("ok", ["ok-api", "ok-ui"]), "ok-mcp": ("ok-mcp", ["ok-mcp-app"]),
                          "ok-files": ("ok-files", ["ok-files-api", "ok-files-admin"])})
        self.assertIn("x-hardening: &hardening", self.files["ok"]["compose.yml"])

    def test_service_settings(self):
        ui = self.svc("ok", "ok-ui")
        self.assertEqual(ui["image"], STANDIN)
        self.assertEqual(ui["ports"], ["127.0.0.1:9312:9212"])
        self.assertEqual(ui["env_file"], ["./ok-ui.env"])
        self.assertEqual(ui["extra_hosts"], [f"{AUTH}:host-gateway"])
        self.assertEqual(ui["depends_on"], ["ok-api"])
        self.assertEqual(ui["mem_limit"], "192m")
        self.assertEqual(ui["healthcheck"], {
            "test": ["CMD", "node", "-e", 'fetch("http://127.0.0.1:9212/healthz").then(r => process.exit(r.ok ? 0 : 1), '
                                         "() => process.exit(1))"],
            "interval": "30s", "timeout": "5s", "retries": 3})
        self.assertEqual(ui["networks"], ["ok"])
        api = self.svc("ok", "ok-api")
        self.assertEqual((api["volumes"], api["stop_grace_period"]), (["data:/data"], "30s"))
        for absent in ("extra_hosts", "depends_on", "healthcheck", "ports"):
            self.assertNotIn(absent, api)
        mcp = self.svc("ok-mcp", "ok-mcp-app")
        self.assertEqual(mcp["ports"], ["127.0.0.1:9300:9100", "127.0.0.1:9301:9101"])
        self.assertNotIn("stop_grace_period", mcp)

    def test_a_read_only_volume_is_mounted_ro(self):
        model = copy.deepcopy(self.model)
        api = next(s for s in model["tenants"][0]["services"] if s["key"] == "api")
        api["volumes"].append({"key": "legacy", "name": "edge_ok-legacy", "target": "/legacy", "read_only": True})
        model["tenants"][0]["volumes"].append({"key": "legacy", "name": "edge_ok-legacy", "external": True})
        compose = yaml.safe_load(rendered_files(model)["ok"]["compose.yml"])
        self.assertEqual(compose["services"]["ok-api"]["volumes"], ["data:/data", "legacy:/legacy:ro"])

    def test_fixed_addresses_links_and_secret_files(self):
        api = self.svc("ok-files", "ok-files-api")
        self.assertEqual(api["networks"], {"ok-files": {"ipv4_address": "172.16.201.42", "gw_priority": 1},
                                           "core-smtp": {"ipv4_address": "172.16.201.58"}})
        self.assertEqual(api["volumes"], ["data:/data", "./files/api/server.crt:/smtp-tls/server.crt:ro",
                                          "./files/api/server.key:/smtp-tls/server.key:ro"])
        self.assertEqual(self.compose["ok-files"]["networks"], {
            "ok-files": {"ipam": {"config": [{"subnet": "172.16.201.32/28", "ip_range": "172.16.201.32/29"}]}},
            "core-smtp": {"external": True, "name": "edge_core-smtp"}})

    def test_profile_service(self):
        admin = self.svc("ok-files", "ok-files-admin")
        self.assertEqual((admin["profiles"], admin["network_mode"], admin["restart"]), (["admin"], "none", "no"))
        self.assertNotIn("networks", admin)
        self.assertNotIn("ports", admin)

    def test_volumes(self):
        self.assertEqual(self.compose["ok"]["volumes"], {"data": {"external": True, "name": "edge_ok-data"}})
        self.assertEqual(self.compose["ok-mcp"]["volumes"], {"data": {"name": "ok-mcp_data"}})

    def test_hardening(self):
        for tenant, c in self.compose.items():
            for name, s in c["services"].items():
                with self.subTest(name):
                    self.assertIs(s["read_only"], True)
                    self.assertEqual(s["cap_drop"], ["ALL"])
                    self.assertEqual(s["security_opt"], ["no-new-privileges:true"])
                    self.assertEqual(s["logging"], {"driver": "local", "options": {"max-size": "10m", "max-file": "3"}})
                    self.assertEqual(s["restart"], "no" if s.get("profiles") else "unless-stopped")
                    for p in s.get("ports", []):
                        self.assertTrue(p.startswith("127.0.0.1:"), p)
                    for key in ("user", "privileged", "cap_add", "pid", "ipc", "devices"):
                        self.assertNotIn(key, s)

    @unittest.skipUnless(REQUIRE or compose_cli(), "the docker compose CLI is required")
    def test_compose_config_accepts_every_fixture(self):
        d = Path(tempfile.mkdtemp())
        try:
            write_files(d, self.files)
            for tenant in self.files:
                r = run("docker", "compose", "-f", str(d / tenant / "compose.yml"), "--profile", "*", "config", "-q")
                self.assertEqual(r.returncode, 0, f"{tenant}: {r.stderr}")
        finally:
            shutil.rmtree(d)

    @unittest.skipUnless(REQUIRE or compose_cli(), "the docker compose CLI is required")
    def test_env_values_survive_compose(self):
        d = Path(tempfile.mkdtemp())
        try:
            write_files(d, self.files)
            for t in self.model["tenants"]:
                r = run("docker", "compose", "-f", str(d / t["name"] / "compose.yml"), "--profile", "*", "config",
                        "--format", "json", check=True)
                services = json.loads(r.stdout)["services"]
                # `config` prints a literal $ as $$ so its output stays interpolation-safe.
                got = {n: {k: v.replace("$$", "$") for k, v in (s.get("environment") or {}).items()} for n, s in services.items()}
                self.assertEqual(got, tenant_model.render(t, FIXTURE_VALUES, PLATFORM)["env"])
        finally:
            shutil.rmtree(d)


class LdapTemplate(unittest.TestCase):
    """The LDAP fixture tenant: its API alone on the directory link, with the five values and the CA file."""

    @classmethod
    def setUpClass(cls):
        cls.model = tenant_model.build(mt.LDAP_VARS, FIXTURES)
        cls.t = tenant_of(cls.model, "ok-ldap")
        cls.rendered = tenant_model.render(cls.t, mt.LDAP_SECRETS, mt.LDAP_VARS)
        text, _ = snapshot.environments({})
        cls.files = snapshot.tenant_files(text, {"authelia_public_hostname": AUTH, "ansible_managed": "t"}, cls.t, cls.rendered)
        cls.compose = yaml.safe_load(cls.files["compose.yml"])

    def test_only_the_api_joins_the_link_without_a_fixed_address(self):
        api, ui = self.compose["services"]["ok-ldap-api"], self.compose["services"]["ok-ldap-ui"]
        self.assertEqual(api["networks"], {"ok-ldap": {"gw_priority": 1}, "ok-ldap-dir": {}})
        self.assertEqual(ui["networks"], ["ok-ldap"])
        self.assertEqual(self.compose["networks"]["ok-ldap-dir"], {"external": True, "name": "edge_ok-ldap-dir"})
        self.assertEqual(api["volumes"], ["./files/api/ldap-ca.pem:/etc/ssl/ldap-ca.pem:ro"])
        self.assertNotIn("volumes", ui)

    def test_the_env_file_carries_the_five_values(self):
        env = snapshot.parse_dotenv(self.files["ok-ldap-api.env"])
        self.assertEqual({k: v for k, v in env.items() if k.startswith("LDAP_")}, mt.LDAP_ENV)
        self.assertFalse([k for k in snapshot.parse_dotenv(self.files["ok-ldap-ui.env"]) if k.startswith("LDAP_")])

    @unittest.skipUnless(REQUIRE or compose_cli(), "the docker compose CLI is required")
    def test_compose_config_accepts_it_and_the_values_survive(self):
        d = Path(tempfile.mkdtemp())
        try:
            write_files(d, {"ok-ldap": self.files})
            r = run("docker", "compose", "-f", str(d / "ok-ldap/compose.yml"), "config", "--format", "json")
            self.assertEqual(r.returncode, 0, r.stderr)
            services = json.loads(r.stdout)["services"]
            self.assertEqual({k: v for k, v in services["ok-ldap-api"]["environment"].items() if k.startswith("LDAP_")}, mt.LDAP_ENV)
        finally:
            shutil.rmtree(d)


class RoleTasks(unittest.TestCase):
    """The task file read as data: secret handling, the restart shape and the hash command."""

    def test_every_task_that_touches_rendered_secrets_hides_its_output(self):
        touching = [t for t in role_tasks() if re.search(r"tenant_render|_tenant_rendered", json.dumps(t))
                    and not any(k in t for k in ("block", "rescue"))]
        self.assertEqual(sorted(t["name"] for t in touching), ["Env files", "Render env values and secret files", "Secret files"])
        for t in touching:
            self.assertIs(t.get("no_log"), True, t["name"])

    def test_env_files_have_no_handler(self):  # EDGE-04: compose recreates the container on env_file content
        self.assertNotIn("notify", task("Env files"))
        self.assertFalse([t["name"] for t in role_tasks() if "notify" in t])

    def test_secret_problems_are_computed_hidden_and_shown_by_key(self):
        computed = task("Secret problems")
        self.assertIs(computed.get("no_log"), True)
        self.assertIn("tenant_secret_problems", json.dumps(computed))
        shown = task("Secrets are usable")
        self.assertNotIn("no_log", shown)
        self.assertEqual(shown["when"], "_tenant_secret_problems | length > 0")
        self.assertEqual(role_tasks()[1]["name"], "Secret problems")  # before any file is written

    def test_restart_waits_for_a_recorded_hash(self):
        """A first deploy (no applied-hash file) records the hash without a restart."""
        env = jinja2.Environment()
        restart, record = (task(n)["when"] for n in ("Restart a service whose secret files changed", "Record the applied secret files"))
        self.assertEqual(task("The restarted service is up and healthy")["when"], restart)
        for lines, want in ((["h1", "none"], (False, True)), (["h1", "h1"], (False, False)), (["h1", "h0"], (True, True))):
            got = tuple(bool(env.compile_expression(w)(item={"stdout_lines": lines})) for w in (restart, record))
            self.assertEqual(got, want, lines)

    def test_env_and_secret_files_are_private(self):
        self.assertEqual(task("Env files")["ansible.builtin.copy"]["mode"], "0600")
        self.assertEqual(task("Secret files")["ansible.builtin.copy"]["mode"], "{{ item.mode }}")

    def test_restart_and_start_shapes(self):  # EDGE-03
        self.assertEqual(task("Restart a service whose secret files changed")["ansible.builtin.command"],
                         "docker compose -f {{ _dir }}/compose.yml restart {{ item.item.name }}")
        up = task("Start the tenant")["community.docker.docker_compose_v2"]
        self.assertEqual((up["project_src"], up["remove_orphans"], up["wait"]), ("{{ _dir }}", True, True))

    def test_the_role_reads_no_one_time_migration_keys(self):
        self.assertFalse((ROOT / "roles/tenant/tasks/retire_paths.yml").exists())
        hits = [str(p.relative_to(ROOT)) for p in sorted((ROOT / "roles/tenant").rglob("*.yml"))
                if re.search(r"retire_(networks|paths|forbidden)", p.read_text())]
        self.assertEqual(hits, [])

    def test_an_adopted_volume_is_inspected_then_created_before_the_tenant_starts(self):
        names = [t.get("name") for t in role_tasks()]
        inspect, create = task("Adopted volumes, as Docker knows them"), task("Create an adopted volume that is missing")
        self.assertEqual(inspect["ansible.builtin.command"]["argv"], ["docker", "volume", "inspect", "{{ item.name }}"])
        self.assertEqual(create["ansible.builtin.command"]["argv"], ["docker", "volume", "create", "{{ item.item.name }}"])
        self.assertLess(names.index("Create an adopted volume that is missing"), names.index("Start the tenant"))
        self.assertNotIn("volume rm", (ROOT / "roles/tenant/tasks/tenant.yml").read_text())

    def test_file_hash_command(self):
        t = task("Secret files, on disk and as applied")
        d = Path(tempfile.mkdtemp())
        try:
            service = tenant_of(standin_fixtures(d / "fixtures"), "ok-files")["services"][0]
            (d / "files/api").mkdir(parents=True)
            (d / "files/api/server.crt").write_text("CRT\n")
            (d / "files/api/server.key").write_text("KEY\n")
            script = jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(t["ansible.builtin.shell"]).render(
                _dir=str(d), item=service)

            def lines():
                return run("bash", "-c", script, cwd=d, check=True).stdout.splitlines()
            want = hashlib.sha256(b"CRT\nKEY\n").hexdigest()
            self.assertEqual(lines(), [want, "none"])
            (d / "ok-files-api.files.applied.sha256").write_text(want + "\n")
            self.assertEqual(lines(), [want, want])
            (d / "files/api/server.key").write_text("KEY2\n")
            self.assertNotEqual(lines()[0], want)
            # An empty or malformed record is no applied hash: no restart, and the next record replaces it.
            now = lines()[0]
            for record in ("", "\n", "garbage\n", want[:-1] + "\n", f"{want}\n{want}\n", want.upper() + "\n"):
                with self.subTest(repr(record)):
                    (d / "ok-files-api.files.applied.sha256").write_text(record)
                    self.assertEqual(lines(), [now, "none"])
        finally:
            shutil.rmtree(d)


@unittest.skipUnless(REQUIRE or (ansible_playbook() and can_be_root()), "ansible-playbook and root (or sudo -n) are required")
class RoleWithoutDaemon(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(remove_tree, self.dir)

    def test_an_empty_registry_does_nothing(self):
        rc, out = run_role(self.dir / "work", self.dir / "edge", {"tenants": []}, {})
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"localhost\s*: ok=\d+\s+changed=0\s+unreachable=0\s+failed=0", out)
        self.assertIn(AFTER_TENANT, out)
        self.assertFalse((self.dir / "edge").exists())

    def test_a_failed_tenant_lets_later_roles_run_and_fails_the_play_at_the_end(self):
        model = standin_fixtures(self.dir / "fixtures")
        rc, out = run_role(self.dir / "work", self.dir / "edge", model, FIXTURE_VALUES,
                           env={"DOCKER_HOST": f"unix://{self.dir}/no-daemon.sock"})
        self.assertEqual(rc, 2, out)
        self.assertIn(AFTER_TENANT, out)
        self.assertLess(out.index(AFTER_TENANT), out.index("TASK [Every tenant is deployed]"), out)

    def test_an_unusable_secret_names_the_key_and_writes_no_env_file(self):
        model = standin_fixtures(self.dir / "fixtures")
        for value in ("t" * 40 + "'", "t" * 40 + "\nx"):
            with self.subTest(repr(value)):
                edge = self.dir / f"edge-{len(value)}"
                rc, out = run_role(self.dir / "work", edge, model, {**FIXTURE_VALUES, "ok_internal_api_token": value},
                                   env={"DOCKER_HOST": f"unix://{self.dir}/no-daemon.sock"})
                self.assertNotEqual(rc, 0, out)
                entry = next((e for e in failures(out) if e.startswith("ok:")), "")
                self.assertIn("ok_internal_api_token", entry, out)
                self.assertNotIn("t" * 40, out)
                for name in ("ok-api.env", "ok-ui.env"):
                    self.assertFalse(root_exists(edge / "tenants/ok" / name))

    def test_a_setting_that_fails_its_schema_is_named_and_nothing_is_written(self):
        """Shown by "Secrets are usable" before the tenant's directory exists, so it does not count as deployed."""
        ok_files = tenant_of(mt.build_with("ok-files", manifest_edit=apps_min_items), "ok-files")
        rc, out = run_role(self.dir / "work", self.dir / "edge", {"tenants": [ok_files]}, FIXTURE_VALUES,
                           env={"DOCKER_HOST": f"unix://{self.dir}/no-daemon.sock"})
        self.assertEqual(rc, 2, out)
        self.assertEqual(failures(out), ["ok-files: setting config does not match its schema at apps (minItems)"], out)
        self.assertFalse(root_exists(self.dir / "edge/tenants/ok-files"))

    def test_an_adopted_volume_is_created_only_when_docker_says_it_is_missing(self):
        """A fake docker: volume `present` exists, `absent` is missing, `broken` cannot be inspected; nothing else works."""
        bin_dir, log = self.dir / "vbin", self.dir / "volume.log"
        bin_dir.mkdir()
        (bin_dir / "docker").write_text(f'''#!/bin/bash
echo "$*" >> {log}
case "$1 $2 $3" in
  "volume inspect present"|"volume create absent") exit 0;;
  "volume inspect absent") echo "Error response from daemon: get absent: no such volume" >&2; exit 1;;
  "volume inspect broken") echo "permission denied while trying to connect to the Docker daemon socket" >&2; exit 1;;
esac
echo "fake docker: no daemon" >&2
exit 1
''')
        (bin_dir / "docker").chmod(0o755)
        env = {"PATH": f"{bin_dir}:{caller_path()}"}
        for volume, created, reaches_start in (("present", [], True), ("absent", ["volume create absent"], True), ("broken", [], False)):
            with self.subTest(volume):
                log.unlink(missing_ok=True)
                model = standin_fixtures(self.dir / f"fx-{volume}", registry_edit=lambda v, volume=volume: v["edge_tenants"][0].update(
                    adopt_volumes={"data": volume}))
                rc, out = run_role(self.dir / "work", self.dir / "edge", {"tenants": [tenant_of(model, "ok")]}, FIXTURE_VALUES, env=env)
                calls = log.read_text().splitlines()
                self.assertEqual(rc, 2, out)  # the fake has no compose, so the tenant fails in the end either way
                self.assertEqual(failed_tenants(out), ["ok"], out)
                self.assertEqual([c for c in calls if c.startswith("volume create")], created, calls)
                self.assertEqual(any(not c.startswith("volume") for c in calls), reaches_start, calls)
                self.assertFalse([c for c in calls if c.startswith("volume rm")], calls)

    def test_failures_are_collected_and_named_and_files_are_written_first(self):
        model = standin_fixtures(self.dir / "fixtures")
        rc, out = run_role(self.dir / "work", self.dir / "edge", model, FIXTURE_VALUES,
                           env={"DOCKER_HOST": f"unix://{self.dir}/no-daemon.sock"})
        self.assertEqual(rc, 2, out)
        self.assertEqual(failed_tenants(out), ["ok", "ok-mcp", "ok-files"], out)
        for value in FIXTURE_LONG_VALUES:
            self.assertNotIn(value, out)
        want = rendered_files(model)
        for t in model["tenants"]:
            d = self.dir / "edge/tenants" / t["name"]
            cmd, env = as_root(["cat", str(d / "compose.yml")], {})
            self.assertEqual(yaml.safe_load(run(*cmd, env=env, check=True).stdout), yaml.safe_load(want[t["name"]]["compose.yml"]))
            for s in t["services"]:
                path = d / f"{s['name']}.env"
                cmd, env = as_root(["stat", "-c", "%a", str(path)], {})
                self.assertEqual(run(*cmd, env=env, check=True).stdout.strip(), "600", path)
                cmd, env = as_root(["cat", str(path)], {})
                self.assertEqual(run(*cmd, env=env, check=True).stdout, want[t["name"]][path.name], path)
        for f in tenant_model.render(tenant_of(model, "ok-files"), FIXTURE_VALUES, PLATFORM)["files"]:
            path = self.dir / "edge/tenants/ok-files" / f["path"]
            cmd, env = as_root(["stat", "-c", "%u %a", str(path)], {})
            self.assertEqual(run(*cmd, env=env, check=True).stdout.split(), [str(f["uid"]), f["mode"].lstrip("0")], path)
            cmd, env = as_root(["cat", str(path)], {})
            self.assertEqual(run(*cmd, env=env, check=True).stdout, f["content"], path)


def run_retire(work: Path, edge_root, names, env=None, args=()):
    """roles/tenant/tasks/retire.yml on its own, as site.yml's pre_tasks call it, for a model of tenants named `names`."""
    work.mkdir(parents=True, exist_ok=True)
    vars_json = work / "retire-vars.json"
    model = {"tenants": [{"name": n} for n in names], "tenant_name_pattern": tenant_model.build(
        {"edge_tenants": [], "edge_links": []}, ROOT)["tenant_name_pattern"]}  # what the model hands the role
    vars_json.write_text(json.dumps({"edge_root": str(edge_root), "edge_tenant_model": model,
                                     "ansible_python_interpreter": sys.executable}))
    play = [{"name": "Retire", "hosts": "localhost", "gather_facts": False, "tasks": [
        {"name": "Run the task file", "ansible.builtin.include_role": {"name": "tenant", "tasks_from": "retire"}}]}]
    (work / "retire.yml").write_text(yaml.safe_dump(play, sort_keys=False))
    env = {"ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_ROLES_PATH": str(ROOT / "roles"),
           "ANSIBLE_COLLECTIONS_PATH": str(ROOT / "collections"), "ANSIBLE_NOCOLOR": "1",
           "ANSIBLE_LOCALHOST_WARNING": "false", **(env or {})}
    cmd, full_env = as_root([ansible_playbook(), "-i", "localhost,", "-c", "local", str(work / "retire.yml"),
                             "-e", f"@{vars_json}", *args], env)
    r = run(*cmd, env=full_env, cwd=ROOT, timeout=600)
    return r.returncode, r.stdout + r.stderr


class RetireOrder(unittest.TestCase):
    def test_site_retires_departed_tenants_after_the_model_and_before_the_core_starts(self):
        site = next(p for p in yaml.safe_load((ROOT / "playbooks/site.yml").read_text()) if "hosts" in p)
        names = [t.get("name") for t in site["pre_tasks"]]
        at = names.index("Stop tenants that left the registry")
        self.assertLess(names.index("Tenant model"), at)
        self.assertEqual(site["pre_tasks"][at]["ansible.builtin.include_role"], {"name": "tenant", "tasks_from": "retire"})
        self.assertLess(site["roles"].index("base"), site["roles"].index("stack"))  # pre_tasks precede every role

    def test_down_is_an_exact_argument_vector_and_never_removes_volumes(self):
        tasks = yaml.safe_load((ROOT / "roles/tenant/tasks/retire.yml").read_text())
        down = next(t for t in tasks if t.get("name") == "Bring down tenants that left the registry")["ansible.builtin.command"]
        self.assertEqual(set(down), {"argv", "chdir"})
        self.assertIn("'-p', item.item", down["argv"])  # the directory names the project, whatever the file says
        self.assertIn("'down'", down["argv"])
        self.assertNotRegex(down["argv"], r"['\"](-v|--volumes)['\"]")

    def test_a_project_without_its_file_goes_down_from_a_root_that_holds_nothing_compose_reads(self):
        """Compose reads a compose file, or a .env (COMPOSE_FILE), from its working directory and each parent, so no
        directory but / itself is free of parents; / is checked for each before such a project goes down."""
        tasks = yaml.safe_load((ROOT / "roles/tenant/tasks/retire.yml").read_text())
        names = [t.get("name") for t in tasks]
        look, check = (tasks[names.index(n)] for n in ("Files at / that Compose would read", "Compose would read nothing at /"))
        down = tasks[names.index("Bring down tenants that left the registry")]
        self.assertLess(names.index(look["name"]), names.index(check["name"]))
        self.assertLess(names.index(check["name"]), names.index(down["name"]))
        self.assertEqual((look["ansible.builtin.stat"]["path"], look["loop"]),
                         ("/{{ item }}", ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", ".env"]))
        self.assertTrue(down["ansible.builtin.command"]["chdir"].endswith("else '/' }}"))
        env = jinja2.Environment()

        def evaluate(expr, **ctx):
            return env.compile_expression(expr.strip().removeprefix("{{").removesuffix("}}"))(**ctx)
        departed = {"results": [{"item": "gone", "stat": {"exists": True}}, {"item": "partial", "stat": {"exists": False}}]}
        for when, results in ((look["when"], departed), (check["when"], departed)):
            self.assertTrue(evaluate(when, _departed_compose=departed))
            self.assertFalse(evaluate(when, _departed_compose={"results": departed["results"][:1]}))
        for present, ok in (([], True), ([".env"], False), (["compose.yml", ".env"], False)):
            with self.subTest(present):
                results = {"results": [{"item": n, "stat": {"exists": n in present}} for n in look["loop"]]}
                found = evaluate(check["vars"]["_found"], _root_compose_files=results)
                self.assertEqual(found, present)
                self.assertEqual(evaluate(check["ansible.builtin.assert"]["that"], _found=found), ok)
        message = env.from_string(check["ansible.builtin.assert"]["fail_msg"]).render(_found=[".env"], _departed_compose=departed)
        self.assertEqual(message, "/ holds .env, which docker compose down would read for departed tenant partial (no compose file), "
                                  "so nothing was stopped or removed; move it away")

    def test_the_edge_root_is_checked_first(self):
        for path in ("roles/tenant/tasks/retire.yml", "roles/tenant/tasks/main.yml"):
            first = yaml.safe_load((ROOT / path).read_text())[0]
            self.assertEqual(first.get("ansible.builtin.import_tasks"), "edge_root.yml", path)


AFTER_PREFLIGHT = "the core would start now"


def run_preflight(work: Path, edge_root: Path, model, fixture_values, args=()):
    """site.yml's pre-task on its own, then a marker standing for the roles after it."""
    work.mkdir(parents=True, exist_ok=True)
    vars_json = work / "preflight-vars.json"
    vars_json.unlink(missing_ok=True)
    with os.fdopen(os.open(vars_json, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump({"edge_root": str(edge_root), "edge_tenant_model": model, "edge_secrets": fixture_values,
                   "authelia_public_hostname": AUTH, "ansible_python_interpreter": sys.executable}, f)
    site = next(p for p in yaml.safe_load((ROOT / "playbooks/site.yml").read_text()) if "hosts" in p)
    preflight = next(t for t in site["pre_tasks"] if t.get("name") == "Tenants new to this edge have usable secrets")
    play = [{"name": "Preflight", "hosts": "localhost", "gather_facts": False,
             "tasks": [preflight, {"name": "After", "ansible.builtin.debug": {"msg": AFTER_PREFLIGHT}}]}]
    (work / "preflight.yml").write_text(yaml.safe_dump(play, sort_keys=False))
    env = {"ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_ROLES_PATH": str(ROOT / "roles"),
           "ANSIBLE_FILTER_PLUGINS": str(ROOT / "filter_plugins"), "ANSIBLE_COLLECTIONS_PATH": str(ROOT / "collections"),
           "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "false"}
    cmd, full_env = as_root([ansible_playbook(), "-i", "localhost,", "-c", "local", str(work / "preflight.yml"),
                             "-e", f"@{vars_json}", *args], env)
    r = run(*cmd, env=full_env, cwd=ROOT, timeout=600)
    return r.returncode, r.stdout + r.stderr


class PreflightOrder(unittest.TestCase):
    def test_site_checks_new_tenants_after_the_model_and_before_anything_changes(self):
        site = next(p for p in yaml.safe_load((ROOT / "playbooks/site.yml").read_text()) if "hosts" in p)
        names = [t.get("name") for t in site["pre_tasks"]]
        at = names.index("Tenants new to this edge have usable secrets")
        self.assertLess(names.index("Tenant model"), at)
        self.assertLess(at, names.index("Stop tenants that left the registry"))
        self.assertEqual(site["pre_tasks"][at]["ansible.builtin.include_role"], {"name": "tenant", "tasks_from": "preflight"})
        first = yaml.safe_load((ROOT / "roles/tenant/tasks/preflight.yml").read_text())[0]
        self.assertEqual(first.get("ansible.builtin.import_tasks"), "edge_root.yml")

    def test_the_problems_are_computed_hidden_and_shown_by_key(self):
        tasks = yaml.safe_load((ROOT / "roles/tenant/tasks/preflight.yml").read_text())
        computed = next(t for t in tasks if "tenant_secret_problems" in json.dumps(t))
        self.assertIs(computed.get("no_log"), True)
        shown = next(t for t in tasks if "ansible.builtin.fail" in t)
        self.assertNotIn("no_log", shown)


@unittest.skipUnless(REQUIRE or (ansible_playbook() and can_be_root()), "ansible-playbook and root (or sudo -n) are required")
class Preflight(unittest.TestCase):
    """A tenant whose directory does not exist yet (its first deploy, e.g. a migration out of the core) must not let the
    core change with unusable secrets; one already deployed keeps the tenant role's failure isolation."""
    BAD = "t" * 40 + "'"

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(remove_tree, self.dir)
        self.model = tenant_model.build(mt.VARS, FIXTURES)

    def test_a_new_tenant_with_an_unusable_secret_stops_the_play_before_the_core_changes(self):
        rc, out = run_preflight(self.dir / "work", self.dir / "edge", self.model, {**FIXTURE_VALUES, "ok_internal_api_token": self.BAD})
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn(AFTER_PREFLIGHT, out)
        self.assertRegex(out, r"Tenants new to this edge have unusable secrets: ok: ok_internal_api_token holds a character")
        self.assertNotIn("t" * 40, out)

    def test_an_email_app_without_senders_is_named(self):
        def drop(v):
            v["edge_tenants"][2]["settings"]["config"]["apps"].append({"id": "b", "key": "${secret.app_key_a}",
                                                                       "senders": "${secret.senders.b.senders}"})
        model = mt.build_with(registry_edit=drop)
        rc, out = run_preflight(self.dir / "work", self.dir / "edge", model, FIXTURE_VALUES)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("ok-files: ok_files_senders has no b.senders", out)
        self.assertNotIn(AFTER_PREFLIGHT, out)

    def test_a_slow_pattern_is_refused_inside_ansible_naming_the_key_and_leaving_no_child(self):
        """The bound holds in Ansible's worker; the value is in no output, and no matcher child outlives the play."""
        model = mt.build_with(manifest_edit=lambda m: m["secrets"]["admin_username"].update(pattern="^a*a*a*a*a*$"))
        start = time.monotonic()
        rc, out = run_preflight(self.dir / "work", self.dir / "edge", model, {**FIXTURE_VALUES, "ok_admin_login": "a" * 1000 + "!"})
        self.assertLess(time.monotonic() - start, 60)
        self.assertNotEqual(rc, 0, out)
        self.assertIn(f"ok: secret ok_admin_login could not be checked against its pattern within {tenant_model.MATCH_SECONDS:g} s", out)
        self.assertNotIn("a" * 20, out)
        self.assertNotIn(AFTER_PREFLIGHT, out)
        # A worker ends with os._exit (no atexit): its idle child reads EOF on stdin and exits on its own, at once.
        deadline = time.monotonic() + 5
        while matcher_children() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(matcher_children(), [])

    def test_a_setting_that_fails_its_schema_is_named_before_the_core_changes(self):
        rc, out = run_preflight(self.dir / "work", self.dir / "edge", mt.build_with("ok-files", manifest_edit=apps_min_items),
                                FIXTURE_VALUES)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("ok-files: setting config does not match its schema at apps (minItems)", out)
        self.assertNotIn(AFTER_PREFLIGHT, out)

    def test_a_deployed_tenant_keeps_failure_isolation(self):
        (self.dir / "edge/tenants/ok").mkdir(parents=True)
        rc, out = run_preflight(self.dir / "work", self.dir / "edge", self.model, {**FIXTURE_VALUES, "ok_internal_api_token": self.BAD})
        self.assertEqual(rc, 0, out)
        self.assertIn(AFTER_PREFLIGHT, out)

    def test_only_a_directory_counts_as_deployed(self):
        """A stray file, or a symlink (to a directory or nowhere), at the tenant's path is not a deployed tenant."""
        target = self.dir / "elsewhere"
        target.mkdir()
        for label, make in (("file", lambda p: p.write_text("stray\n")), ("symlink to a directory", lambda p: p.symlink_to(target)),
                            ("dangling symlink", lambda p: p.symlink_to(self.dir / "missing"))):
            with self.subTest(label):
                path = self.dir / "edge/tenants/ok"
                path.parent.mkdir(parents=True, exist_ok=True)
                make(path)
                try:
                    rc, out = run_preflight(self.dir / "work", self.dir / "edge", self.model,
                                            {**FIXTURE_VALUES, "ok_internal_api_token": self.BAD})
                finally:
                    path.unlink()
                self.assertNotEqual(rc, 0, out)
                self.assertNotIn(AFTER_PREFLIGHT, out)
                self.assertIn("Tenants new to this edge have unusable secrets: ok: ok_internal_api_token", out)

    def test_usable_secrets_pass(self):
        rc, out = run_preflight(self.dir / "work", self.dir / "edge", self.model, FIXTURE_VALUES)
        self.assertEqual(rc, 0, out)
        self.assertIn(AFTER_PREFLIGHT, out)
        self.assertFalse(root_exists(self.dir / "edge"))  # nothing is written


@unittest.skipUnless(REQUIRE or (ansible_playbook() and can_be_root()), "ansible-playbook and root (or sudo -n) are required")
class RetireDeparted(unittest.TestCase):
    """A fake docker logs its calls and their working directory; `... down` succeeds, except for a project named `stuck`."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(remove_tree, self.dir)
        self.bin, self.log, self.edge = self.dir / "bin", self.dir / "docker.log", self.dir / "edge"
        self.bin.mkdir()
        (self.bin / "docker").write_text(f'''#!/bin/bash
echo "$*" >> {self.log}
pwd >> {self.log}.cwd
case "$*" in *stuck*) echo "Error: stuck" >&2; exit 1;; esac
[ "$1" = compose ] && [ "${{@: -1}}" = down ]
''')
        (self.bin / "docker").chmod(0o755)
        self.env = {"PATH": f"{self.bin}:{caller_path()}"}

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def cwds(self):
        cwd = Path(f"{self.log}.cwd")
        return cwd.read_text().splitlines() if cwd.exists() else []

    def tenant_dir(self, name, compose=True):
        d = self.edge / "tenants" / name
        d.mkdir(parents=True)
        (d / f"{name}-api.env").write_text("TOKEN='x'\n")
        if compose:
            (d / "compose.yml").write_text("name: x\n")
        return d

    def test_a_departed_tenant_is_brought_down_and_its_directory_removed(self):
        gone, kept = self.tenant_dir("gone"), self.tenant_dir("ok")
        rc, out = run_retire(self.dir / "work", self.edge, ["ok"], self.env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.calls(), [f"compose -p gone -f {gone}/compose.yml down"])
        self.assertEqual(self.cwds(), [str(gone)])
        self.assertFalse(root_exists(gone))
        self.assertEqual(sorted(p.name for p in kept.iterdir()), ["compose.yml", "ok-api.env"])

    def test_the_decision_is_by_directory_name_whatever_the_edge_roots_spelling(self):
        for spelling in (f"{self.edge}/", f"{self.edge}//", str(self.edge).replace("/edge", "//edge")):
            with self.subTest(spelling):
                remove_tree(self.edge)
                self.log.unlink(missing_ok=True)
                Path(f"{self.log}.cwd").unlink(missing_ok=True)
                gone, kept = self.tenant_dir("gone"), self.tenant_dir("ok")
                rc, out = run_retire(self.dir / "work", spelling, ["ok"], self.env)
                self.assertEqual(rc, 0, out)
                self.assertEqual(len(self.calls()), 1, self.calls())
                self.assertTrue(self.calls()[0].startswith("compose -p gone -f "), self.calls())
                self.assertTrue(self.calls()[0].endswith("/tenants/gone/compose.yml down"), self.calls())
                self.assertFalse(root_exists(gone))
                self.assertTrue((kept / "compose.yml").exists())

    def test_without_its_compose_file_a_departed_project_goes_down_by_name(self):
        partial = self.tenant_dir("partial", compose=False)
        rc, out = run_retire(self.dir / "work", self.edge, [], self.env)
        self.assertEqual((rc, self.calls(), self.cwds()), (0, ["compose -p partial down"], ["/"]), out)
        self.assertFalse(root_exists(partial))

    def test_a_departed_name_that_is_not_a_tenant_name_stops_the_play_before_anything_is_stopped(self):
        """Compose lowercases -p without a compose file, so `OK` would stop tenant ok; `ok.bak` is no project name."""
        for name, compose in (("OK", False), ("ok.bak", True), ("ok.bak", False), ("ok\n", False), ("gone2\n", True)):
            with self.subTest(f"{name!r}, compose file {compose}"):
                remove_tree(self.edge)
                self.log.unlink(missing_ok=True)
                live, odd, gone = self.tenant_dir("ok"), self.tenant_dir(name, compose=compose), self.tenant_dir("gone")
                if compose:
                    (odd / "compose.yml").write_text("name: ok\n")
                rc, out = run_retire(self.dir / "work", self.edge, ["ok"], self.env)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(f"not tenant names, so nothing was stopped or removed; remove them by hand: {name.strip()}", out)
                self.assertEqual(self.calls(), [])
                for d in (live, odd, gone):
                    self.assertTrue(d.exists(), d)

    def test_a_failed_down_keeps_the_directory(self):
        stuck = self.tenant_dir("stuck", compose=False)
        rc, out = run_retire(self.dir / "work", self.edge, [], self.env)
        self.assertNotEqual(rc, 0, out)
        self.assertTrue((stuck / "stuck-api.env").exists())

    def test_tenants_in_the_model_are_untouched(self):
        dirs = [self.tenant_dir(n) for n in ("ok", "ok-mcp")]
        rc, out = run_retire(self.dir / "work", self.edge, ["ok", "ok-mcp"], self.env)
        self.assertEqual((rc, self.calls()), (0, []), out)
        for d in dirs:
            self.assertTrue((d / "compose.yml").exists())

    def test_no_tenants_directory_passes_without_a_warning(self):
        for edge in (self.edge, self.dir / "no-edge-root"):
            with self.subTest(edge.name):
                edge.mkdir(exist_ok=True) if edge == self.edge else None
                rc, out = run_retire(self.dir / "work", edge, ["ok"], self.env)
                self.assertEqual((rc, self.calls()), (0, []), out)
                self.assertNotIn("[WARNING]", out)

    def test_an_edge_root_that_is_not_an_absolute_directory_other_than_root_stops_first(self):
        self.tenant_dir("gone")
        for bad in ("", "/", "//", "relative/edge", "./edge"):
            with self.subTest(repr(bad)):
                rc, out = run_retire(self.dir / "work", bad, [], self.env)
                self.assertNotEqual(rc, 0, out)
                self.assertIn("edge_root must be an absolute path other than /", out)
                self.assertEqual(self.calls(), [])
        self.assertTrue((self.edge / "tenants/gone/compose.yml").exists())


JINJA = "{{ 7919 * 7907 }} {% if true %}yes{% endif %} {# c #}"
PLANT = '''import copy


def plant(model):
    """Returns the model with TEXT where only a filter could put it: the schema refuses braces there."""
    model = copy.deepcopy(model)
    for r in model["routes"]:
        if r["kind"] == "mcp":
            r["path"] = "/" + TEXT
    for t in model["tenants"]:
        for s in t["services"]:
            s["mem_limit"] = TEXT
    return model


class FilterModule:
    def filters(self):
        return {"plant": plant}
'''


@unittest.skipUnless(ansible_playbook(), "ansible-playbook is required")
class ManifestValuesAreNeverJinja(unittest.TestCase):
    """EDGE-15 holds because ansible-core writes a value a filter returned as data, never as a template: a manifest's
    env value reaches the env file literally, and a string planted past the schema reaches the compose file and the
    Caddyfile literally. A trusted extra var holding the same text is templated, which shows the check can see it."""

    def test_on_the_pinned_ansible_core(self):
        pin = re.search(r"^ansible-core==(\S+)$", (ROOT / "requirements.in").read_text(), re.M).group(1)
        version = run(ansible_playbook(), "--version").stdout.split("[core ")[1].split("]")[0]
        self.assertEqual(version, pin, "run this test on the pinned ansible-core")
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        shutil.copytree(FIXTURES, d / "fixtures")
        path = instance.tenants_dir(d / "fixtures") / "ok" / "manifest.yml"
        manifest = yaml.safe_load(path.read_text())
        manifest["services"]["api"]["env"]["JINJA"] = JINJA
        path.write_text(yaml.safe_dump(manifest, sort_keys=False))
        (d / "filters").mkdir()
        (d / "filters/plant.py").write_text(PLANT.replace("import copy\n", f"import copy\n\nTEXT = {JINJA!r}\n", 1))
        env_content = task("Env files")["ansible.builtin.copy"]["content"]
        out = d / "out"
        play = [{"name": "Values", "hosts": "localhost", "gather_facts": False, "tasks": [
            {"name": "Model", "ansible.builtin.set_fact": {
                "edge_tenant_model": "{{ tenant_inputs | tenant_model(fixture_root) | plant }}"}},
            {"name": "Render", "ansible.builtin.set_fact": {
                "tenant": "{{ edge_tenant_model.tenants[0] }}",
                "_tenant_rendered": "{{ edge_tenant_model.tenants[0] | tenant_render(edge_secrets, "
                                    "{'authelia_public_hostname': authelia_public_hostname}) }}"}},
            {"name": "Env file", "ansible.builtin.copy": {"dest": f"{out}/ok-api.env", "content": env_content, "mode": "0600"},
             "vars": {"item": "{{ tenant.services[0] }}"}},
            {"name": "Compose file", "ansible.builtin.template": {"src": str(ROOT / "roles/tenant/templates/compose.yml.j2"),
                                                                 "dest": f"{out}/compose.yml", "mode": "0600"}},
            {"name": "Caddyfile", "ansible.builtin.template": {"src": str(ROOT / "roles/stack/templates/Caddyfile.j2"),
                                                              "dest": f"{out}/Caddyfile", "mode": "0600"}},
            {"name": "Control", "ansible.builtin.copy": {"dest": f"{out}/control", "content": "{{ control }}", "mode": "0600"}}]}]
        out.mkdir()
        (d / "play.yml").write_text(yaml.safe_dump(play, sort_keys=False))
        with os.fdopen(os.open(d / "vars.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump({"tenant_inputs": mt.VARS, "fixture_root": str(d / "fixtures"), "control": JINJA,
                       "edge_secrets": FIXTURE_VALUES, "ansible_python_interpreter": sys.executable}, f)
        env = child_env({"ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_INVENTORY": str(instance.inventory_file()),
                         "ANSIBLE_FILTER_PLUGINS": f"{ROOT / 'filter_plugins'}:{d / 'filters'}",
                         "ANSIBLE_COLLECTIONS_PATH": str(ROOT / "collections"), "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "false"})
        r = run(ansible_playbook(), "-c", "local", str(d / "play.yml"), "-e", f"@{d / 'vars.json'}", env=env, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((out / "control").read_text(), "62615533 yes ")  # a trusted var is a template
        self.assertIn(f"JINJA='{JINJA}'\n", (out / "ok-api.env").read_text())
        self.assertIn(f"    mem_limit: {JINJA}\n", (out / "compose.yml").read_text())
        self.assertIn(f"@mcp path /{JINJA} /.well-known/oauth-protected-resource/{JINJA}\n", (out / "Caddyfile").read_text())
        for name in ("ok-api.env", "compose.yml", "Caddyfile"):
            self.assertNotIn("62615533", (out / name).read_text().replace(str(d), ""), name)


# ---------- with a daemon ----------

ADOPTED, LINK = "edge_ok-data", ("edge_core-smtp", "172.16.201.48/28", "172.16.201.48/29")


def container(project, service):
    cid = run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}",
              "--filter", f"label=com.docker.compose.service={service}").stdout.split()
    return json.loads(run("docker", "inspect", cid[0], check=True).stdout)[0] if cid else None


def standin_override(tenant):
    """Stand-ins sleep under an init and report healthy; the role's `up` reads this file from the project directory."""
    return {"services": {s["name"]: {"entrypoint": ["sleep", "86400"], "init": True,
                                     "healthcheck": {"test": ["CMD", "true"], "interval": "2s"}}
                         for s in tenant["services"] if not s["profile"]}}


@unittest.skipUnless(REQUIRE or (docker_ready() and ansible_playbook() and can_be_root()),
                     "a Docker daemon, ansible-playbook and root (or sudo -n) are required")
class Stack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.edge = cls.dir / "edge"
        cls.model = standin_fixtures(cls.dir / "fixtures", broken=("ok-mcp",))
        cls.fixture_values = dict(FIXTURE_VALUES)
        cls.clean()
        run("docker", "network", "create", "--subnet", LINK[1], "--ip-range", LINK[2], LINK[0], check=True)
        for t in cls.model["tenants"]:
            d = cls.edge / "tenants" / t["name"]
            d.mkdir(parents=True)
            (d / "compose.override.yml").write_text(yaml.safe_dump(standin_override(t)))
        cls.first = run_role(cls.dir / "work", cls.edge, cls.model, cls.fixture_values)
        if cls.first[0] != 2:
            print(f"\nfirst role run (rc {cls.first[0]}):\n{cls.first[1]}", file=sys.stderr)

    @classmethod
    def clean(cls):
        for t in ("ok", "ok-mcp", "ok-files"):
            run("docker", "compose", "-p", t, "down", "-v", "--remove-orphans")
        run("docker", "volume", "rm", ADOPTED)
        run("docker", "network", "rm", LINK[0])

    @classmethod
    def tearDownClass(cls):
        cls.clean()
        remove_tree(cls.dir)

    def running(self, tenant):
        for s in tenant_of(self.model, tenant)["services"]:
            if s["profile"]:
                continue
            c = container(tenant, s["name"])
            if not c or not c["State"]["Running"] or c["State"].get("Health", {}).get("Status", "healthy") != "healthy":
                return False
        return True

    def started(self):
        return {s["name"]: container(t["name"], s["name"])["State"]["StartedAt"] for t in self.model["tenants"]
                for s in t["services"] if not s["profile"] and t["name"] != "ok-mcp"}

    def test_a_broken_tenant_does_not_stop_the_others(self):
        rc, out = self.first
        self.assertEqual(rc, 2, out)
        self.assertEqual(failed_tenants(out), ["ok-mcp"], out)
        self.assertTrue(self.running("ok"), out)
        self.assertTrue(self.running("ok-files"), out)
        self.assertIsNone(container("ok-mcp", "ok-mcp-app"))
        for value in FIXTURE_LONG_VALUES:
            self.assertNotIn(value, out)

    def test_the_adopted_volume_is_created_by_the_role(self):
        self.assertEqual(run("docker", "volume", "inspect", ADOPTED).returncode, 0)
        self.assertTrue(self.running("ok"))

    def test_hardening_of_the_running_containers(self):
        for tenant in ("ok", "ok-files"):
            for s in tenant_of(self.model, tenant)["services"]:
                if s["profile"]:
                    continue
                with self.subTest(s["name"]):
                    c = container(tenant, s["name"])
                    uid = run("docker", "exec", c["Id"], "id", "-u", check=True).stdout.strip()
                    self.assertNotEqual(uid, "0")
                    h = c["HostConfig"]
                    self.assertIs(h["ReadonlyRootfs"], True)
                    self.assertIn("ALL", h["CapDrop"])
                    self.assertIn("no-new-privileges:true", h["SecurityOpt"])
                    for bindings in (h.get("PortBindings") or {}).values():
                        self.assertEqual({b["HostIp"] for b in bindings}, {"127.0.0.1"})
        api = container("ok-files", "ok-files-api")
        key = run("docker", "exec", "-u", "10001", api["Id"], "cat", "/smtp-tls/server.key", check=True).stdout
        self.assertEqual(key, self.fixture_values["ok_files_smtp_tls_server_key"])
        nets = api["NetworkSettings"]["Networks"]
        self.assertEqual(nets["ok-files_ok-files"]["IPAddress"], "172.16.201.42")
        self.assertEqual(nets[LINK[0]]["IPAddress"], "172.16.201.58")

    def test_file_change_restarts_only_that_service(self):
        record = self.edge / "tenants/ok-files/ok-files-api.files.applied.sha256"
        before = self.started()
        rc, out = run_role(self.dir / "work", self.edge, self.model, self.fixture_values)
        self.assertEqual((rc, failed_tenants(out)), (2, ["ok-mcp"]), out)
        self.assertEqual(self.started(), before, "nothing changed, so nothing restarts")
        key = "-----BEGIN X-----\nBBBB\n-----END X-----\n"
        self.fixture_values["ok_files_smtp_tls_server_key"] = key
        rc, out = run_role(self.dir / "work", self.edge, self.model, self.fixture_values)
        self.assertEqual((rc, failed_tenants(out)), (2, ["ok-mcp"]), out)
        after = self.started()
        self.assertEqual({n for n in after if after[n] != before[n]}, {"ok-files-api"}, out)
        self.assertTrue(self.running("ok-files"))
        cmd, env = as_root(["cat", str(record)], {})
        self.assertEqual(run(*cmd, env=env, check=True).stdout.strip(),
                         hashlib.sha256((self.fixture_values["ok_files_smtp_tls_server_crt"] + key).encode()).hexdigest())


# ---------- scripts/check-instance.sh --start-images (scripts/check_instance.py) ----------
check_instance = _load("check_instance", "scripts/check_instance.py")


class StartImagesFiles(unittest.TestCase):
    """A tenant's secret files get their uid and mode through `install` from an owner-only staged copy: under sudo -n when
    not root (a CI runner), directly as root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "bin").mkdir()
        self.log = self.tmp / "argv"
        for name in ("sudo", "install"):  # record the call and the staged copy's mode; the copy itself is not made
            fake = self.tmp / "bin" / name
            fake.write_text(f'#!/bin/sh\necho "{name} $* staged=$(stat -c %a "$(eval echo \\${{$(($#-1))}})")" >> {self.log}\n')
            fake.chmod(0o755)

    def install(self, euid):
        dst = self.tmp / "files/api/server.key"
        dst.parent.mkdir(parents=True)
        env = child_env({"PATH": f"{self.tmp / 'bin'}:/usr/bin:/bin"})
        with unittest.mock.patch.object(check_instance.os, "geteuid", return_value=euid), \
                unittest.mock.patch.object(check_instance, "child_env", return_value=env):
            check_instance.install_secret_file(dst, "-----BEGIN X-----\n", 10001, "0400")
        self.assertEqual(sorted(p.name for p in dst.parent.iterdir()), [], "the staged copy is removed")
        return self.log.read_text().split("\n")[0], str(dst)

    def test_not_root_goes_through_sudo_n(self):
        line, dst = self.install(1001)
        self.assertRegex(line, rf"^sudo -n install -o 10001 -g 10001 -m 0400 \S+ {re.escape(dst)} staged=600$")

    def test_root_installs_directly(self):
        line, dst = self.install(0)
        self.assertRegex(line, rf"^install -o 10001 -g 10001 -m 0400 \S+ {re.escape(dst)} staged=600$")


@unittest.skipUnless(REQUIRE or docker_ready(), "a Docker daemon is required")
class StartImages(unittest.TestCase):
    """A tenant counts as started only when every service runs with no restart after the settle period: a service with
    no healthcheck that exits and restarts fails, whatever `up --wait` returned."""

    def project(self, name, entrypoint):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "compose.yml").write_text(yaml.safe_dump({"services": {"svc": {
            "image": STANDIN, "entrypoint": entrypoint, "restart": "unless-stopped", "healthcheck": {"disable": True}}}}))
        compose = ["docker", "compose", "-p", f"start-images-test-{name}-{os.getpid()}", "-f", str(d / "compose.yml")]
        self.addCleanup(run, *compose, "down", "-v", "--remove-orphans")
        return compose

    def test_a_crash_loop_without_a_healthcheck_fails(self):
        problems = check_instance.start(self.project("crash", ["sh", "-c", "sleep 1; exit 1"]))
        self.assertEqual(len(problems), 1, problems)
        self.assertRegex(problems[0], r"^svc: (restarting|exited|running), [1-9]\d* restarts?$")

    def test_a_steady_service_passes(self):
        self.assertEqual(check_instance.start(self.project("steady", ["sleep", "86400"])), [])

    def mixed(self, name, check):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        svc = {"image": STANDIN, "entrypoint": ["sleep", "86400"], "restart": "unless-stopped"}
        (d / "compose.yml").write_text(yaml.safe_dump({"services": {
            "plain": {**svc, "healthcheck": {"disable": True}},
            "checked": {**svc, "healthcheck": {"test": ["CMD-SHELL", check], "interval": "2s", "retries": 2}}}}))
        compose = ["docker", "compose", "-p", f"start-images-test-{name}-{os.getpid()}", "-f", str(d / "compose.yml")]
        self.addCleanup(run, *compose, "down", "-v", "--remove-orphans")
        return compose

    def test_a_project_mixing_both_kinds_waits_for_the_healthcheck(self):
        self.assertEqual(check_instance.start(self.mixed("mixed", "exit 0")), [])

    def test_a_failing_healthcheck_beside_a_plain_service_fails(self):
        self.assertEqual(check_instance.start(self.mixed("unhealthy", "exit 1")), ["checked: running, 0 restarts, unhealthy"])


class StartWithoutWait(unittest.TestCase):
    """start() never asks Compose to wait: some Compose versions fail `up --wait` for a project in which no service has a
    healthcheck ("has no healthcheck configured"), others pass it. A fake docker on PATH behaves as the failing ones."""

    def test_up_without_wait_and_the_state_read_back(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "bin").mkdir()
        log = tmp / "argv"
        state = {"State": {"Status": "running"}, "RestartCount": 0, "Name": "/p-svc-1",
                 "Config": {"Labels": {"com.docker.compose.service": "svc"}}}
        fake = tmp / "bin/docker"
        fake.write_text(f"""#!/bin/sh
echo "$*" >> {log}
case "$*" in
  *--wait*) echo "container p-svc-1 has no healthcheck configured" >&2; exit 1 ;;
  *" ps -aq"*) echo cid1 ;;
  "inspect cid1") echo '{json.dumps([state])}' ;;
esac
""")
        fake.chmod(0o755)
        env = child_env({"PATH": f"{tmp / 'bin'}:/usr/bin:/bin"})
        with unittest.mock.patch.object(check_instance, "child_env", return_value=env), \
                unittest.mock.patch.object(check_instance, "SETTLE_SECONDS", 0):
            problems = check_instance.start(["docker", "compose", "-p", "p", "-f", str(tmp / "compose.yml")])
        calls = log.read_text()
        self.assertEqual(problems, [], calls)
        self.assertNotIn("--wait", calls)
        self.assertIn(f"compose -p p -f {tmp / 'compose.yml'} up -d\n", calls)


class StartSkip(unittest.TestCase):
    """`--start-skip <tenant>=<reason>`: the caller exempts a tenant from --start-images; it is reported as SKIP with the
    reason, never counted as passed, and an unknown tenant or an empty reason is a usage error."""

    def check(self, *args):
        return run("bash", str(ROOT / "scripts/check-instance.sh"), str(tenant_test_vars.EXAMPLE), *args, timeout=900)

    def test_an_unknown_tenant_or_an_empty_reason_is_a_usage_error(self):
        for arg, said in (("no-such-tenant=a reason", "no tenant no-such-tenant"), ("ok=", "<tenant>=<reason>"),
                          ("=a reason", "<tenant>=<reason>"), ("ok", "<tenant>=<reason>")):
            with self.subTest(arg):
                r = self.check("--start-images", "--start-skip", arg)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(said, r.stderr)
                self.assertNotIn("PASS", r.stdout)

    @unittest.skipUnless(REQUIRE or docker_ready(), "a Docker daemon is required")
    def test_a_skipped_tenant_is_a_skip_with_its_reason_and_never_a_pass(self):
        names = [t["name"] for t in tenant_model.build(*_example_model())["tenants"]]
        skips = [a for n in names for a in ("--start-skip", f"{n}=it needs a step before its first start")]
        r = self.check("--start-images", "--require-docker", "--require-rules", *skips)
        for n in names:
            self.assertIn(f"SKIP: start images: {n}: it needs a step before its first start (--start-skip)\n", r.stdout)
        self.assertNotIn("pinned images are healthy", r.stdout)  # no tenant started: nothing passed
        self.assertNotRegex(r.stdout, r"(?m)^  PASS: ")
        self.assertNotIn("did not start", r.stdout)  # --require-rules does not turn an asked-for skip into a failure
        self.assertNotRegex(r.stdout, r"(?m)^FAIL: start images")


CORE_PROJECT = "edge"  # compose.yml.j2's project name: the test refuses a host that already runs one
SWITCHES = {"backup_remote_enabled": False, "pgbackrest_repo_enabled": False, "edge_sites": [], "edge_monitors": []}


def apt_candidate(package):
    """The runner's apt candidate: versions.yml pins the edge's release, which another Ubuntu does not carry."""
    out = run("apt-cache", "policy", package).stdout
    return next((line.split(":", 1)[1].strip() for line in out.splitlines() if line.strip().startswith("Candidate:")), "")


def root_run(cmd, home: Path):
    """cmd as root with its own HOME: root's ~/.docker or ~/.ansible in the shared test HOME breaks later non-root runs."""
    full, env = as_root(cmd, {"HOME": str(home)})
    return run(*full, env=env, timeout=600)


CI_CADDY_DOCKERFILE = ROOT / "roles/stack/files/caddy/Dockerfile"  # the context ci.yml's caddy-image job builds


def ci_caddy_build():
    """The run script of ci.yml's one step that builds Caddy."""
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    (script,) = [s["run"] for j in jobs.values() for s in j.get("steps", []) if "docker build" in s.get("run", "")]
    return script


def ci_caddy_build_args():
    """{BUILD_ARG: pin} as that step passes them: each key of its loop, upper-cased, with versions.yml's value."""
    pins = yaml.safe_load(instance.core_versions().read_text())
    keys = re.search(r"(?m)^for k in ([a-z_ ]+); do$", ci_caddy_build()).group(1).split()
    return {k.upper(): str(pins[k]) for k in keys}


def ci_caddy_role_name():
    """The second name that step gives the image, with the pins in place: the one the role's compose file must ask for."""
    pins = yaml.safe_load(instance.core_versions().read_text())
    script = ci_caddy_build()
    for line in ('commit="$(scripts/pin.sh caddy_ratelimit_commit)"', 'role="edge-caddy:$(scripts/pin.sh caddy_version)-${commit:0:12}"',
                 'docker build "${args[@]}" -t edge-caddy:ci -t "$role" roles/stack/files/caddy',
                 'docker save -o "$RUNNER_TEMP/edge-caddy.tar" edge-caddy:ci "$role"'):
        if line not in script.splitlines():
            raise AssertionError(f"ci.yml's Caddy build no longer has the line: {line}")
    return f"edge-caddy:{pins['caddy_version']}-{pins['caddy_ratelimit_commit'][:12]}"


def run_core(work: Path, edge_root: Path, home: Path, args=()):
    """site.yml's secrets and model pre_tasks, then the stack role, on this host as root; returns (rc, output)."""
    site = next(p for p in yaml.safe_load((ROOT / "playbooks/site.yml").read_text()) if "hosts" in p)
    pre = [t for t in site["pre_tasks"] if t["name"] in ("Load secrets", "Tenant registry", "Tenant model")]
    (work / "playbooks").mkdir(parents=True)
    (work / "playbooks/group_vars").symlink_to(ROOT / "playbooks/group_vars")
    (work / "scripts").symlink_to(ROOT / "scripts")  # the role reads {{ playbook_dir }}/../scripts
    play = [{"name": "Core", "hosts": "edge", "pre_tasks": pre, "roles": ["stack"]}]
    (work / "playbooks/core.yml").write_text(yaml.safe_dump(play, sort_keys=False))
    extra = {"edge_root": str(edge_root), "ansible_connection": "local", "ansible_python_interpreter": sys.executable,
             "python3_yaml_package_version": apt_candidate("python3-yaml"),
             "caddy_test_bind": "127.0.0.1"}  # host networking on a CI runner that itself listens on 127.0.0.2:443
    (work / "vars.json").write_text(json.dumps(extra))
    env = tenant_test_vars.instance_env({
        "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_ROLES_PATH": str(ROOT / "roles"),
        "ANSIBLE_FILTER_PLUGINS": str(ROOT / "filter_plugins"), "ANSIBLE_COLLECTIONS_PATH": str(ROOT / "collections"),
        "ANSIBLE_INVENTORY": str(instance.instance_dir() / "inventory/hosts.yml"),
        "SOPS_AGE_KEY_FILE": str(tenant_test_vars.EXAMPLE / "secrets/test-age-key.txt"),
        "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "false", "HOME": str(home)})
    cmd, full_env = as_root([ansible_playbook(), str(work / "playbooks/core.yml"), "-e", f"@{work / 'vars.json'}",
                             "--skip-tags", "public_names", *args], env)
    r = run(*cmd, env=full_env, cwd=ROOT, timeout=1800)
    return r.returncode, r.stdout + r.stderr


def core_containers():
    """{service: (state, health, restarts, started_at)} of the core project's containers."""
    ids = run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={CORE_PROJECT}").stdout.split()
    out = {}
    for cid in ids:
        info = json.loads(run("docker", "inspect", cid).stdout)[0]
        st = info["State"]
        out[info["Config"]["Labels"]["com.docker.compose.service"]] = (
            st["Status"], st.get("Health", {}).get("Status"), info["RestartCount"], st["StartedAt"])
    return out


def unhealthy_logs():
    """The last log lines of every core container not running healthy: a failed start shows its cause."""
    out = []
    for cid in run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={CORE_PROJECT}").stdout.split():
        info = json.loads(run("docker", "inspect", cid).stdout)[0]
        st = info["State"]
        if st["Status"] != "running" or st.get("Health", {}).get("Status", "healthy") != "healthy":
            logs = run("docker", "logs", "--tail", "60", cid)
            out.append(f"\n--- {info['Name']} ({st['Status']}, exit {st['ExitCode']}) ---\n{logs.stdout}{logs.stderr}")
    return "".join(out)


@unittest.skipIf(tenant_test_vars.HOME, "the core with every switch off: runs on examples/instance")
@unittest.skipUnless(REQUIRE or (docker_ready() and ansible_playbook() and can_be_root()),
                     "a Docker daemon, ansible-playbook and root (or sudo -n) are required")
class Core(unittest.TestCase):
    def test_core_starts_healthy_with_every_switch_off(self):
        v = {}
        for f in sorted(instance.vars_dir().glob("*.yml")):
            v.update(yaml.safe_load(f.read_text()) or {})
        self.assertEqual({k: v.get(k) for k in SWITCHES}, SWITCHES)
        taken = run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={CORE_PROJECT}").stdout.strip()
        self.assertEqual(taken, "", f"this host already runs a compose project {CORE_PROJECT}: not touching it")
        d = Path(tempfile.mkdtemp())
        home = d / "root-home"
        home.mkdir()
        self.addCleanup(remove_tree, d)
        if run("dpkg", "--get-selections", "python3-yaml").stdout.split()[1:] != ["hold"]:  # the role holds it: undo that
            self.addCleanup(root_run, ["apt-mark", "unhold", "python3-yaml"], home)
        compose = d / "edge/compose.yml"
        self.addCleanup(lambda: root_run(["docker", "compose", "-p", CORE_PROJECT, "down", "-v", "--remove-orphans"], home))
        rc, out = run_core(d / "work", d / "edge", home, ("--skip-tags", "caddy_build") if CADDY_LOADED else ())
        self.assertEqual(rc, 0, out[-20000:] + unhealthy_logs())
        self.assertEqual(root_run(["cat", str(d / "edge/caddy/Dockerfile")], home).stdout, CI_CADDY_DOCKERFILE.read_text())
        caddy = yaml.safe_load(root_run(["cat", str(compose)], home).stdout)["services"]["caddy"]
        self.assertEqual(caddy["build"], {"context": "./caddy", "args": ci_caddy_build_args()})
        self.assertEqual(caddy["image"], ci_caddy_role_name())
        services = set(root_run(["docker", "compose", "-f", str(compose), "config", "--services"], home).stdout.split())
        self.assertEqual(services, {"headscale", "caddy", "gatus", "ntfy", "lldap", "authelia", "beszel"})
        # No one has logged in through SSO here: the hub gets its provider and trusted proxy, and no identity link.
        self.assertIn("provider: updated; proxy: updated; links: deleted 0", out)
        self.assertIn("no SSO subject for the Beszel owner yet", out)
        first = core_containers()
        time.sleep(30)  # a crash loop shows as a new StartedAt or a restart count
        second = core_containers()
        self.assertEqual(set(second), services, second)
        for name, (state, health, restarts, started) in second.items():
            with self.subTest(name):
                self.assertEqual(state, "running", second)
                self.assertIn(health, ("healthy", None) if name == "gatus" else ("healthy",), second)
                self.assertEqual((restarts, started), first[name][2:], (first, second))


def _example_model():
    inst = tenant_test_vars.EXAMPLE
    return tenant_model.load_vars(*instance.edge_vars_files(inst)), inst


if __name__ == "__main__":
    unittest.main()

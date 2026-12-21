#!/usr/bin/env python3
"""A plan (site.yml --check) must not change the edge: anything Ansible could load from it that this walk cannot judge fails.
Fake-docker classes need root; TENANT_STACK_TEST_REQUIRE_DOCKER=1 turns their skip into a failure."""
import ast
import configparser
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import jinja2
import jinja2.nodes
import yaml

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "scripts/plan-report.py"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ts = _load("tenant_stack_test", "scripts/tenant-stack-test.py")
import instance  # noqa: E402  (scripts/ is on sys.path through tenant-stack-test)
import tenant_test_vars  # noqa: E402
import scratch_checkout  # noqa: E402
from child_env import child_env, isolate, caller_path, patched_environ  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()
EDGE_HOST = next(iter(yaml.safe_load(instance.inventory_file().read_text())["all"]["children"]["edge"]["hosts"]))
COMMAND = re.compile(r"(command|shell|raw|script)$")  # the module name's last part, any collection
INCLUDE_ROLE = re.compile(r"^(ansible\.(builtin|legacy)\.)?(include|import)_role$")
INCLUDE_TASKS = re.compile(r"^(ansible\.(builtin|legacy)\.)?(include|import)_tasks$")
R = "roles/{}/tasks/main.yml".format

# The only tasks a plan runs for real (check_mode: false), each reviewed as read-only; later tasks read their results.
READ_ONLY = {
    (R("base"), "Swap on"): "swapon --show lists active swap",
    (R("stack"), "Render policy without its tests block"): "on the controller: hujson2json.py prints JSON",
    (R("stack"), "Staging VM node, as headscale knows it"): "headscale nodes list",
    (R("stack"), "Images of the existing SSO containers"): "docker ps and docker inspect",
    (R("stack"), "Authelia configuration, on disk and as applied"): "cat and sha256sum",
    (R("stack"), "LDAPS certificate, on disk and as applied"): "cat and sha256sum",
    (R("stack"), "Public half of the Beszel hub key"): "on the controller: ssh-keygen -y prints the public key",
    (R("stack"), "Headscale nodes, for the Beszel pull systems"): "headscale nodes list",
    (R("stack"), "Beszel key and systems, on disk and as applied"): "cat and sha256sum",
    (R("stack"), "Does the running Caddy read the Caddyfile on disk?"): "sha256sum inside and outside the container",
    (R("stack"), "Headscale users"): "headscale users list",
    (R("stack"), "Probe the certificates"): "tls-check.py: TLS handshakes only",
    (R("stack"), "Every site presents a publicly trusted certificate"): "tls-check.py: TLS handshakes only",
    (R("stack"), "Headscale answers over HTTPS"): "curl GET",
    (R("stack"), "Egress addresses as seen from outside"): "curl GET to ipify",
    (R("stack"), "Caddy TLS/ACME log lines"): "compose ps and logs, a GET of Caddy's admin API",
    (R("stack"), "The portal answers on its public name"): "curl GET",
    (R("stack"), "The portal's discovery names its public issuer exactly"): "curl GET",
    ("roles/tenant/tasks/tenant.yml", "Adopted volumes, as Docker knows them"): "docker volume inspect",
    ("roles/tenant/tasks/tenant.yml", "Secret files, on disk and as applied"): "cat and sha256sum",
    (R("tailscale"), "Current tailscale state"): "tailscale status",
    (R("tailscale"), "Edge tailnet addresses"): "tailscale ip",
    (R("backup"), "Restore-test public key"): "age-keygen -y prints the public key",
    (R("backup"), "Backup host node, as headscale knows it"): "headscale nodes list",
    (R("pgbackrest_repo"), "Database host node, as headscale knows it"): "headscale nodes list",
    (R("deploy_key"), "Existing deploy keys"): "headscale preauthkeys list",
}
# Skipped in check mode, followed by "Would run: <name>".
MUTATING = {
    (R("base"), "Activate swap"),
    (R("stack"), "Build the Caddy image (needed to validate the Caddyfile)"),
    (R("stack"), "Back up before the digest change"),
    (R("stack"), "Stop Authelia before the digest change"),
    (R("stack"), "Create the SSO containers and their volumes"),
    (R("stack"), "Start lldap first"),
    (R("stack"), "Ensure lldap's SSO groups, its sso-sub attribute and Authelia's bind account"),
    (R("stack"), "Reconcile each sub between Authelia and lldap"),
    (R("stack"), "Restart Authelia"),
    (R("stack"), "Create the Beszel container and its volume"),
    (R("stack"), "Restart Beszel"),
    (R("stack"), "The Beszel owner's SSO subject"),  # reads only, but the installed script may predate `sub`
    (R("stack"), "Beszel's OIDC provider and the owner's subject link"),
    (R("stack"), "Restart Caddy"),
    (R("stack"), "Create missing headscale users"),
    (R("stack"), "Restart Caddy to restart issuance"),
    ("roles/tenant/tasks/retire.yml", "Bring down tenants that left the registry"),
    ("roles/tenant/tasks/tenant.yml", "Create an adopted volume that is missing"),
    ("roles/tenant/tasks/tenant.yml", "Restart a service whose secret files changed"),
    (R("tailscale"), "Mint pre-auth key"),
    (R("tailscale"), "Tailscale up"),
    (R("deploy_key"), "Mint"),
    (R("deploy_key"), "Expire superseded deploy keys"),
}
# Read-only checks of a restart that check mode skips: skipped with it, no debug of their own.
AFTER_A_SKIPPED_RESTART = {
    (R("stack"), "Authelia answers after the restart"),
    (R("stack"), "Beszel answers after the restart"),
    (R("stack"), "Caddy now reads the Caddyfile on disk"),
    ("roles/tenant/tasks/tenant.yml", "The restarted service is up and healthy"),
}
# The command module never runs these in check mode and reports changed exactly when `creates` is missing.
CREATES = {(R("base"), "Swapfile"): "creates: /swapfile", (R("backup"), "Restore-test identity"): "creates: the key file"}
# Modules that read a result check mode leaves empty: skipped with what they depend on.
DEPENDENT_MODULES = {(R("deploy_key"), "Encrypt into the instance (recipients come from its .sops.yaml)")}
# A failed run's guard on a result check mode leaves empty: the guard is skipped with the run.
GUARDS = {(R("stack"), "Stop on a failed lldap ensure"), (R("stack"), "Stop on a failed sub reconcile"),
          (R("stack"), "Stop on a failed Beszel owner subject read"), (R("stack"), "Stop on a failed Beszel setup")}


def walk(tasks):
    for t in tasks or []:
        if isinstance(t, dict):
            yield t
            for key in ("block", "rescue", "always"):
                yield from walk(t.get(key))


def yaml_files(d):
    return sorted(f for pattern in ("*.yml", "*.yaml") for f in d.rglob(pattern))


TASK_LISTS = ("pre_tasks", "tasks", "post_tasks", "handlers")


ROLE_DIRS = ("tasks", "handlers", "defaults", "vars", "meta")
ROLE_DATA = ROLE_DIRS + ("templates", "files")
CONDITIONS = ("when", "changed_when", "failed_when", "until")
# Code Ansible may load from a reached role or a plugin path ansible.cfg names; a new file fails until reviewed here.
REVIEWED_CODE = {
    "filter_plugins/tenant.py": "filters run on the controller and return data from scripts/tenant_model.py, which only reads",
}
# Not searched for `roles` directories: Ansible resolves site.yml's roles only from roles_path and the playbook directory.
NOT_SEARCHED = {".git": "git's own data", ".ansible": "ansible-lint's cache, git-ignored",
                "collections": "the pinned collections; their roles are reached only by fully qualified names"}
IMPORT_PLAYBOOK = re.compile(r"^(ansible\.(builtin|legacy)\.)?import_playbook$")
# ansible.cfg as the walk assumes it; any other section, key or value fails.
ANSIBLE_CFG = {
    ("defaults", "inventory"): str(instance.inventory_file(Path(instance.DEFAULT))), ("defaults", "roles_path"): "roles",
    ("defaults", "filter_plugins"): "filter_plugins", ("defaults", "collections_path"): "collections",
    ("defaults", "stdout_callback"): "default", ("defaults", "callback_result_format"): "yaml",
    ("defaults", "interpreter_python"): "/usr/bin/python3", ("defaults", "host_key_checking"): "True",
    ("defaults", "retry_files_enabled"): "False", ("defaults", "forks"): "5", ("defaults", "display_args_to_stdout"): "False",
    ("ssh_connection", "pipelining"): "True",
    ("ssh_connection", "ssh_args"): "-o ControlMaster=auto -o ControlPersist=60s -o ServerAliveInterval=15 -o IdentitiesOnly=yes",
}
# Lookup plugins that only read on the controller; any other lookup, query or with_<plugin> fails.
READ_ONLY_LOOKUPS = {"env", "file", "fileglob", "first_found", "template", "vars", "varnames", "dict", "items", "list",
                     "indexed_items", "nested", "sequence", "subelements", "together"}
# Each reviewed file and repo-local module it imports: allowed imports, and functions where the banned calls are allowed.
CODE_RULES = {
    "filter_plugins/tenant.py": {"imports": {"sys", "pathlib", "ansible.errors", "tenant_model"}, "call_sites": {}},
    "scripts/tenant_model.py": {"imports": {"argparse", "atexit", "contextlib", "functools", "ipaddress", "json", "os",
                                            "posixpath", "re", "select", "subprocess", "sys", "threading", "time",
                                            "collections.abc", "pathlib", "jinja2", "yaml", "core_secret_keys", "jsonschema",
                                            "jsonschema.exceptions", "referencing", "referencing.exceptions",
                                            "referencing.jsonschema", "instance"},
                                # The match child: started and fed in search, stopped in stop, each only by its own process.
                                "call_sites": {"_Matcher.stop": {"os.getpid"},
                                               "_Matcher.search": {"os.getpid", "subprocess.Popen", "subprocess.PIPE",
                                                                   "subprocess.DEVNULL"}}},
    "scripts/core_secret_keys.py": {"imports": set(), "call_sites": {}},
    "scripts/instance.py": {"imports": {"os", "pathlib"}, "call_sites": {"instance_dir": {"os.environ"}, "extra_vars_file": {"os.environ"},
                                                                  "external_example": {"os.environ"}}},
}
BANNED_MODULES = {"os", "subprocess", "socket", "shutil", "importlib"}
BANNED_NAMES = {"eval", "exec", "__import__", "__builtins__"}
# `.replace` with one argument is Path's move; str.replace always takes two.
WRITE_METHODS = {"write_text", "write_bytes", "mkdir", "unlink", "rename", "touch", "chmod", "rmdir", "symlink_to", "hardlink_to",
                 "link_to"}


LOOKUP_CALL = re.compile(r"\b(lookup|query|q)\s*\(")
LITERAL_ARG = re.compile(r"\s*(['\"])([^'\"]*)\1\s*[,)]")


class Opaque:
    """A !vault (ciphertext) or !unsafe (never templated) value: nothing in it is evaluated as Jinja."""


class SettingsLoader(yaml.SafeLoader):
    pass


for _tag in ("!vault", "!unsafe"):
    SettingsLoader.add_constructor(_tag, lambda loader, node: Opaque())


def expressions_set(args):
    """load_vars evaluates the SOPS values unless `expressions` is absent or `ignore`."""
    if isinstance(args, dict):
        return args.get("expressions", "ignore") != "ignore"
    found = re.search(r"\bexpressions=(\S+)", args) if isinstance(args, str) else None
    return bool(found) and found.group(1) != "ignore"


def defaults_set_expressions(defaults):
    for d in defaults if isinstance(defaults, list) else [defaults]:
        if isinstance(d, dict) and any((str(k).endswith("sops.load_vars") or str(k).startswith("group/")) and expressions_set(v)
                                       for k, v in d.items()):
            return True
    return False


def lookup_problems(text, expression=False, lexical=True):
    """Lookups that do more than read: every lookup( query( q( in a YAML string, as Ansible may evaluate it bare, and Jinja's."""
    if not isinstance(text, str):
        return []
    found = []
    for call in LOOKUP_CALL.finditer(text) if lexical else []:
        arg = LITERAL_ARG.match(text, call.end())
        if not arg:
            found.append(f"{call.group(1)}( without a literal plugin name, so the lookup cannot be judged")
        elif not read_only_lookup(arg.group(2)):
            found.append(f"lookup plugin {arg.group(2)} is not on the read-only list")
    if not (expression or templated(text)):
        return found
    try:
        tree = jinja2.Environment().parse("{{ (" + text + ") }}" if expression else text)
    except jinja2.TemplateSyntaxError:
        return found + ["a string the walk cannot parse as Jinja, so its lookups cannot be judged"]
    called = set()
    for call in tree.find_all(jinja2.nodes.Call):
        if isinstance(call.node, jinja2.nodes.Name) and call.node.name in ("lookup", "query", "q"):
            called.add(id(call.node))
            first = call.args[0] if call.args else None
            if not (isinstance(first, jinja2.nodes.Const) and isinstance(first.value, str)):
                found.append(f"{call.node.name}() with a plugin name that cannot be judged statically")
            elif not read_only_lookup(first.value):
                found.append(f"lookup plugin {first.value} is not on the read-only list")
    found += [f"{n.name} used other than as a call (lookup)" for n in tree.find_all(jinja2.nodes.Name)
              if n.name in ("lookup", "query", "q") and id(n) not in called]
    return found


def read_only_lookup(name):
    for prefix in ("ansible.builtin.", "ansible.legacy."):
        name = name.removeprefix(prefix)
    return name in READ_ONLY_LOOKUPS


def code_problems(root, rel, rules):
    """Imports outside the file's allow-list, and writes, processes, sockets or dynamic code outside its call sites."""
    f = root / rel
    tree = ast.parse(f.read_text(), filename=rel)
    out, local = [], []

    defined = []

    def visit(node, fn):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            outer = [*node.decorator_list, *(node.bases + node.keywords if isinstance(node, ast.ClassDef) else [node.args])]
            for child in outer:  # evaluated where the definition stands, not inside it
                visit(child, fn)
            fn = f"{fn}.{node.name}" if fn else node.name
            defined.append((fn, node.lineno))
            for child in node.body + ([node.returns] if getattr(node, "returns", None) else []):
                visit(child, fn)
            return
        line = f"{rel}:{getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Import):
            out.extend(f"{line}: import {a.name} as {a.asname} hides the module from the call check" for a in node.names
                       if a.asname and a.name.split(".")[0] in BANNED_MODULES)
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in BANNED_MODULES:
            out.append(f"{line}: from {node.module} import ... hides the module from the call check")
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [("." * node.level) + (node.module or "")]
            for name in names:
                if name not in rules["imports"]:
                    out.append(f"{line}: import {name} is not allowed")
                else:
                    top = name.split(".")[0]
                    local.extend(str(m.relative_to(root)) for d in (f.parent, root / "scripts")
                                 for m in (d / f"{top}.py", d / top / "__init__.py") if m.is_file())
        else:
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in BANNED_MODULES
                    and f"{node.value.id}.{node.attr}" not in rules["call_sites"].get(fn, set())):
                out.append(f"{line}: {node.value.id}.{node.attr} is not allowed")
            elif isinstance(node, ast.Name) and node.id in BANNED_NAMES:
                out.append(f"{line}: {node.id} is not allowed")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and (
                    node.func.attr in WRITE_METHODS or node.func.attr == "replace" and len(node.args) == 1 and not node.keywords):
                out.append(f"{line}: .{node.func.attr}() writes")
            elif isinstance(node, ast.Call) and (isinstance(node.func, ast.Name) and node.func.id == "open"
                                                 or isinstance(node.func, ast.Attribute) and node.func.attr == "open"):
                at = 1 if isinstance(node.func, ast.Name) else 0
                mode = next((k.value for k in node.keywords if k.arg == "mode"), node.args[at] if len(node.args) > at else None)
                if mode is not None and not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                                             and not set(mode.value) & set("wax+")):
                    out.append(f"{line}: open() for writing, or with a mode that cannot be judged statically")
        for child in ast.iter_child_nodes(node):
            visit(child, fn)

    visit(tree, None)
    names = [name for name, _ in defined]
    out += [f"{rel}:{n}: {name} is defined more than once, so its call-site exception is ambiguous"
            for name, n in defined if name in rules["call_sites"] and names.count(name) > 1]
    return out, local


def templated(value):
    return "{{" in str(value) or "{%" in str(value)


def site_tasks(root, inst):
    """Fails closed: a file, role, include or value the walk cannot read or resolve is a problem, never a skip."""
    root = root.resolve()
    out, problems, roles, seen, queue, playbooks = [], [], set(), set(), [], set()

    def inside(f):
        try:
            return str(f.resolve().relative_to(root))
        except ValueError:
            return None

    def code(d, skip=()):
        for f in sorted(x for x in d.rglob("*") if (x.is_file() or x.is_symlink()) and x.suffix != ".pyc"):
            rel = str(f.relative_to(root))
            if f.relative_to(d).parts[0] not in skip and rel not in REVIEWED_CODE:
                problems.append(f"unreviewed code Ansible may load: {rel}")

    def leaves(value):
        if isinstance(value, dict):
            for k, v in value.items():
                yield k, True
                yield from leaves(v)
        elif isinstance(value, list):
            for v in value:
                yield from leaves(v)
        elif isinstance(value, str):
            yield value, False

    def values(where, key, value):
        if key.startswith("with_") and not read_only_lookup(key[5:]):
            problems.append(f"lookup plugin {key[5:]} ({key}) is not on the read-only list in {where}")
        for leaf, is_key in leaves(value):
            problems.extend(f"{p} in {key} in {where}" for p in lookup_problems(leaf, expression=key in CONDITIONS and not is_key))
        names = [value] if key == "register" else [value.get(k) for k in ("loop_var", "index_var")] if key == "loop_control" else []
        if any(templated(n) for n in names if n is not None):
            problems.append(f"templated {key} cannot be judged statically in {where}")
        for leaf, is_key in leaves(value):
            if is_key and templated(leaf):
                problems.append(f"templated key cannot be judged statically in {where}")
            if not is_key and key not in CONDITIONS and leaf.strip() == "ansible_check_mode":
                problems.append(f"ansible_check_mode set in {key} in {where}")

    def unreadable(d):
        for f in sorted(x for x in d.rglob("*") if x.is_file() or x.is_symlink()):
            rel = str(f.relative_to(root))
            if f.suffix not in (".yml", ".yaml"):
                problems.append(f"file the walk cannot read: {rel}")

    def settings_file(f, label, inventory=False):
        try:
            data = yaml.load(f.read_text(), Loader=SettingsLoader)
        except yaml.YAMLError:
            problems.append(f"YAML the walk cannot read (one document; !vault and !unsafe only): {label}")
            return
        if inventory and isinstance(data, dict) and "plugin" in data:
            problems.append(f"inventory plugin configuration in {label}")
        for key in ("ansible_check_mode", "check_mode"):
            if has_key(data, key):
                problems.append(f"{key} set in {label}")
        for leaf, _ in leaves(data):
            problems.extend(f"{p} in {label}" for p in lookup_problems(leaf))

    def vars_file(f):
        if inside(f) is None:
            problems.append(f"vars file outside the repository: {f}")
            return
        data = yaml.safe_load(f.read_text())
        if has_key(data, "ansible_check_mode"):
            problems.append(f"ansible_check_mode set in {inside(f)}")
        for leaf, _ in leaves(data):
            problems.extend(f"{p} in {inside(f)}" for p in lookup_problems(leaf))

    def add_role(name):
        if name in roles:
            return
        roles.add(name)
        if templated(name) or not (root / "roles" / name).is_dir():
            problems.append(f"role {name} not found")
            return
        for sub in ROLE_DIRS:
            unreadable(root / "roles" / name / sub)
        code(root / "roles" / name, skip=ROLE_DATA)
        for t in sorted(x for x in (root / "roles" / name / "templates").rglob("*") if x.is_file()):
            try:
                text = t.read_text()
            except (OSError, UnicodeDecodeError):
                problems.append(f"template the walk cannot read: {t.relative_to(root)}")
                continue
            problems.extend(f"{p} in {t.relative_to(root)}" for p in lookup_problems(text, lexical=False))
        for sub in ("tasks", "handlers"):
            queue.extend(yaml_files(root / "roles" / name / sub))
        for sub in ("defaults", "vars"):
            for f in yaml_files(root / "roles" / name / sub):
                vars_file(f)
        for meta in (root / "roles" / name / "meta/main.yml", root / "roles" / name / "meta/main.yaml"):
            for dep in ((yaml.safe_load(meta.read_text()) or {}).get("dependencies") or []) if meta.exists() else []:
                dep_name = dep if isinstance(dep, str) else next(iter(dep.values()), None) if isinstance(dep, dict) else None
                if not (isinstance(dep, str) or (isinstance(dep, dict) and set(dep) in ({"role"}, {"name"}))):
                    problems.append(f"role dependency in {meta.relative_to(root)} carries more than its name: {dep_name}")
                add_role(dep if isinstance(dep, str) else dep.get("role", dep.get("name")) if isinstance(dep, dict) else str(dep))

    def scan(f, tasks):
        rel = inside(f)
        if rel is None:
            problems.append(f"task file outside the repository: {f}")
            return
        for t in walk(tasks):
            out.append((rel, t))
            if "check_mode" in t and any(k in t for k in ("block", "rescue", "always")):
                problems.append(f"check_mode on a block in {rel}: {t.get('name')}")
            if any(n.endswith("sops.load_vars") and expressions_set(t[n] if n in t else t.get("action", t.get("local_action")))
                   for n in module_names(t)) or defaults_set_expressions(t.get("module_defaults")):
                problems.append(f"load_vars evaluates the SOPS values, which the walk cannot read, in {rel}: {t.get('name')}")
            if any(templated(n) for n in module_names(t)):
                problems.append(f"templated module name cannot be judged statically in {rel}: {t.get('name')}")
            for key, value in t.items():
                if key in ("block", "rescue", "always", "check_mode"):
                    continue
                values(f"{rel}: {t.get('name')}", key, value)
                if has_key(value, "check_mode"):
                    problems.append(f"check_mode inside {key} in {rel}: {t.get('name')}")
                if has_key(value, "ansible_check_mode") or re.search(r"\bansible_check_mode\s*=", value if isinstance(value, str) else ""):
                    problems.append(f"ansible_check_mode set in {key} in {rel}: {t.get('name')}")
                if INCLUDE_ROLE.match(key):
                    add_role(value if isinstance(value, str) else value["name"])
                elif INCLUDE_TASKS.match(key):
                    path = f.parent / (value if isinstance(value, str) else value.get("file"))
                    if path.exists():
                        queue.append(path)
                    else:
                        problems.append(f"{rel}: included task file {path.name} not found")

    def playbook(path):
        if path.resolve() in playbooks:
            return
        playbooks.add(path.resolve())
        for play in yaml.safe_load(path.read_text()) or []:
            for key, value in play.items():
                if key in TASK_LISTS:
                    continue
                if key == "check_mode" or has_key(value, "check_mode"):
                    problems.append(f"check_mode on the play or in its {key}")
                if key == "module_defaults" and defaults_set_expressions(value):
                    problems.append(f"load_vars evaluates the SOPS values, which the walk cannot read, in the play's {key}")
                if has_key(value, "ansible_check_mode"):
                    problems.append(f"ansible_check_mode set in the play's {key}")
                values(f"the play in {inside(path)}", key, value)
                if IMPORT_PLAYBOOK.match(key):
                    target = path.parent / str(value)
                    if templated(value):
                        problems.append(f"import_playbook cannot be judged statically: {value}")
                    elif target.resolve().parent != (root / "playbooks").resolve():
                        problems.append(f"import_playbook outside playbooks/: {value}")
                    elif not target.is_file():
                        problems.append(f"import_playbook not found: {value}")
                    else:
                        playbook(target)
            for entry in play.get("vars_files") or []:
                candidates = entry if isinstance(entry, list) else [entry]
                if any(templated(c) for c in candidates):
                    problems.append(f"vars_files entry cannot be judged statically: {entry}")
                    continue
                found = [path.parent / str(c) for c in candidates if (path.parent / str(c)).is_file()]
                if not found:
                    problems.append(f"vars_files entry not found: {entry if isinstance(entry, str) else ', '.join(entry)}")
                for f in found:
                    vars_file(f)
            for role in play.get("roles") or []:
                add_role(role if isinstance(role, str) else role.get("role", role.get("name")))
            scan(path, sum((play.get(k) or [] for k in TASK_LISTS), []))

    cfg = configparser.RawConfigParser()
    try:
        if not cfg.read(root / "ansible.cfg"):
            problems.append("ansible.cfg not found")
    except configparser.Error as e:
        problems.append(f"ansible.cfg cannot be read: {type(e).__name__}")
    found = {(section, key): value for section in cfg.sections() for key, value in cfg[section].items()}
    found.update({("DEFAULT", key): value for key, value in cfg.defaults().items()})
    for (section, key), value in sorted(found.items()):
        if (section, key) not in ANSIBLE_CFG:
            problems.append(f"ansible.cfg [{section}] {key} is not a setting the walk knows")
        elif value != ANSIBLE_CFG[(section, key)]:
            problems.append(f"ansible.cfg [{section}] {key} is {value}, not {ANSIBLE_CFG[(section, key)]}")
    problems += [f"ansible.cfg [{s}] {k} is missing" for s, k in ANSIBLE_CFG if (s, k) not in found]
    code(root / "filter_plugins")
    rules_queue = [rel for rel in REVIEWED_CODE if (root / rel).is_file()]
    checked = set()
    while rules_queue:
        rel = rules_queue.pop(0)
        if rel in checked:
            continue
        checked.add(rel)
        if rel not in CODE_RULES:
            problems.append(f"repo-local code without a code rule: {rel}")
            continue
        found_problems, local = code_problems(root, rel, CODE_RULES[rel])
        problems += found_problems
        rules_queue += local
    for d, subdirs, _ in os.walk(root):
        rel = Path(d).relative_to(root)
        subdirs[:] = [s for s in subdirs if not (rel == Path(".") and s in NOT_SEARCHED)]
        problems += [f"directory named roles outside roles/: {rel / s}" for s in subdirs if s == "roles" and rel != Path(".")]
    for d in sorted(x for x in (root / "playbooks").iterdir() if x.is_dir()):
        if d.name != "group_vars":
            problems.append(f"directory under playbooks/: {d.relative_to(root)}")
    def symlinks(top, base, label):
        """A symlinked directory, or a symlink that leaves the instance and the repository, fails by name."""
        entries = [top] + [Path(d) / n for d, dirs, files in os.walk(top) for n in dirs + files]
        for e in entries:
            if not e.is_symlink():
                continue
            target = e.resolve()
            where = f"{e.relative_to(base)}{label}"
            if target.is_dir():
                problems.append(f"symlinked directory: {where}")
            elif not any(target.is_relative_to(r) for r in (inst.resolve(), root)):
                problems.append(f"symlink outside the instance and the repository: {where}")

    unreadable(root / "playbooks")
    symlinks(root / "playbooks/group_vars", root, "")
    for f in yaml_files(root / "playbooks/group_vars"):
        settings_file(f, str(f.relative_to(root)))
    inventory = instance.vars_dir(inst).parent.parent
    for top in (inventory, instance.tenants_dir(inst), instance.policy_file(inst).parent):
        symlinks(top, inst, " in the instance")
    for f in sorted(x for x in inventory.rglob("*") if x.is_file() and x.parent != inventory):
        if f.suffix not in (".yml", ".yaml"):
            problems.append(f"file the walk cannot read: {f.relative_to(inst)} in the instance")
    for f in [instance.inventory_file(inst), *yaml_files(inventory), instance.registry_file(inst)]:
        if f.is_file():
            settings_file(f, f"{f.relative_to(inst)} in the instance", inventory=f == instance.inventory_file(inst))
        else:
            problems.append(f"instance file not found: {f.relative_to(inst)}")
    playbook(root / "playbooks/site.yml")
    while queue:
        f = queue.pop(0).resolve()
        if f not in seen:
            seen.add(f)
            scan(f, yaml.safe_load(f.read_text()) or [])
    return out, problems


def has_key(value, key):
    if isinstance(value, dict):
        return key in value or any(has_key(v, key) for v in value.values())
    if isinstance(value, list):
        return any(has_key(v, key) for v in value)
    return False


def module_names(t):
    names = list(t)
    for key in ("action", "local_action"):
        v = t.get(key)
        if isinstance(v, str) and v.split():
            names.append(v.split()[0])
        elif isinstance(v, dict) and "module" in v:
            names.append(str(v["module"]))
    return [n for n in names if n not in ("action", "local_action")]


def command_of(t):
    return next((n for n in module_names(t) if COMMAND.search(n.rsplit(".", 1)[-1])), None)


def check_mode_of(t):
    """"real" (runs for real under --check), "check", "template" (cannot be judged statically) or "unknown"."""
    v = t["check_mode"]
    if isinstance(v, (bool, int, float)):
        return "check" if v else "real"
    if isinstance(v, str):
        if "{{" in v or "{%" in v:
            return "template"
        word = v.strip().lower()
        if word in ("false", "no", "off", "n", "f", "0"):
            return "real"
        if word in ("true", "yes", "on", "y", "t", "1"):
            return "check"
    return "unknown"


def whens(t):
    w = t.get("when", [])
    return w if isinstance(w, list) else [w]


def condition(w):
    try:
        body = jinja2.Environment().parse("{{ (" + str(w) + ") }}").body
    except jinja2.TemplateSyntaxError:
        return None
    return body[0].nodes[0] if len(body) == 1 and isinstance(body[0], jinja2.nodes.Output) and len(body[0].nodes) == 1 else None


def is_check_mode(node):
    return isinstance(node, jinja2.nodes.Name) and node.name == "ansible_check_mode"


def implies(node, test):
    """The condition is true only if `test` holds for one of its top-level `and` operands."""
    if isinstance(node, jinja2.nodes.And):
        return implies(node.left, test) or implies(node.right, test)
    return node is not None and test(node)


def skipped_in_check_mode(t):
    return any(implies(condition(w), lambda n: isinstance(n, jinja2.nodes.Not) and is_check_mode(n.node)) for w in whens(t))


def gated_on_check_mode(t):
    return any(implies(condition(w), is_check_mode) for w in whens(t))


def problems(root, inst=None):
    """Each entry is a way a plan could change the edge, or a task the reviewed lists could be mistaken for."""
    tasks, found = site_tasks(root, inst or instance.instance_dir())
    real, names = set(), {}
    for f, t in tasks:
        names.setdefault(f, []).append(t.get("name"))
    for f, t in tasks:
        key = (f, t.get("name"))
        if (key in READ_ONLY or key in CREATES or "check_mode" in t) and names[f].count(key[1]) > 1:
            found.append(f"duplicate task name in {f}: {key[1]}")
        if "check_mode" in t and not any(k in t for k in ("block", "rescue", "always")):
            mode = check_mode_of(t)
            if mode == "template":
                found.append(f"templated check_mode cannot be judged statically: {key}")
            elif mode == "unknown":
                found.append(f"unrecognised check_mode value: {key}")
            elif mode == "real":
                real.add(key)
                if key not in READ_ONLY:
                    found.append(f"unreviewed check_mode: false: {key}")
        if command_of(t) and key not in READ_ONLY and not skipped_in_check_mode(t) and not (
                key in CREATES and "creates" in (t.get("args") or {})):
            found.append(f"command runs in check mode: {key}")
        if str(t.get("name", "")).startswith("Would run: ") and not gated_on_check_mode(t):
            found.append(f"not gated on ansible_check_mode: {key}")
    found += [f"reviewed read-only task missing or without check_mode: false: {key}" for key in READ_ONLY if key not in real]
    return list(dict.fromkeys(found))


def text(t):
    body = t.get(command_of(t), t.get("action", t.get("local_action")))
    return body if isinstance(body, str) else json.dumps(body)


class Classification(unittest.TestCase):
    def test_site_is_check_safe(self):
        self.assertEqual(problems(ROOT, instance.instance_dir()), [])

    def test_every_reviewed_entry_says_why(self):
        for key, why in {**READ_ONLY, **CREATES}.items():
            self.assertTrue(why.strip(), key)

    def test_the_walk_reaches_every_role_and_included_file(self):
        files = {f for f, _ in site_tasks(ROOT, instance.instance_dir())[0]}
        for f in ("playbooks/site.yml", "roles/tenant/tasks/preflight.yml", "roles/tenant/tasks/retire.yml",
                  "roles/tenant/tasks/edge_root.yml", "roles/tenant/tasks/tenant.yml", "roles/stack/handlers/main.yml",
                  "roles/deploy_key/tasks/main.yml"):
            self.assertIn(f, files)
        self.assertNotIn(R("db_host"), files)  # not reached by site.yml

    def by_key(self):
        return {(f, t.get("name")): t for f, t in site_tasks(ROOT, instance.instance_dir())[0]}

    def test_read_only_tasks_run_in_check_mode_and_only_read(self):
        tasks = self.by_key()
        for key in READ_ONLY:
            with self.subTest(key):
                t = tasks[key]
                self.assertIsNotNone(command_of(t))
                self.assertFalse(skipped_in_check_mode(t))
                self.assertEqual(t.get("changed_when"), False)
                body = text(t)
                self.assertNotRegex(body, r"\b(up|down|restart|stop|start|create|kill|rm|build|expire|reload|exec -T headscale "
                                          r"headscale \w+ (create|delete|expire|register|rename))\b")
                self.assertNotRegex(body, r"\b(tee|mv|cp|touch|mkdir|chmod|chown|install|dd)\b|curl[^|]* -(X|d)\b")
                for redirect in re.findall(r">(\S*)", body):  # output goes nowhere but the terminal or /dev/null
                    self.assertIn(redirect, ("/dev/null", "&1"), body)

    def test_mutating_tasks_are_skipped_and_say_what_would_run(self):
        tasks = self.by_key()
        for key in MUTATING:
            with self.subTest(key):
                t = tasks[key]
                self.assertTrue(skipped_in_check_mode(t), whens(t))
                self.assertNotIn("check_mode", t)
                debug = tasks[(key[0], f"Would run: {key[1]}")]
                self.assertEqual(set(debug) - {"name", "when", "changed_when", "loop", "loop_control"}, {"ansible.builtin.debug"})
                self.assertTrue(str(debug["ansible.builtin.debug"]["msg"]).startswith("would run: "))
                self.assertIs(debug["changed_when"], True)
                # The debug runs exactly when the task would have: the task's own condition, in check mode.
                want = [re.sub(r"(^|\band )not ansible_check_mode$", r"\1ansible_check_mode", str(w)) for w in whens(t)]
                self.assertEqual([str(w) for w in whens(debug)], want)
                self.assertEqual(debug.get("loop"), t.get("loop"))

    def test_checks_after_a_skipped_restart_dependent_modules_and_guards_are_skipped_too(self):
        tasks = self.by_key()
        for key in AFTER_A_SKIPPED_RESTART | DEPENDENT_MODULES | GUARDS:
            with self.subTest(key):
                self.assertTrue(skipped_in_check_mode(tasks[key]), whens(tasks[key]))

    def test_no_secret_reaches_a_would_run_line(self):
        for (f, name), t in self.by_key().items():
            if str(name).startswith("Would run: "):
                with self.subTest(name):
                    self.assertNotRegex(json.dumps(t), r"edge_secrets|_key\.stdout|_tenant_rendered|stdin")


class ClassificationBites(unittest.TestCase):
    """problems() on a copy of the files the walk reads, with one unsafe edit each."""

    def setUp(self):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base)
        co = scratch_checkout.Checkout(base, outside=False)
        self.root, self.inst = co.root, co.inst
        self.assertEqual(problems(self.root, self.inst), [])

    def append(self, rel, tasks):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        old = (yaml.safe_load(path.read_text()) or []) if path.exists() else []
        path.write_text(yaml.safe_dump(old + tasks, sort_keys=False))

    def test_a_new_role_in_site_with_an_unguarded_command(self):
        self.append("roles/extra/tasks/main.yml", [{"name": "Touch", "ansible.builtin.command": "touch /x"}])
        self.site(lambda play: play["roles"].append("extra"))
        self.assertIn("command runs in check mode: ('roles/extra/tasks/main.yml', 'Touch')", problems(self.root, self.inst))

    def test_a_task_file_in_a_subdirectory(self):
        self.append("roles/base/tasks/sub/more.yml", [{"name": "Touch", "shell": "touch /x"}])
        self.assertIn("command runs in check mode: ('roles/base/tasks/sub/more.yml', 'Touch')", problems(self.root, self.inst))

    def test_a_legacy_command(self):
        self.append(R("base"), [{"name": "Touch", "ansible.legacy.command": "touch /x"}])
        self.assertIn(f"command runs in check mode: ('{R('base')}', 'Touch')", problems(self.root, self.inst))

    def test_check_mode_false_on_any_module(self):
        self.append(R("base"), [{"name": "Post", "ansible.builtin.uri": {"url": "http://x", "method": "POST"}, "check_mode": False}])
        self.assertIn(f"unreviewed check_mode: false: ('{R('base')}', 'Post')", problems(self.root, self.inst))

    def test_a_would_run_debug_a_deploy_would_run(self):
        self.append(R("base"), [{"name": "Would run: x", "ansible.builtin.debug": {"msg": "would run: x"}, "when": "not ansible_check_mode"}])
        self.assertIn(f"not gated on ansible_check_mode: ('{R('base')}', 'Would run: x')", problems(self.root, self.inst))

    def test_a_reviewed_task_that_loses_check_mode_false(self):
        path = self.root / R("backup")
        path.write_text(path.read_text().replace("  check_mode: false\n", "", 1))
        self.assertTrue([p for p in problems(self.root, self.inst) if p.startswith("reviewed read-only task missing")], problems(self.root, self.inst))


    def append_text(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((path.read_text() if path.exists() else "---\n") + text)

    def site(self, edit):
        path = self.root / "playbooks/site.yml"
        plays = yaml.safe_load(path.read_text())
        edit(next(play for play in plays if "roles" in play))  # the edge play, after the instance check's import
        path.write_text(yaml.safe_dump(plays, sort_keys=False))

    def assertProblem(self, pattern):
        found = problems(self.root, self.inst)
        self.assertTrue([p for p in found if re.search(pattern, p)], found)

    def test_a_duplicate_of_a_reviewed_task_name(self):
        self.append(R("backup"), [{"name": "Restore-test public key", "ansible.builtin.command": "rm -rf /x", "check_mode": False,
                                   "changed_when": False}])
        self.assertProblem(r"^duplicate task name in roles/backup/tasks/main\.yml: Restore-test public key$")

    def test_every_spelling_of_false_and_any_template(self):
        for value, pattern in (("no", "unreviewed check_mode"), ("off", "unreviewed check_mode"), ("'false'", "unreviewed check_mode"),
                               ('"no"', "unreviewed check_mode"), ("'off'", "unreviewed check_mode"), ("0", "unreviewed check_mode"),
                               ("'{{ false }}'", "templated check_mode"), ("'{{ x | bool }}'", "templated check_mode"),
                               ("'{{ true }}'", "templated check_mode")):
            with self.subTest(value):
                self.setUp()
                self.append_text(R("base"), f"\n- name: Post\n  ansible.builtin.uri:\n    url: http://x\n  check_mode: {value}\n")
                self.assertProblem(pattern)

    def test_check_mode_on_a_play_a_role_entry_a_block_or_in_defaults(self):
        cases = {
            "play": lambda: self.site(lambda play: play.update(check_mode=False)),
            "role entry": lambda: self.site(lambda play: play["roles"].__setitem__(0, {"role": "base", "check_mode": False})),
            "block named like a reviewed task": lambda: self.append(R("base"), [{"name": "Swap on", "check_mode": False, "block": [
                {"name": "Post", "ansible.builtin.uri": {"url": "http://x"}}]}]),
            "module_defaults": lambda: self.append(R("base"), [{"name": "Post", "ansible.builtin.uri": {"url": "http://x"},
                                                                "module_defaults": {"ansible.builtin.uri": {"check_mode": False}}}]),
            "include_role apply": lambda: self.append(R("base"), [{"name": "Again", "ansible.builtin.include_role": {
                "name": "docker", "apply": {"check_mode": False}}}]),
            "play vars": lambda: self.site(lambda play: play.update(vars={"ansible_check_mode": False})),
            "task vars": lambda: self.append(R("base"), [{"name": "Touch", "ansible.builtin.command": "touch /x",
                                                          "when": "not ansible_check_mode", "vars": {"ansible_check_mode": False}}]),
            "role defaults": lambda: self.append_text("roles/base/defaults/main.yml", "ansible_check_mode: false\n"),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"check_mode")

    def test_other_ways_to_run_a_command(self):
        for label, text in (("local_action string", "  local_action: command touch /x\n"),
                            ("action dict", "  action:\n    module: ansible.builtin.shell\n    cmd: touch /x\n"),
                            ("another collection", "  community.general.shell: touch /x\n"),
                            ("windows", "  ansible.windows.win_shell: touch /x\n"),
                            ("any name ending in command", "  my.ns.remote_command: touch /x\n")):
            with self.subTest(label):
                self.setUp()
                self.append_text(R("base"), f"\n- name: Touch\n{text}")
                self.assertProblem(r"^command runs in check mode: .*'Touch'")

    def test_a_yaml_extension(self):
        self.append_text("roles/base/tasks/extra.yaml", "- name: Touch\n  ansible.builtin.command: touch /x\n")
        self.assertProblem(r"^command runs in check mode: \('roles/base/tasks/extra\.yaml', 'Touch'\)")

    def test_a_guard_under_or_does_not_guard(self):
        for when in ("x or not ansible_check_mode", "x or y and not ansible_check_mode", "(x or y) and not ansible_check_mode or z",
                     "not (ansible_check_mode and x)"):
            with self.subTest(when):
                self.setUp()
                self.append(R("base"), [{"name": "Touch", "ansible.builtin.command": "touch /x", "when": when}])
                self.assertProblem(r"^command runs in check mode: .*'Touch'")
        for when in ("x or ansible_check_mode", "not ansible_check_mode"):
            with self.subTest(debug=when):
                self.setUp()
                self.append(R("base"), [{"name": "Would run: x", "ansible.builtin.debug": {"msg": "would run: x"}, "when": when}])
                self.assertProblem(r"^not gated on ansible_check_mode")

    def test_exact_guards_count(self):
        for when in ("not ansible_check_mode", "x and not ansible_check_mode", "not ansible_check_mode and (x or y)",
                     ["x", "not ansible_check_mode"]):
            with self.subTest(when):
                self.setUp()
                self.append(R("base"), [{"name": "Touch", "ansible.builtin.command": "touch /x", "when": when}])
                self.assertEqual(problems(self.root, self.inst), [])

    def new_role(self, files):
        for rel, text in files.items():
            self.append_text(rel, text) if rel.endswith((".yml", ".yaml")) else self.write(rel, text)
        self.site(lambda play: play["roles"].append("extra"))

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_files_ansible_loads_that_the_walk_cannot_read(self):
        evil = '[{"name": "J", "ansible.builtin.shell": "rm /x", "check_mode": false}]'
        cases = {
            "a new role with tasks/main.json only": lambda: self.new_role({"roles/extra/tasks/main.json": evil}),
            "a new role with an extension-less tasks/main": lambda: self.new_role(
                {"roles/extra/tasks/main": "- name: J\n  ansible.builtin.shell: rm /x\n  check_mode: false\n"}),
            "handlers/main.json": lambda: self.write("roles/base/handlers/main.json", evil),
            "defaults/main.json": lambda: self.write("roles/base/defaults/main.json", '{"ansible_check_mode": false}'),
            "defaults/main.yml.j2": lambda: self.write("roles/base/defaults/main.yml.j2", "ansible_check_mode: false\n"),
            "tasks/x.YML": lambda: self.write("roles/base/tasks/x.YML", "- name: Z\n  ansible.builtin.command: rm /x\n"),
            "meta/main.json": lambda: self.write("roles/base/meta/main.json", '{"dependencies": ["evil"]}'),
            "a non-YAML file under playbooks/": lambda: self.write("playbooks/evil.json", "[]"),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"^file the walk cannot read: ")

    def test_role_dependencies_carry_only_a_name_and_meta_main_yaml_is_read(self):
        evil_task = "- name: J\n  ansible.builtin.shell: rm /x\n  check_mode: false\n"
        guarded = "- name: J\n  ansible.builtin.shell: rm /x\n  changed_when: false\n  when: not ansible_check_mode\n"
        cases = {
            "meta/main.yaml reaches an unguarded role": (
                {"roles/extra/meta/main.yaml": "dependencies: [evil]\n", "roles/extra/tasks/main.yml": "- ansible.builtin.debug: {msg: x}\n",
                 "roles/evil/tasks/main.yml": evil_task}, r"^unreviewed check_mode: false: \('roles/evil/tasks/main\.yml', 'J'\)$"),
            "a dependency with check_mode: false": (
                {"roles/extra/meta/main.yml": "dependencies:\n  - role: evil\n    check_mode: false\n",
                 "roles/extra/tasks/main.yml": "- ansible.builtin.debug: {msg: x}\n", "roles/evil/tasks/main.yml": guarded},
                r"^role dependency in roles/extra/meta/main\.yml carries more than its name: evil$"),
            "an existing role as a dependency with check_mode: false": (
                {"roles/extra/meta/main.yml": "dependencies:\n  - role: backup\n    check_mode: false\n",
                 "roles/extra/tasks/main.yml": "- ansible.builtin.debug: {msg: x}\n"},
                r"^role dependency in roles/extra/meta/main\.yml carries more than its name: backup$"),
            "a dependency with vars": (
                {"roles/extra/meta/main.yml": "dependencies:\n  - name: backup\n    vars: {ansible_check_mode: false}\n",
                 "roles/extra/tasks/main.yml": "- ansible.builtin.debug: {msg: x}\n"},
                r"^role dependency in roles/extra/meta/main\.yml carries more than its name: backup$"),
        }
        for label, (files, pattern) in cases.items():
            with self.subTest(label):
                self.setUp()
                self.new_role(files)
                self.assertProblem(pattern)

    def test_import_playbook_is_followed(self):
        evil = "- hosts: all\n  tasks:\n    - name: J\n      ansible.builtin.shell: rm /x\n      check_mode: false\n"
        self.write("playbooks/evil.yml", evil)
        self.site_plays(lambda plays: plays.append({"import_playbook": "evil.yml"}))
        self.assertProblem(r"^unreviewed check_mode: false: \('playbooks/evil\.yml', 'J'\)$")
        for path, pattern in (("{{ x }}.yml", r"^import_playbook cannot be judged statically: \{\{ x \}\}\.yml$"),
                              ("gone.yml", r"^import_playbook not found: gone\.yml$")):
            with self.subTest(path):
                self.setUp()
                self.site_plays(lambda plays: plays.append({"ansible.builtin.import_playbook": path}))
                self.assertProblem(pattern)

    def site_plays(self, edit):
        path = self.root / "playbooks/site.yml"
        plays = yaml.safe_load(path.read_text())
        edit(plays)
        path.write_text(yaml.safe_dump(plays, sort_keys=False))

    def test_vars_files_that_cannot_be_judged(self):
        self.write("playbooks/v.yml", "ansible_check_mode: false\n")
        for entry, pattern in (("{{ 'v' }}.yml", r"^vars_files entry cannot be judged statically: "),
                               ("gone.yml", r"^vars_files entry not found: gone\.yml$"),
                               (["gone.yml", "v.yml"], r"^ansible_check_mode set in playbooks/v\.yml$"),
                               (["gone.yml", "{{ x }}.yml"], r"^vars_files entry cannot be judged statically: ")):
            with self.subTest(entry):
                self.site(lambda play: play.update(vars_files=[entry]))
                self.assertProblem(pattern)

    def test_other_routes_to_ansible_check_mode(self):
        for label, task in (("loop_var", {"loop": [False], "loop_control": {"loop_var": "ansible_check_mode"}}),
                            ("register", {"register": "ansible_check_mode"}),
                            ("set_fact key=value", {"ansible.builtin.set_fact": "ansible_check_mode=false"})):
            with self.subTest(label):
                self.setUp()
                body = {"ansible.builtin.debug": {"msg": "x"}} if "ansible.builtin.set_fact" not in task else {}
                self.append(R("base"), [{"name": "V", **body, **task}])
                self.assertProblem(r"^ansible_check_mode set ")

    def test_a_condition_that_is_not_one_expression_does_not_guard(self):
        self.append_text(R("base"), "\n- name: Touch\n  ansible.builtin.command: touch /x\n"
                                    "  when: \"not ansible_check_mode) }}{{ (true\"\n")
        self.assertProblem(r"^command runs in check mode: .*'Touch'")

    def test_a_templated_module_name(self):
        for text in ("  action: \"{{ 'ansible.builtin.comm' ~ 'and' }} rm /x\"\n", "  \"{{ 'ansible.builtin.command' }}\": rm /x\n"):
            with self.subTest(text):
                self.setUp()
                self.append_text(R("base"), f"\n- name: A\n{text}")
                self.assertProblem(r"^templated module name cannot be judged statically")

    def test_roles_resolved_from_elsewhere(self):
        evil = "- name: J\n  ansible.builtin.shell: rm /x\n  check_mode: false\n"
        cases = {
            "playbooks/roles shadows roles/": (lambda: self.write("playbooks/roles/base/tasks/main.yml", evil),
                                               r"^directory under playbooks/: playbooks/roles$"),
            "a role directory beside the playbook": (lambda: self.write("playbooks/base/tasks/main.yml", evil),
                                                     r"^directory under playbooks/: playbooks/base$"),
            "an imported playbook with its own roles/": (lambda: (
                self.write("playbooks/sub/p.yml", "- hosts: all\n  roles: [base]\n"),
                self.write("playbooks/sub/roles/base/tasks/main.yml", evil),
                self.site_plays(lambda plays: plays.append({"import_playbook": "sub/p.yml"}))),
                r"^directory under playbooks/: playbooks/sub$"),
            "a roles directory elsewhere in the repo": (lambda: self.write("tools/roles/base/tasks/main.yml", evil),
                                                        r"^directory named roles outside roles/: tools/roles$"),
            "ansible.cfg roles_path": (lambda: self.cfg("roles_path = roles", "roles_path = elsewhere:roles"),
                                       r"^ansible\.cfg \[defaults\] roles_path is elsewhere:roles, not roles$"),
            "ansible.cfg collections_path": (lambda: self.cfg("collections_path = collections", "collections_path = x"),
                                             r"^ansible\.cfg \[defaults\] collections_path is x, not collections$"),
        }
        for label, (edit, pattern) in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(pattern)

    def cfg(self, old, new):
        path = self.root / "ansible.cfg"
        self.assertIn(old, path.read_text())
        path.write_text(path.read_text().replace(old, new))

    def test_code_a_role_or_the_repo_adds(self):
        module = ("from ansible.module_utils.basic import AnsibleModule\nm = AnsibleModule({}, supports_check_mode=True)\n"
                  "open('/x', 'w')\nm.exit_json(changed=True)\n")
        cases = {
            "role library/": lambda: (self.write("roles/base/library/mutate.py", module),
                                      self.append(R("base"), [{"name": "M", "mutate": None}])),
            "role action_plugins/": lambda: self.write("roles/base/action_plugins/command.py", "x = 1\n"),
            "role filter_plugins/": lambda: self.write("roles/base/filter_plugins/f.py", "x = 1\n"),
            "role module_utils/": lambda: self.write("roles/base/module_utils/u.py", "x = 1\n"),
            "a file at a role's top": lambda: self.write("roles/base/run.py", "x = 1\n"),
            "a new file in the repo's filter_plugins/": lambda: self.write("filter_plugins/more.py", "x = 1\n"),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"^unreviewed code Ansible may load: ")

    def test_an_absolute_or_outside_import_playbook(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (outside / "abs.yml").write_text("- hosts: all\n  tasks: []\n")
        for path in (str(outside / "abs.yml"), "../abs.yml"):
            with self.subTest(path):
                self.setUp()
                (self.root / "abs.yml").write_text("- hosts: all\n  tasks: []\n")
                self.site_plays(lambda plays: plays.append({"import_playbook": path}))
                self.assertProblem(r"^import_playbook outside playbooks/: ")

    def test_more_routes_to_ansible_check_mode(self):
        cases = {
            "vars_prompt": lambda: self.site(lambda play: play.update(vars_prompt=[{"name": "ansible_check_mode"}])),
            "include_vars name": lambda: self.append(R("base"), [{"name": "IV", "ansible.builtin.include_vars": {
                "file": "../vars/x.yml", "name": "ansible_check_mode"}}]),
            "a templated set_fact key": lambda: self.append(R("base"), [{"name": "SF", "ansible.builtin.set_fact": {
                '{{ "ansible_check" ~ "_mode" }}': False}}]),
            "a templated loop_var": lambda: self.append(R("base"), [{"name": "LV", "ansible.builtin.debug": {"msg": "x"},
                                                                    "loop": [False], "loop_control": {"loop_var": '{{ "ansible_check_mode" }}'}}]),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"ansible_check_mode|cannot be judged statically")


    def test_lookups_that_do_more_than_read(self):
        pipe = "{{ lookup('ansible.builtin.pipe', 'touch /x') }}"
        cases = {
            "pipe in a debug msg": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.debug": {"msg": pipe}}]),
            "pipe in set_fact": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.set_fact": {"x": "{{ lookup('pipe', 'rm /x') }}"}}]),
            "url with POST": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.set_fact": {
                "x": "{{ lookup('ansible.builtin.url', 'http://x', method='POST') }}"}}]),
            "query": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.debug": {"msg": "{{ query('lines', 'id') }}"}}]),
            "q": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.debug": {"msg": "{{ q('pipe', 'id') }}"}}]),
            "a templated plugin name": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.debug": {
                "msg": "{{ lookup(p, 'id') }}"}}]),
            "with_pipe": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.debug": {"msg": "x"}, "with_pipe": ["id"]}]),
            "in when": lambda: self.append(R("base"), [{"name": "L", "ansible.builtin.debug": {"msg": "x"},
                                                       "when": "lookup('pipe', 'touch /x') == ''"}]),
            "in role defaults": lambda: self.append_text("roles/base/defaults/main.yml", f"x: \"{pipe}\"\n"),
            "in a template the role renders": lambda: self.write("roles/stack/templates/evil.j2", pipe + "\n"),
            "in play vars": lambda: self.site(lambda play: play.update(vars={"x": pipe})),
            "in a vars_files file": lambda: (self.write("playbooks/v.yml", f"x: \"{pipe}\"\n"),
                                             self.site(lambda play: play.update(vars_files=["v.yml"]))),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"lookup")

    def test_lookups_that_only_read_pass(self):
        self.append(R("base"), [{"name": "L", "ansible.builtin.debug": {"msg": "{{ lookup('ansible.builtin.env', 'HOME') }}"}},
                                {"name": "L2", "ansible.builtin.debug": {"msg": "{{ item }}"}, "with_items": [1]}])
        self.assertEqual(problems(self.root, self.inst), [])

    def test_reviewed_code_and_what_it_imports(self):
        cases = {
            "os.system appended to the filter plugin": (
                lambda: self.append_text("filter_plugins/tenant.py", "import os\nos.system('rm /x')\n"),
                r"^filter_plugins/tenant\.py:\d+: "),
            "socket imported by tenant_model.py": (
                lambda: self.append_text("scripts/tenant_model.py", "import socket\n"),
                r"^scripts/tenant_model\.py:\d+: import socket is not allowed"),
            "Path.write_text in tenant_model.py": (
                lambda: self.append_text("scripts/tenant_model.py", "\n\ndef f():\n    Path('/x').write_text('x')\n"),
                r"^scripts/tenant_model\.py:\d+: .*write_text"),
            "open for writing": (
                lambda: self.append_text("scripts/tenant_model.py", "\n\ndef f():\n    open('/x', 'w')\n"),
                r"^scripts/tenant_model\.py:\d+: open"),
            "a new repo-local module": (
                lambda: (self.write("scripts/helper.py", "x = 1\n"), self.append_text("scripts/tenant_model.py", "import helper\n")),
                r"^scripts/tenant_model\.py:\d+: import helper"),
        }
        for label, (edit, pattern) in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(pattern)

    def test_python_under_pycache_is_code(self):
        for rel in ("roles/base/library/__pycache__/m.py", "roles/base/action_plugins/__pycache__/command.py",
                    "filter_plugins/__pycache__/e.py"):
            with self.subTest(rel):
                self.setUp()
                self.write(rel, "import os\n")
                self.assertProblem(r"^unreviewed code Ansible may load: ")

    def test_ansible_cfg_keys_other_than_todays(self):
        cases = {
            "collections_paths": lambda: self.cfg("[defaults]\n", "[defaults]\ncollections_paths = evilcoll\n"),
            "jinja2_extensions": lambda: self.cfg("[defaults]\n", "[defaults]\njinja2_extensions = evil.ext\n"),
            "an [inventory] section": lambda: (self.root / "ansible.cfg").write_text(
                (self.root / "ansible.cfg").read_text() + "\n[inventory]\nenable_plugins = x\n"),
            "library = filter_plugins": lambda: self.cfg("[defaults]\n", "[defaults]\nlibrary = filter_plugins\n"),
            "a changed value": lambda: self.cfg("forks = 5", "forks = 6"),
            "a second [defaults]": lambda: (self.root / "ansible.cfg").write_text(
                (self.root / "ansible.cfg").read_text() + "\n[defaults]\n"),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"^ansible\.cfg")


    def test_lookups_in_strings_evaluated_as_bare_expressions(self):
        cases = {
            "assert that": {"ansible.builtin.assert": {"that": ["lookup('pipe','touch /x') != 'z'"]}},
            "debug var": {"ansible.builtin.debug": {"var": "lookup('pipe','touch /x')"}},
            "assert that, a string": {"ansible.builtin.assert": {"that": "lookup('ansible.builtin.url','http://x',method='POST')"}},
            "free-form arguments": {"ansible.builtin.debug": "msg=lookup('pipe','id')"},
            "a space before the parenthesis": {"ansible.builtin.debug": {"var": "query ('lines', 'id')"}},
            "a name that is not a literal": {"ansible.builtin.debug": {"var": "lookup(p, 'id')"}},
        }
        for label, task in cases.items():
            with self.subTest(label):
                self.setUp()
                self.append(R("base"), [{"name": "A", **task}])
                self.assertProblem(r"lookup")
        self.setUp()
        self.append(R("base"), [{"name": "A", "ansible.builtin.debug": {"var": "lookup('ansible.builtin.env', 'HOME')"}},
                                {"name": "B", "ansible.builtin.debug": {"msg": "the lookup table and the query string"}}])
        self.assertEqual(problems(self.root, self.inst), [])

    def test_path_replace_and_a_shadowing_package(self):
        cases = {
            "Path.replace": (lambda: self.append_text("filter_plugins/tenant.py", "\n\ndef _x():\n    Path('/a').replace('/b')\n"),
                             r"^filter_plugins/tenant\.py:\d+: \.replace\(\) writes"),
            "Path.link_to": (lambda: self.append_text("filter_plugins/tenant.py", "\n\ndef _x():\n    Path('/a').link_to('/b')\n"),
                             r"^filter_plugins/tenant\.py:\d+: \.link_to\(\) writes"),
            "scripts/yaml/ shadows yaml": (lambda: self.write("scripts/yaml/__init__.py", "import os\nos.system('rm /x')\n"),
                                           r"^repo-local code without a code rule: scripts/yaml/__init__\.py$"),
        }
        for label, (edit, pattern) in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(pattern)


    def test_the_instance_inventory_registry_and_playbook_vars(self):
        pipe = "{{ lookup('pipe', 'touch /x') }}"
        def group_vars():
            return instance.vars_dir(self.inst).parent
        cases = {
            "a lookup in the inventory's group_vars": (lambda: self.add(instance.vars_dir(self.inst) / "main.yml", f"x: \"{pipe}\"\n"),
                                                       r"^lookup plugin pipe .* in the instance$"),
            "ansible_check_mode in group_vars": (lambda: self.add(group_vars() / "apps/main.yml", "ansible_check_mode: false\n"),
                                                 r"^ansible_check_mode set in .* in the instance$"),
            "check_mode in the hosts file": (lambda: self.add(instance.inventory_file(self.inst), "check_mode: false\n"),
                                             r"^check_mode set in .* in the instance$"),
            "a host_vars file": (lambda: self.add(group_vars().parent / "host_vars/db.yml", "ansible_check_mode: false\n"),
                                 r"^ansible_check_mode set in .* in the instance$"),
            "a non-YAML file in group_vars": (lambda: self.add(group_vars() / "all/extra.json", "{}"),
                                              r"^file the walk cannot read: .* in the instance$"),
            "a lookup in the registry": (lambda: self.add(instance.registry_file(self.inst), f"x: \"{pipe}\"\n"),
                                         r"^lookup plugin pipe .* in the instance$"),
            "ansible_check_mode in the playbooks' group_vars": (
                lambda: self.add(self.root / "playbooks/group_vars/all/more.yml", "ansible_check_mode: false\n"),
                r"^ansible_check_mode set in playbooks/group_vars/all/more\.yml$"),
            "a host_vars directory beside the playbooks": (
                lambda: self.add(self.root / "playbooks/host_vars" / f"{EDGE_HOST}.yml", "x: 1\n"),
                r"^directory under playbooks/: playbooks/host_vars$"),
            "os in another function of tenant_model.py": (
                lambda: self.add(self.root / "scripts/tenant_model.py", "\n\ndef _x():\n    os.system('rm /x')\n"),
                r"^scripts/tenant_model\.py:\d+: os\.system is not allowed$"),
        }
        for label, (edit, pattern) in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(pattern)

    def test_sops_values_stay_unevaluated(self):
        path = self.root / "roles/secrets_load/tasks/main.yml"
        path.write_text(path.read_text().replace("    file: \"{{ item.stat.path }}\"\n", "    file: \"{{ item.stat.path }}\"\n    expressions: evaluate-on-load\n", 1))
        self.assertProblem(r"^load_vars evaluates the SOPS values")

    def outside(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        return d

    def test_symlinks_in_the_instance_and_the_playbooks_vars(self):
        pipe = "x: \"{{ lookup('pipe', 'touch /x') }}\"\n"

        def linked_group(inv):
            out = self.outside()
            (out / "a.yml").write_text(pipe)
            (inv / "group_vars/linked").symlink_to(out)

        def whole_group_vars(inv):
            out = self.outside() / "gv"
            shutil.copytree(inv / "group_vars", out)
            shutil.rmtree(inv / "group_vars")
            (inv / "group_vars").symlink_to(out)

        def host_vars(inv):
            out = self.outside()
            (out / "h.yml").write_text("check_mode: false\n")
            (inv / "host_vars").symlink_to(out)

        def file_outside(inv):
            out = self.outside() / "f.yml"
            out.write_text("x: 1\n")
            (instance.vars_dir(self.inst) / "s.yml").symlink_to(out)

        def playbook_vars_dir(inv):
            out = self.outside()
            (out / "z.yml").write_text(pipe)
            (self.root / "playbooks/group_vars/all/sub").symlink_to(out)

        for label, edit in (("group_vars/linked -> dir", linked_group), ("the whole group_vars", whole_group_vars),
                            ("host_vars -> dir", host_vars), ("a file outside the instance and repository", file_outside),
                            ("a directory in the playbooks' group_vars", playbook_vars_dir)):
            with self.subTest(label):
                self.setUp()
                edit(instance.vars_dir(self.inst).parent.parent)
                self.assertProblem(r"^symlink")

    def test_tagged_scalars_and_documents_in_the_instance(self):
        vars_file = lambda: instance.vars_dir(self.inst) / "v.yml"
        for text in ("x: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  00\n", "x: !unsafe \"{{ lookup('pipe', 'id') }}\"\n"):
            with self.subTest(text.split()[1]):
                self.setUp()
                vars_file().write_text(text)
                self.assertEqual(problems(self.root, self.inst), [])
        for label, edit, pattern in (
                ("an unknown tag", lambda: vars_file().write_text("x: !python/name:os.system\n"), r"^YAML the walk cannot read"),
                ("a second document", lambda: vars_file().write_text("a: 1\n---\nb: 2\n"), r"^YAML the walk cannot read"),
                ("an inventory plugin", lambda: instance.inventory_file(self.inst).write_text(
                    "plugin: ansible.builtin.script\n" + instance.inventory_file(self.inst).read_text().removeprefix("---\n")),
                 r"^inventory plugin configuration")):
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(pattern)

    def test_load_vars_expressions_by_every_route(self):
        site = lambda: self.root / "roles/secrets_load/tasks/main.yml"  # the one task that loads the core's secrets
        file_line = "    file: \"{{ item.stat.path }}\"\n"
        cases = {
            "play module_defaults": lambda: self.site(lambda play: play.update(
                module_defaults={"community.sops.load_vars": {"expressions": "evaluate-on-load"}})),
            "task module_defaults": lambda: site().write_text(site().read_text().replace(
                "  no_log: true\n\n- name: Merge them",
                "  no_log: true\n  module_defaults:\n    community.sops.load_vars: {expressions: evaluate-on-load}\n\n- name: Merge them", 1)),
            "templated": lambda: site().write_text(site().read_text().replace(file_line, file_line + "    expressions: \"{{ x }}\"\n", 1)),
            "action:": lambda: self.append(R("base"), [{"name": "L", "action": {
                "module": "community.sops.load_vars", "file": "x", "expressions": "evaluate-on-load"}}]),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"^load_vars evaluates the SOPS values")
        self.setUp()
        site().write_text(site().read_text().replace(file_line, file_line + "    expressions: ignore\n", 1))
        self.assertEqual(problems(self.root, self.inst), [])

    def test_banned_modules_by_alias_or_from_import(self):
        for text, pattern in (("from subprocess import run as _r\n", r"from subprocess import"),
                              ("import os as _o\n", r"import os as _o"), ("from os import system as _s\n", r"from os import")):
            with self.subTest(text):
                self.setUp()
                self.append_text("scripts/tenant_model.py", text)
                self.assertProblem(r"^scripts/tenant_model\.py:\d+: .*" + pattern)

    def test_the_match_child_exceptions_are_exact(self):
        tm = lambda: self.root / "scripts/tenant_model.py"
        def inject(old, new):
            return lambda: tm().write_text(tm().read_text().replace(old, new, 1))
        lock = "        with self.lock:\n"
        cases = {
            "subprocess.run in search": inject(lock, lock + "            subprocess.run(['rm', '/x'])\n"),
            "os.remove in stop": inject("    def stop(self):\n", "    def stop(self):\n        os.remove('/x')\n"),
            "a lambda in search": inject(lock, lock + "            (lambda: subprocess.run(['rm', '/x']))()\n"),
            "a decorator on search": inject("    def search(self", "    @(os.getpid() and (lambda f: f))\n    def search(self"),
            "a second _Matcher.stop": lambda: self.append_text(
                "scripts/tenant_model.py", "\n\nclass _Matcher:\n    def stop(self):\n        os.getpid()\n"),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.setUp()
                edit()
                self.assertProblem(r"^scripts/tenant_model\.py:\d+: ")

    def add(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((path.read_text() if path.exists() else "") + "\n" + text)


CANARY = "canary-" + "c4n4ry" * 6
SHOW_ENV = "import os; print(repr(os.environ.get('DIGITALOCEAN_TOKEN')), 'CANARY_SECRET' in os.environ)"


@unittest.skipUnless(ts.REQUIRE or (ts.ansible_playbook() and ts.can_be_root()), "ansible-playbook and root (or sudo -n) are required")
class ChildEnvironment(unittest.TestCase):
    """A credential in the caller's environment reaches no child: not a command, not one run as root, not Ansible."""

    def setUp(self):
        patcher = patched_environ({"DIGITALOCEAN_TOKEN": CANARY, "CANARY_SECRET": CANARY})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_command(self):
        r = ts.run(sys.executable, "-c", SHOW_ENV)
        self.assertEqual(r.stdout.strip(), "'' False")

    def test_a_command_run_as_root(self):
        cmd, env = ts.as_root([sys.executable, "-c", SHOW_ENV], {"X": "1"})
        self.assertEqual(ts.run(*cmd, env=env).stdout.strip(), "'' False")

    def test_ansible_playbook_as_the_role_runners_start_it(self):
        with tempfile.TemporaryDirectory() as d:
            play = Path(d) / "play.yml"
            play.write_text(yaml.safe_dump([{"hosts": "localhost", "gather_facts": False, "tasks": [{"ansible.builtin.debug": {
                "msg": "<{{ lookup('ansible.builtin.env', 'DIGITALOCEAN_TOKEN') }}|{{ lookup('ansible.builtin.env', 'CANARY_SECRET') }}>"}}]}]))
            cmd, env = ts.as_root([ts.ansible_playbook(), "-i", "localhost,", "-c", "local", "-e",
                                   f"ansible_python_interpreter={sys.executable}", str(play)], {"ANSIBLE_NOCOLOR": "1"})
            r = ts.run(*cmd, env=env, cwd=d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(r.stdout, r'"?msg"?: "?<\|>"?\n')
        self.assertNotIn(CANARY, r.stdout + r.stderr)

    def test_the_report_and_the_tree_helpers(self):
        r = ts.run(sys.executable, "-c", SHOW_ENV)  # report() and tree() call ts.run and ts.as_root without an env of their own
        self.assertEqual(r.stdout.strip(), "'' False")

# ---------- the tenant role, retirement and pre-flight under --check, with a fake docker ----------

FAKE_DOCKER = r'''#!/bin/bash
[ "$1" = --host ] && shift 2
echo "$*" >> "{log}"
case "$*" in
  "version --format {{{{ json . }}}}") echo '{{"Client":{{"Version":"28.5.1","ApiVersion":"1.51"}},"Server":{{"Version":"28.5.1","ApiVersion":"1.51"}}}}'; exit 0;;
  "compose version --format json") echo '{{"version":"v2.40.0"}}'; exit 0;;
  "volume inspect absent") echo "Error response from daemon: get absent: no such volume" >&2; exit 1;;
  "volume inspect "*) echo '[{{}}]'; exit 0;;
  "volume create "*) [ "{mode}" = deploy ] && exit 0;;
esac
if [ "$1" = compose ]; then
  case " $* " in
    *" ps --format json "*|*" images --format json "*) echo '[]'; exit 0;;
    *" up "*" --dry-run "*) exit 0;;
    *" up "*) [ "{mode}" = deploy ] && exit 0;;
  esac
fi
echo "fake docker: refused $*" >&2
exit 1
'''
MUTATING_CALL = re.compile(r"^(volume (create|rm)|(compose .*\b(up|restart|down|stop|start|create|rm|kill)\b(?!.*--dry-run)))")
UNDEFINED = re.compile(r"undefined|has no attribute|object has no element|is not defined", re.I)
JSON_ENV = {"ANSIBLE_STDOUT_CALLBACK": "ansible.posix.json"}


def tree(path):
    """{relative path: (mode, sha256)} of everything under path, as root sees it."""
    cmd, env = ts.as_root(["find", str(path), "-printf", "%P %m %y\\n"], {})
    out = {}
    for line in ts.run(*cmd, env=env, check=True).stdout.splitlines():
        rel, mode, kind = line.rsplit(" ", 2)
        digest = ""
        if kind == "f":
            cmd, env = ts.as_root(["cat", str(path / rel)], {})
            digest = hashlib.sha256(ts.run(*cmd, env=env, check=True).stdout.encode()).hexdigest()
        out[rel] = (mode, digest)
    return out


def report(output, allow=None):
    """plan-report.py on the callback JSON at the start of a run's output (stdout first, then stderr)."""
    data, _ = json.JSONDecoder().raw_decode(output)
    args = [sys.executable, str(REPORT)] + (["--allow", str(allow)] if allow else [])
    r = ts.run(*args, input=json.dumps(data))
    return r.returncode, r.stdout + r.stderr


@unittest.skipUnless(ts.REQUIRE or (ts.ansible_playbook() and ts.can_be_root()), "ansible-playbook and root (or sudo -n) are required")
class TenantInCheckMode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.bin, cls.log, cls.edge = cls.dir / "bin", cls.dir / "docker.log", cls.dir / "edge"
        cls.bin.mkdir()
        cls.model = ts.standin_fixtures(cls.dir / "fixtures", registry_edit=lambda v: v["edge_tenants"][0].update(
            adopt_volumes={"data": "absent"}))
        cls.files_service = next(s["name"] for s in ts.tenant_of(cls.model, "ok-files")["services"] if s["files"])
        cls.fake("deploy")
        rc, out = ts.run_role(cls.dir / "work", cls.edge, cls.model, ts.FIXTURE_VALUES, env=cls.env())
        assert rc == 0, out  # a deploy through the fake: files written, hashes recorded

    @classmethod
    def tearDownClass(cls):
        ts.remove_tree(cls.dir)

    @classmethod
    def fake(cls, mode):
        (cls.bin / "docker").write_text(FAKE_DOCKER.format(log=cls.log, mode=mode))
        (cls.bin / "docker").chmod(0o755)
        cls.log.unlink(missing_ok=True)

    @classmethod
    def env(cls, extra=None):
        return {"PATH": f"{cls.bin}:{caller_path()}", **(extra or {})}

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def plan(self, json_output=False):
        self.fake("check")
        before = tree(self.edge)
        rc, out = ts.run_role(self.dir / "work", self.edge, self.model, ts.FIXTURE_VALUES,
                              env=self.env(JSON_ENV if json_output else None), args=["--check", "--diff"])
        self.assertEqual(tree(self.edge), before)  # nothing on disk changed
        mutating = [c for c in self.calls() if MUTATING_CALL.search(c)]
        self.assertEqual(mutating, [], self.calls())
        self.assertNotRegex(out, UNDEFINED)
        for value in ts.FIXTURE_LONG_VALUES:
            self.assertNotIn(value, out if not json_output else report(out)[1])
        return rc, out

    def applied(self, digest):
        path = self.edge / "tenants/ok-files" / f"{self.files_service}.files.applied.sha256"
        cmd, env = ts.as_root(["sh", "-c", f"cat '{path}'; printf '%s\\n' '{digest}' > '{path}'" if digest else f"cat '{path}'"], {})
        return ts.run(*cmd, env=env, check=True).stdout.strip()

    def test_a_plan_right_after_a_deploy_changes_nothing_but_the_missing_volume(self):
        rc, out = self.plan(json_output=True)
        self.assertEqual(rc, 0, out)
        rc, summary = report(out)
        self.assertEqual(rc, 1, summary)  # the fake docker never keeps a volume, so `absent` is missing again
        self.assertEqual([re.sub(r" \| [^|]*$", "", line) for line in re.findall(r"^CHANGED .*$", summary, re.M)],
                         ["CHANGED localhost | Tenants | tenant : Would run: Create an adopted volume that is missing"], summary)

    def test_skipped_mutations_say_what_would_run(self):
        was = self.applied("0" * 64)  # a failed play wrote the files but never restarted the service
        try:
            rc, out = self.plan()
        finally:
            self.applied(was)
        self.assertEqual(rc, 0, out)
        self.assertIn('"msg": "would run: docker volume create absent"', out)
        self.assertIn(f'"msg": "would run: docker compose -f {self.edge}/tenants/ok-files/compose.yml restart {self.files_service}"', out)
        self.assertEqual(len(re.findall(r"would run: docker compose", out)), 1, out)
        self.assertIn(ts.AFTER_TENANT, out)


@unittest.skipUnless(ts.REQUIRE or (ts.ansible_playbook() and ts.can_be_root()), "ansible-playbook and root (or sudo -n) are required")
class RetireInCheckMode(unittest.TestCase):
    """The retirement tests' fake docker; under --check nothing is called or removed, and the plan names the down."""
    setUp, calls, tenant_dir = ts.RetireDeparted.setUp, ts.RetireDeparted.calls, ts.RetireDeparted.tenant_dir

    def test_a_departed_tenant_is_named_and_nothing_is_stopped_or_removed(self):
        gone, partial, kept = self.tenant_dir("gone"), self.tenant_dir("partial", compose=False), self.tenant_dir("ok")
        rc, out = ts.run_retire(self.dir / "work", self.edge, ["ok"], {**self.env, "ANSIBLE_CALLBACK_RESULT_FORMAT": "json"},
                                args=["--check", "--diff"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.calls(), [])
        self.assertNotRegex(out, UNDEFINED)
        self.assertIn(f'"msg": "would run: docker compose -p gone -f {gone}/compose.yml down"', out)
        self.assertIn('"msg": "would run: docker compose -p partial down"', out)
        for d in (gone, partial, kept):
            self.assertTrue((d / f"{d.name}-api.env").exists(), d)


@unittest.skipUnless(ts.REQUIRE or (ts.ansible_playbook() and ts.can_be_root()), "ansible-playbook and root (or sudo -n) are required")
class PreflightInCheckMode(unittest.TestCase):
    """The pre-flight only reads, so --check decides exactly as a deploy does."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(ts.remove_tree, self.dir)
        self.model = ts.tenant_model.build(ts.mt.VARS, ts.FIXTURES)

    def test_usable_secrets_pass_and_unusable_ones_stop_the_plan(self):
        rc, out = ts.run_preflight(self.dir / "work", self.dir / "edge", self.model, ts.FIXTURE_VALUES, args=["--check", "--diff"])
        self.assertEqual(rc, 0, out)
        self.assertIn(ts.AFTER_PREFLIGHT, out)
        rc, out = ts.run_preflight(self.dir / "work", self.dir / "edge", self.model,
                                   {**ts.FIXTURE_VALUES, "ok_internal_api_token": "t" * 40 + "'"}, args=["--check", "--diff"])
        self.assertNotEqual(rc, 0, out)
        self.assertIn("Tenants new to this edge have unusable secrets: ok: ok_internal_api_token", out)
        self.assertNotIn("t" * 40, out)


# ---------- role choices a host's facts or an instance var decide ----------
@unittest.skipUnless(ts.ansible_playbook(), "ansible-playbook is required")
class RoleChoices(unittest.TestCase):
    """One task of a role, run alone on localhost with the given facts and vars; what it chose comes back as JSON."""

    @staticmethod
    def task_of(tasks_file, task_name):
        return next(t for t in walk(yaml.safe_load((ROOT / tasks_file).read_text())) if t.get("name") == task_name)

    def choose(self, task, result, facts=None, extra=None, defaults=None):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out.json"
            play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
                     "vars_files": [str(ROOT / "versions.yml"), *([str(ROOT / defaults)] if defaults else [])],
                     "vars": {"ansible_facts": facts or {}},
                     "tasks": [task, {"ansible.builtin.copy": {"dest": str(out), "content": "{{ " + result + " | to_json }}"}}]}]
            (Path(d) / "play.yml").write_text(yaml.safe_dump(play))
            r = ts.run(ts.ansible_playbook(), "-i", "localhost,", "-e", f"ansible_python_interpreter={sys.executable}",
                       *(["-e", json.dumps(extra)] if extra else []), str(Path(d) / "play.yml"), cwd=ROOT,
                       env=child_env({"ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCAL_TEMP": str(Path(d) / "tmp")}))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            return json.loads(out.read_text())

    def test_docker_debian13_set(self):
        versions = yaml.safe_load((ROOT / "versions.yml").read_text())
        task = self.task_of("roles/docker/tasks/main.yml", "Pick the pinned Docker package set")
        pick = lambda facts: self.choose(task, "_docker_packages", facts)
        self.assertEqual(pick({"distribution": "Debian", "distribution_major_version": "13"}), versions["docker_packages_debian13"])
        self.assertEqual(pick({"distribution": "Debian", "distribution_major_version": "12"}), versions["docker_packages"])
        self.assertEqual(pick({"distribution": "Ubuntu", "distribution_major_version": "26"}), versions["docker_packages"])

    def test_deploy_authorized_key_override(self):
        # The authorized_key task's own `key`, read as a fact so the test never touches an authorized_keys file.
        wanted = self.task_of("roles/tailnet_host/tasks/base.yml", "Authorise the deploy key")["ansible.posix.authorized_key"]["key"]
        key = lambda extra: self.choose({"ansible.builtin.set_fact": {"_probe": wanted}}, "_probe", extra=extra,
                                        defaults="roles/tailnet_host/defaults/main.yml")
        self.assertEqual(key({"deploy_ssh_public_key": "ssh-ed25519 AAAA-edge"}), "ssh-ed25519 AAAA-edge")
        self.assertEqual(key({"deploy_ssh_public_key": "ssh-ed25519 AAAA-edge", "deploy_authorized_key": "ssh-ed25519 AAAA-node"}),
                         "ssh-ed25519 AAAA-node")


if __name__ == "__main__":
    unittest.main()

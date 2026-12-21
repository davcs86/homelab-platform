#!/usr/bin/env python3
"""Validates tenant manifests and the registry (edge_tenants, edge_links) and builds the tenant model; render() resolves
one tenant's env values and secret files. Manifests are data: nothing in them is run or templated."""
import argparse
import atexit
import contextlib
import functools
import ipaddress
import json
import os
import posixpath
import re
import select
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from pathlib import Path

import jinja2
import yaml

import core_secret_keys
import instance
from jsonschema import Draft202012Validator, validators
from jsonschema.exceptions import SchemaError, ValidationError, best_match
from referencing import Registry
from referencing.exceptions import Unresolvable
from referencing.jsonschema import DRAFT202012

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas"
CORE_TEMPLATES = Path(__file__).resolve().parent.parent / "roles/stack/templates"
SUBNET_RANGE = ipaddress.ip_network("172.16.200.0/22")
SUBNET_PREFIX = 28
CERTIFICATE_HOURS = 336
TLS_MEMBERS = ("ca_crt", "ca_key", "server_crt", "server_key")
# Env files hold single-quoted values: none of these may reach one unescaped.
ENV_FORBIDDEN = ("'", "\\", "\r", "\n")
REF = re.compile(r"\$\{([^}]*)\}")
MAX_DEPTH = 10
# Host ports the core binds: its compose file's literal publishes and Caddy's admin API, plus the inventory's core ports.
CORE_HOST_PORTS = {8080: "headscale", 9090: "headscale", 2586: "ntfy", 2019: "caddy"}
CORE_PORT_VARS = ("gatus_port", "authelia_port", "lldap_ui_port", "beszel_port")
# A link adds a network to this core service in roles/stack/templates/compose.yml.j2.
LINK_CORE_SERVICES = ("authelia", "lldap")
# `ldap: true` gives service LDAP_SERVICE these LDAP_ENV names and the directory's CA at LDAP_CA_PATH (the tenant kit's
# contract), over LDAPS to the core's lldap on a directory link; LDAPS_SET is the certificate's tls_set in SOPS.
LDAP_SERVICE = "api"
LDAP_ENV = ("LDAP_URL", "LDAP_BASE_DN", "LDAP_BIND_DN", "LDAP_BIND_PASSWORD", "LDAP_CA_FILE")
LDAP_CA_PATH = "/etc/ssl/ldap-ca.pem"
LDAPS_HOST, LDAPS_PORT = "lldap", 6360
LDAPS_SET = "lldap_ldaps"
LDAP_ACCOUNT_PREFIX = "svc-"
LDAP_MARKER_DOMAIN = "ldap.invalid"
# The registry schema's tenant name: also the only directory name under tenants/ the retire tasks act on.
TENANT_NAME_PATTERN = json.loads((SCHEMAS / "tenant-registry.schema.json").read_text())["$defs"]["tenant_name"]["pattern"]
# A declared pattern runs in a child killed after MATCH_SECONDS (the guarantee); lengths and shape only refuse early.
MATCH_SECONDS = 1.0
PATTERN_SECONDS_TOTAL = 5.0
MAX_PATTERN_LENGTH = 256
MAX_CHECKED_LENGTH = 1024
# lldap v0.6.3 stores a group name in a 255-character column, unique without regard to case.
LLDAP_GROUP_NAME_MAX = 255
# ... and a user's id and email in 255-character columns (users table, read on the pinned image 2026-12-02).
LLDAP_USER_ID_MAX = 255


def python_pattern(pattern: str) -> str:
    """An ECMA-262 pattern (the schemas' and the manifests' dialect) for Python's re: `$` outside a class becomes `\\Z`,
    the string's end; Python's `$` also matches before a final newline, which would let "ok\\n" pass. `[]` and `[^]`, which
    Python reads as the start of a longer class, become a never-match and an any-character class."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if not in_class and pattern.startswith(("[]", "[^]"), i):  # ECMA-262's empty class and its any-character class
            empty = pattern.startswith("[]", i)
            out.append(r"(?!)" if empty else r"[\s\S]")
            i += 2 if empty else 3
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "$":
            c = r"\Z"
        out.append(c)
        i += 1
    return "".join(out)


def _quantifier_at(pattern: str, i: int) -> tuple[bool, bool]:
    """(repeats, varies) for a quantifier at pattern[i]: can it match more than once; is its count not fixed (`?`, `*`,
    `+`, `{n,}`, `{n,m}` with m > n)."""
    if pattern[i:i + 1] in ("*", "+"):
        return True, True
    if pattern[i:i + 1] == "?":
        return False, True
    m = re.match(r"\{(\d+)(,(\d*))?\}", pattern[i:])
    if not m:
        return False, False
    low = int(m.group(1))
    high = low if m.group(2) is None else None if m.group(3) == "" else int(m.group(3))
    return high is None or high > 1, high is None or high > low


def _repeated_group_repeats(pattern: str) -> bool:
    """Whether a repeated group holds an alternation or a variably counted atom (`(a+)+`, `(aa?)+`, `(a|aa)*`): an early,
    readable refusal of exponential shapes; MATCH_SECONDS bounds every shape, these and the rest."""
    stack, i, in_class = [False], 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = not pattern.startswith("[]", i)  # ECMA-262's empty class ends at once
            i += 1 if in_class else 2
            continue
        elif c == "(":
            stack.append(False)
            if pattern.startswith("(?", i):  # a group modifier (?: (?= (?! (?<= (?<!), not a quantifier
                i += 2
        elif c == ")" and len(stack) > 1:
            inner = stack.pop()
            repeats, varies = _quantifier_at(pattern, i + 1)
            if inner and repeats:
                return True
            stack[-1] = stack[-1] or inner or varies
        elif c == "|" or _quantifier_at(pattern, i)[1]:
            stack[-1] = True
        i += 1
    return False


# Reads [seq, pattern, value] JSON lines on stdin and answers "<seq> 1|0|E"; it imports nothing of the model or a manifest.
_CHILD = """import json, re, sys
sys.stdout.write("ready\\n"); sys.stdout.flush()
for line in iter(sys.stdin.readline, ""):
    seq, pattern, value = json.loads(line)
    try:
        answer = "1" if re.search(pattern, value) else "0"
    except Exception:
        answer = "E"
    sys.stdout.write(f"{seq} {answer}\\n"); sys.stdout.flush()
"""
# Why a value could not be checked; none holds the value.
_UNCHECKED = {"timeout": f"could not be checked against its pattern within {MATCH_SECONDS:g} s",
              "stopped": "could not be checked against its pattern: the checker stopped",
              "start": "could not be checked against its pattern: the checker did not start",
              "stale": "could not be checked against its pattern: the checker answered out of turn",
              "pattern": "could not be checked: its pattern does not run in Python's re"}


class _Matcher:
    """One child per process, matches serialised by a lock: a value reaches it on stdin only, and a match that outlasts
    its time, a dead child or an answer out of turn is killed, reaped and answered with a reason (a refusal)."""

    def __init__(self):
        self.proc, self.owner, self.seq, self.lock = None, None, 0, threading.Lock()
        self.depth, self.deadline, self.failure = 0, 0.0, None

    def stop(self):
        if self.proc is not None and self.owner == os.getpid():  # a forked copy leaves its parent's child alone
            self.proc.kill()
            self.proc.wait()
            self.proc.stdin.close()
            self.proc.stdout.close()
        self.proc = None

    def _answer(self, seconds):
        ready, _, _ = select.select([self.proc.stdout], [], [], seconds)
        return self.proc.stdout.readline().decode().strip() if ready else None

    def search(self, pattern: str, value: str, seconds: float) -> bool | str:
        """True or False, or the key of _UNCHECKED; anything raised meanwhile stops the child before it propagates."""
        with self.lock:
            try:
                if self.proc is None or self.owner != os.getpid() or self.proc.poll() is not None:
                    self.stop() if self.owner == os.getpid() else None
                    self.proc = subprocess.Popen([sys.executable, "-I", "-S", "-c", _CHILD], stdin=subprocess.PIPE,
                                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}, close_fds=True)
                    self.owner = os.getpid()
                    if self._answer(10) != "ready":
                        self.stop()
                        return "start"
                self.seq += 1
                self.proc.stdin.write((json.dumps([self.seq, pattern, value]) + "\n").encode())
                self.proc.stdin.flush()
                answer = self._answer(seconds)
            except OSError:
                self.stop()
                return "stopped"
            except BaseException:
                self.stop()
                raise
            if answer is None or answer == "":
                self.stop()
                return "timeout" if answer is None else "stopped"
            seq, _, result = answer.partition(" ")
            if seq != str(self.seq) or result not in ("1", "0", "E"):
                self.stop()
                return "stale"
            return "pattern" if result == "E" else result == "1"


_MATCHER = _Matcher()
atexit.register(_MATCHER.stop)


@contextlib.contextmanager
def _checking():
    """One pattern-checking budget (PATTERN_SECONDS_TOTAL) per build, pre-flight or render; after a value could not be
    checked, the rest of the call's matches are refused at once."""
    m = _MATCHER
    if m.depth == 0:
        m.deadline, m.failure = time.monotonic() + PATTERN_SECONDS_TOTAL, None
    m.depth += 1
    try:
        yield
    finally:
        m.depth -= 1


def _checked(fn):
    @functools.wraps(fn)
    def within_one_budget(*args, **kwargs):
        with _checking():
            return fn(*args, **kwargs)
    return within_one_budget


def _pattern_problem(pattern: str, value: str) -> str | None:
    """Runs a manifest-declared pattern on a value in the matcher child; the problem never holds the value."""
    if len(value) > MAX_CHECKED_LENGTH:
        return f"is longer than {MAX_CHECKED_LENGTH} characters, the most a pattern is checked against"
    with _checking():
        m = _MATCHER
        left = m.deadline - time.monotonic()
        if m.failure is not None:
            return "was not checked against its pattern: an earlier check in this run failed"
        if left <= 0:
            m.failure = f"could not be checked: pattern checking took longer than {PATTERN_SECONDS_TOTAL:g} s in all"
            return m.failure
        found = m.search(python_pattern(pattern), value, min(MATCH_SECONDS, left))
        if isinstance(found, str):
            m.failure = _UNCHECKED[found]
            return m.failure
        return None if found else "does not match its pattern"


def _pattern(validator, pattern, instance, schema):
    """The repo's own schemas' patterns, run in process: they are this repo's, not a manifest's."""
    if validator.is_type(instance, "string") and not re.search(python_pattern(pattern), instance):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


_SLOW = ("a string could not be checked", "a string was not checked")


def _declared_pattern(validator, pattern, instance, schema):
    if validator.is_type(instance, "string"):
        problem = _pattern_problem(pattern, instance)
        if problem:
            yield ValidationError(f"a string {problem}")


# Every schema here (the two of this repo and those a manifest declares) is checked with ECMA-262's `$`; `patternProperties`
# is not translated, so the manifest schema refuses it in a declared schema.
Validator = validators.extend(Draft202012Validator, {"pattern": _pattern})
DeclaredValidator = validators.extend(Draft202012Validator, {"pattern": _declared_pattern})


def _core_compose() -> dict:
    """The core project's name and its service, network and volume keys, as roles/stack/templates/compose.yml.j2 writes
    them (Jinja lines, the links among them, are skipped); `default` is the network Compose adds."""
    core, section = {"project": None, "services": [], "networks": ["default"], "volumes": []}, None
    for line in (CORE_TEMPLATES / "compose.yml.j2").read_text().splitlines():
        top = re.fullmatch(r"([a-z][a-z0-9_-]*):( .*)?", line)
        if top:
            section = top.group(1)
            core["project"] = top.group(2).strip() if section == "name" else core["project"]
            continue
        key = re.fullmatch(r"  ([a-z][a-z0-9_-]*):.*", line)
        if key and section in ("services", "networks", "volumes"):
            core[section].append(key.group(1))
    return core


def _core_caddy() -> dict:
    """From roles/stack/templates/Caddyfile.j2: the inventory variables naming a host the core serves (a site address or a
    `host` matcher), its literal rate-limit zones, and the zone suffixes every edge site gets (`{args[1]}_<suffix>`)."""
    text = (CORE_TEMPLATES / "Caddyfile.j2").read_text()
    hosts = set(re.findall(r"^\{\{ ([a-z_]+) \}\} \{$", text, re.M)) | set(re.findall(r"\bhost \{\{ ([a-z_]+) \}\}$", text, re.M))
    return {"hostname_vars": tuple(sorted(hosts)), "zones": re.findall(r"\bzone ([a-z0-9_]+) \{", text),
            "site_zone_suffixes": re.findall(r"\bzone \{args\[1\]\}(_[a-z0-9_]+) \{", text)}


# What the core owns, read from the files that define it; a tenant or link takes none of it.
CORE_COMPOSE = _core_compose()
CORE_CADDY = _core_caddy()
CORE_GATUS_ENDPOINTS = re.findall(r"^  - name: ([a-z0-9][a-z0-9-]*)$", (CORE_TEMPLATES / "gatus-config.yaml.j2").read_text(), re.M)
# The inventory variables the model reads to compare tenants with the core; site.yml's "Tenant model" passes each.
CORE_INPUT_VARS = CORE_PORT_VARS + CORE_CADDY["hostname_vars"] + ("edge_sites", "edge_monitors", "authelia_oidc_clients", "sso_groups",
                                                                    "lldap_base_dn", "authelia_ldap_bind_user")
CORE_OPTIONAL_INPUT_VARS = ("db_workloads",)  # absent on an edge without a database host; site.yml passes it defaulted


class TenantError(Exception):
    def __init__(self, tenant: str, message: str):
        super().__init__(f"{tenant}: {message}")
        self.tenant = tenant
        self.message = message


def load_vars(*sources: Path) -> dict:
    """Variables from each source in turn: a file, or a directory's *.yml in name order (an inventory's group_vars)."""
    raw = {}
    for f in (f for s in map(Path, sources) for f in (sorted(s.glob("*.yml")) if s.is_dir() else [s])):
        raw.update(yaml.safe_load(f.read_text()) or {})
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    resolved = dict(raw)
    for _ in range(MAX_DEPTH):
        nxt = {k: env.from_string(v).render(**resolved) if isinstance(v, str) else v for k, v in resolved.items()}
        if nxt == resolved:
            break
        resolved = nxt
    return resolved


def _validate(schema_name: str, doc, label: str) -> None:
    schema = json.loads((SCHEMAS / schema_name).read_text())
    error = best_match(Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).iter_errors(doc))
    if error is not None:
        where = ".".join(str(p) for p in error.absolute_path) or "(top level)"
        raise TenantError(label, f"{where}: {error.message}")


def _patterns(value, where: str):
    """Every `pattern` string in a manifest, the ones inside its declared JSON Schemas included."""
    if isinstance(value, Mapping):
        for k, v in value.items():
            if k == "pattern" and isinstance(v, str):
                yield f"{where}.{k}".lstrip("."), v
            else:
                yield from _patterns(v, f"{where}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _patterns(v, f"{where}[{i}]")


def _unresolved_refs(schema):
    """Each `$ref` in a declared schema's subschemas (as 2020-12 defines them) that does not resolve within the schema
    itself, with no other registry (not even jsonschema's bundled meta-schemas). `$dynamicRef` is not checked."""
    root = DRAFT202012.create_resource(schema)
    pending = [(root, Registry().resolver_with_root(root))]
    while pending:
        resource, resolver = pending.pop()
        ref = resource.contents.get("$ref") if isinstance(resource.contents, Mapping) else None
        if isinstance(ref, str):
            try:
                resolver.lookup(ref)
            except Unresolvable:
                yield ref
        pending.extend((sub, resolver.in_subresource(sub)) for sub in resource.subresources())


def _bare_yaml_problem(what: str, text: str) -> str | None:
    """A name written bare into a YAML file (Compose's project, network, volume and profile names, Authelia's policy
    names) must read back as that string; YAML 1.1 (PyYAML, Ansible) reads more words as non-strings than 1.2 does."""
    try:
        if yaml.safe_load(text) == text:
            return None
    except yaml.YAMLError:
        pass
    return f"{what} {text} is not a string to YAML, where it is written bare"


def _sops_key(tenant: str, name: str) -> str:
    return f"{tenant}_{name}".replace("-", "_")


def ldap_account(tenant: str) -> dict:
    """A tenant's read-only directory account and the email scripts/sso_sync.py sets on it (a user may change their own,
    so it never marks ownership: membership of lldap_strict_readonly alone does)."""
    name = f"{LDAP_ACCOUNT_PREFIX}{tenant}"
    return {"name": name, "email": f"{name}@{LDAP_MARKER_DOMAIN}"}


def _ldaps_keys() -> dict:
    return {m: f"{LDAPS_SET}_{m}" for m in TLS_MEMBERS}


def _halves(subnet: ipaddress.IPv4Network) -> list[ipaddress.IPv4Network]:
    return list(subnet.subnets(prefixlen_diff=1))


def _subnet(label: str, value: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(value)
    except ValueError as e:
        raise TenantError(label, f"subnet {value}: {e}") from None
    if net.prefixlen != SUBNET_PREFIX:
        raise TenantError(label, f"subnet {value} is not a /{SUBNET_PREFIX}")
    if not net.subnet_of(SUBNET_RANGE):
        raise TenantError(label, f"subnet {value} is outside {SUBNET_RANGE}")
    return net


def _upper_half(label: str, what: str, address: str, subnet: ipaddress.IPv4Network) -> str:
    ip = ipaddress.ip_address(address)
    if ip not in _halves(subnet)[1]:
        raise TenantError(label, f"{what}: address {address} is not in the upper half of {subnet}")
    if ip == subnet.broadcast_address:
        raise TenantError(label, f"{what}: address {address} is the broadcast address of {subnet}")
    return address


def _strings(value, where: str):
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            yield from _strings(v, f"{where}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _strings(v, f"{where}[{i}]")


def manifest_path(entry: dict) -> str:
    """The registry's `manifest` is a path, or a record {path, source, commit} once a bump has vendored it."""
    manifest = entry["manifest"]
    return manifest["path"] if isinstance(manifest, dict) else manifest


def _build_tenant(entry: dict, root: Path, vars: dict, links: dict, directory_link: dict | None) -> dict:
    name = entry["name"]

    def fail(message: str):
        return TenantError(name, message)

    manifest = yaml.safe_load((root / manifest_path(entry)).read_text())
    _validate("tenant-manifest.schema.json", manifest, name)
    for where, pattern in _patterns(manifest, ""):
        if len(pattern) > MAX_PATTERN_LENGTH:
            raise fail(f"{where}: a pattern of {len(pattern)} characters is longer than {MAX_PATTERN_LENGTH}")
        if "{," in pattern or re.search(r"\(\?[aiLmsux-]+[:)]", pattern):
            raise fail(f"{where}: {pattern!r}: `{{,` and inline flags read differently in ECMA-262 and Python's re")
        if _repeated_group_repeats(pattern):
            raise fail(f"{where}: {pattern!r}: a repeated group holds an alternation or a variably counted atom (exponential backtracking)")
        try:
            re.compile(python_pattern(pattern))
        except Exception as e:  # re.error, but also OverflowError and RecursionError: never a traceback
            raise fail(f"{where}: {pattern!r} is not a pattern this edge can check ({type(e).__name__}: {e})") from None
    # Validating with a schema the meta-schema refuses (array-form `items`, an unknown type) raises instead of reporting.
    for section in ("secrets", "settings"):
        for sname, decl in manifest.get(section, {}).items():
            if "schema" in decl:
                try:
                    Draft202012Validator.check_schema(decl["schema"], format_checker=None)
                except SchemaError as e:
                    where = ".".join([section, sname, "schema", *map(str, e.absolute_path)])
                    raise fail(f"{where}: {e.message}") from None
                for ref in _unresolved_refs(decl["schema"]):
                    raise fail(f"{section}.{sname}.schema: $ref {ref!r} does not resolve within the schema"
                               " (a declared schema may reference only itself)")
    if manifest["name"] != name:
        raise fail(f"manifest name {manifest['name']} does not match the registry name")
    subnet = _subnet(name, entry["subnet"])

    images = {}
    for key, image in manifest["images"].items():
        if key not in entry["images"]:
            raise fail(f"image {key} has no pin in the registry")
        pin = entry["images"][key]["pin"]
        value = vars.get(pin)
        if not isinstance(value, str) or not re.fullmatch(
                re.escape(image["repository"]) + r"(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}", value):
            raise fail(f"image {key}: {pin} is not {image['repository']} pinned by digest")
        images[key] = value
    for key in sorted(set(entry["images"]) - set(manifest["images"])):
        raise fail(f"registry pins image {key}, which the manifest does not declare")

    declared = dict(manifest.get("secrets", {}))
    # The instance names more secrets of the one kind the manifest declares for them, e.g. a key per app it registers.
    for sname in entry.get("extra_secrets", []):
        if "extra_secrets" not in manifest:
            raise fail("extra_secrets: the manifest declares no extra_secrets")
        if sname in declared:
            raise fail(f"extra_secrets: {sname} is already a manifest secret")
        declared[sname] = manifest["extra_secrets"]
    overrides = entry.get("secret_keys", {})
    for logical in sorted(set(overrides) - set(declared)):
        raise fail(f"secret_keys names {logical}, which the manifest does not declare")
    secret_keys, generated, owner = {}, [], []
    for sname, s in declared.items():
        key = overrides.get(sname, _sops_key(name, sname))
        if s["source"] == "owner":
            secret_keys[sname] = key
            owner.append(key)
        elif s["kind"] == "tls_set":
            secret_keys |= {f"{sname}.{m}": f"{key}_{m}" for m in TLS_MEMBERS}
            generated.append({"key": key, "kind": "tls_set", "params": {"server_name": s["server_name"]}})
        else:
            secret_keys[sname] = key
            generated.append({"key": key, "kind": s["kind"], "params": {"length": s["length"]} if "length" in s else {}})

    setting_decl = manifest.get("settings", {})
    given = entry.get("settings", {})
    for sname in sorted(set(given) - set(setting_decl)):
        raise fail(f"setting {sname} is not declared in the manifest")
    settings = {}
    for sname, decl in setting_decl.items():
        if sname not in given and "default" not in decl:
            raise fail(f"setting {sname} has no value and no default")
        value = given.get(sname, decl.get("default"))
        expected = {"boolean": bool, "integer": int, "string": str, "object": dict}[decl["type"]]
        if not isinstance(value, expected) or (decl["type"] == "integer" and isinstance(value, bool)):
            raise fail(f"setting {sname} is not of type {decl['type']}")
        if decl["type"] == "string" and not REF.search(value):
            if "enum" in decl and value not in decl["enum"]:
                raise fail(f"setting {sname} is not one of {decl['enum']}")
            problem = _pattern_problem(decl["pattern"], value) if "pattern" in decl else None
            if problem:
                raise fail(f"setting {sname} {problem}")
        settings[sname] = value

    services_decl = manifest["services"]
    refs = {}
    routes = []
    reg_routes = entry.get("routes", {})
    for rname in sorted(set(reg_routes) - set(manifest.get("routes", {}))):
        raise fail(f"registry has route {rname}, which the manifest does not declare")
    for rname, r in manifest.get("routes", {}).items():
        if rname not in reg_routes:
            raise fail(f"route {rname} has no registry entry")
        reg = reg_routes[rname]
        label = reg.get("label", r.get("default_label"))
        if label is None:
            raise fail(f"route {rname} has no label in the registry and no default_label")
        if r["service"] not in services_decl or "profile" in services_decl[r["service"]]:
            raise fail(f"route {rname}: service {r['service']} is not a started service of this tenant")
        rate_limits = []
        for rl in r.get("rate_limits", []):
            like = rl.get("like", rl["name"])
            if like not in vars.get("ratelimit", {}):
                raise fail(f"route {rname}: rate limit {rl['name']} is like ratelimit.{like}, which the inventory lacks")
            rate_limits.append({"zone": f"{name}_{rl['name']}", "like": like, "methods": rl.get("methods", []), "paths": rl.get("paths", [])})
        hostname = f"{label}.{vars[reg['zone'] + '_zone']}"
        routes.append({"tenant": name, "name": rname, "zone": reg["zone"], "hostname": hostname, "host_port": reg["host_port"],
                       "kind": r.get("kind", "proxy"), "path": r.get("path"), "body_limit": r.get("body_limit"),
                       "rate_limits": rate_limits, "strip_sso_cookie": r.get("strip_sso_cookie", False),
                       "staging_vm": r.get("staging_vm", "deny"), "flush": r.get("flush", False),
                       "service": r["service"], "container_port": r["port"]})
        refs[f"route.{rname}.origin"] = f"https://{hostname}"
        refs[f"route.{rname}.hostname"] = hostname
    general = [r for r in routes if r["zone"] == "public" and r["kind"] == "proxy"]
    for r in routes:
        r["general_zone"] = None if r not in general else f"{name}_general" if len(general) == 1 else f"{name}_{r['name']}_general"
    by_route = {r["name"]: r for r in routes}

    provides = manifest.get("provides", {})
    for pname, p in provides.items():
        if p["service"] not in services_decl or "profile" in services_decl[p["service"]]:
            raise fail(f"provides.{pname}: service {p['service']} is not a started service of this tenant")
    for pname, link in links.items():
        if pname not in provides:
            raise fail(f"link {link['name']} binds provides.{pname}, which the manifest does not declare")
    ldap = None
    if manifest.get("ldap"):
        api = services_decl.get(LDAP_SERVICE)
        if api is None or "profile" in api:
            raise fail(f"ldap: the manifest has no started service {LDAP_SERVICE}, the one the directory's values reach")
        for var in LDAP_ENV:
            if var in api.get("env", {}):
                raise fail(f"service {LDAP_SERVICE}: env {var} is the platform's for ldap")
        if any(f["path"] == LDAP_CA_PATH for f in api.get("files", [])):
            raise fail(f"service {LDAP_SERVICE}: file {LDAP_CA_PATH} is the platform's for ldap")
        if directory_link is None:
            raise fail("ldap: no edge_links entry with core_service lldap names this tenant")
        base_dn = vars["lldap_base_dn"]
        if any(c in base_dn for c in ENV_FORBIDDEN):
            raise fail("lldap_base_dn holds a character an env file cannot carry (', \\, CR or LF)")
        account = ldap_account(name)
        if max(len(account["name"]), len(account["email"])) > LLDAP_USER_ID_MAX:
            raise fail(f"ldap: directory account {account['name']} or its email is longer than lldap's {LLDAP_USER_ID_MAX} characters")
        key = f"lldap_bind_password_{name.replace('-', '_')}"
        secret_keys["ldap.bind_password"] = key
        generated.append({"key": key, "kind": "token", "params": {"length": 48}})
        ldap = {"service": f"{name}-{LDAP_SERVICE}", "account": account["name"], "email": account["email"], "password_key": key,
                "ca_key": _ldaps_keys()["ca_crt"],
                "env": {"LDAP_URL": f"ldaps://{LDAPS_HOST}:{LDAPS_PORT}", "LDAP_BASE_DN": base_dn,
                        "LDAP_BIND_DN": f"uid={account['name']},ou=people,{base_dn}", "LDAP_CA_FILE": LDAP_CA_PATH}}
    elif directory_link is not None:
        raise TenantError(f"link {directory_link['name']}", f"tenant {name} does not set ldap")

    adopt = entry.get("adopt_volumes", {})
    volume_keys = list(dict.fromkeys(k for s in services_decl.values() for k in s.get("volumes", {})))
    for problem in [_bare_yaml_problem("volume", k) for k in volume_keys] + [
            _bare_yaml_problem("adopted volume", v) for v in adopt.values()] + [
            _bare_yaml_problem("profile", s["profile"]) for s in services_decl.values() if "profile" in s]:
        if problem:
            raise fail(problem)
    for vkey in sorted(set(adopt) - set(volume_keys)):
        raise fail(f"adopt_volumes names {vkey}, which no service mounts")
    volumes = [{"key": k, "name": adopt.get(k, f"{name}_{k}"), "external": k in adopt} for k in volume_keys]
    volume_names = {v["key"]: v["name"] for v in volumes}

    services = []
    for skey, s in services_decl.items():
        where = f"service {skey}"
        if s["image"] not in images:
            raise fail(f"{where}: image {s['image']} is not declared")
        for dep in s.get("depends_on", []):
            if dep not in services_decl or dep == skey:
                raise fail(f"{where}: depends_on {dep} is not another service of this tenant")
        profile = s.get("profile")
        if profile and (s.get("addresses") or s.get("files")):
            raise fail(f"{where}: a profile service has no network and no secret files")
        import_from = s.get("env", {}).get("IMPORT_FROM")
        if import_from is not None:
            legacy = s.get("volumes", {}).get("legacy")
            if not isinstance(legacy, dict) or legacy["path"] != import_from:
                raise fail(f"{where}: IMPORT_FROM {import_from} needs a read-only volume legacy mounted at {import_from}")
            if "legacy" not in adopt:
                raise fail(f"{where}: IMPORT_FROM needs adopt_volumes.legacy, the existing volume it imports")
            if volume_names.get("data") == volume_names["legacy"]:
                raise fail(f"{where}: IMPORT_FROM needs data and legacy to be different volumes; both are {volume_names['legacy']}")
        files = []
        for f in s.get("files", []):
            if f["secret"] not in secret_keys or declared[f["secret"].split(".")[0]].get("type") == "object":
                raise fail(f"{where}: file {f['path']} reads {f['secret']}, which is not a declared string secret")
            if {".", ".."} & set(f["path"].split("/")):
                raise fail(f"{where}: file {f['path']} has a . or .. component")
            files.append({"path": f["path"], "source": f"files/{skey}/{posixpath.basename(f['path'])}",
                          "secret": f["secret"], "uid": f["uid"], "mode": f["mode"]})
        if ldap and skey == LDAP_SERVICE:  # a public certificate, read like any secret file
            files.append({"path": LDAP_CA_PATH, "source": f"files/{skey}/{posixpath.basename(LDAP_CA_PATH)}", "secret": None,
                          "key": ldap["ca_key"], "uid": 10001, "mode": "0444"})
        if len({f["source"] for f in files}) != len(files):
            raise fail(f"{where}: two secret files share a file name")
        addresses = {}
        if "default" in s.get("addresses", {}):
            addresses["default"] = _upper_half(name, where, s["addresses"]["default"], subnet)
            other = next((x["key"] for x in services if x["addresses"].get("default") == addresses["default"]), None)
            if other:
                raise fail(f"address {addresses['default']} is claimed by both service {other} and service {skey}")
        svc_links = []
        for pname, link in links.items():
            if provides[pname]["service"] == skey:
                addresses[pname] = link["address"]
                svc_links.append({"name": link["name"], "network": f"edge_{link['name']}", "address": link["address"]})
        if ldap and skey == LDAP_SERVICE:
            svc_links.append({"name": directory_link["name"], "network": f"edge_{directory_link['name']}", "address": None})
        for net, address in addresses.items():
            refs[f"service.{skey}.address.{net}"] = address
        refs[f"service.{skey}.host"] = f"{name}-{skey}"
        services.append({
            "key": skey, "name": f"{name}-{skey}", "image": images[s["image"]], "env": dict(s.get("env", {})), "files": files,
            "volumes": [{"key": k, "name": volume_names[k], "target": t if isinstance(t, str) else t["path"],
                         "read_only": not isinstance(t, str)} for k, t in s.get("volumes", {}).items()],
            "ports": [{"host_port": r["host_port"], "container_port": r["container_port"]} for r in routes if r["service"] == skey],
            "depends_on": [f"{name}-{d}" for d in s.get("depends_on", [])], "mem_limit": s["mem_limit"],
            "stop_grace_period": s.get("stop_grace_period"), "healthcheck": s.get("healthcheck"),
            "needs_sso_issuer": s.get("needs_sso_issuer", False), "profile": profile, "addresses": addresses,
            "links": svc_links, "gw_priority": 1 if svc_links else None,
        })
    by_service = {s["key"]: s for s in services}

    oidc_clients, lifespans, oidc_pairs = [], {}, []
    for c in manifest.get("oidc", []):
        if c["route"] not in by_route:
            raise fail(f"oidc client {c.get('name', c['client'])}: route {c['route']} is not declared")
        r = by_route[c["route"]]
        origin = f"https://{r['hostname']}"
        if c["client"] == "web":
            if "oidc.web.id" in refs:
                raise fail("oidc declares more than one web client")
            key = f"authelia_client_secret_{name.replace('-', '_')}"
            secret_keys["oidc.web"] = key
            oidc_pairs.append(key)
            oidc_clients.append({"id": name, "kind": "web", "group": name, "redirect_uri": origin + c["redirect_path"], "key": f"{key}_pbkdf2",
                                 "groups": c.get("groups", False)})
            refs["oidc.web.id"] = name
        else:
            cid = f"{name}-{c['name']}"
            if f"oidc.{c['name']}.id" in refs:
                raise fail(f"oidc client {c['name']} is declared twice")
            client = {"id": cid, "kind": "mcp", "group": name, "audience": origin + (r["path"] or ""), "scopes": c["scopes"],
                      "groups": c.get("groups", False)}
            lifespan = {k: c[k] for k in ("access_token", "refresh_token") if k in c}
            if lifespan:
                lifespans[cid] = lifespan
                client["lifespan"] = cid
            oidc_clients.append(client)
            refs[f"oidc.{c['name']}.id"] = cid

    role_groups = []
    for role in manifest.get("roles", []):
        group = f"{name}-{role}"
        if len(group) > LLDAP_GROUP_NAME_MAX:
            raise fail(f"role {role}: group {group} is longer than lldap's {LLDAP_GROUP_NAME_MAX} characters")
        role_groups.append({"name": group, "tenant": name, "role": role})

    probes = []
    for p in manifest.get("probes", []):
        cert = p.get("certificate")
        hours = CERTIFICATE_HOURS if cert is True else int(cert[:-1]) if cert else None
        common = {"name": f"{name}-{p['name']}", "interval": p.get("interval", "1m"), "certificate_hours": hours}
        if p.get("kind", "http") == "http":
            if p["route"] not in by_route:
                raise fail(f"probe {p['name']}: route {p['route']} is not declared")
            r = by_route[p["route"]]
            probes.append({**common, "group": "public" if r["zone"] == "public" else "edge", "kind": "http",
                           "url": f"https://{r['hostname']}{p['path']}", "method": p.get("method", "GET"), "status": p["status"]})
        else:
            address = by_service.get(p["service"], {}).get("addresses", {}).get(p["network"])
            if address is None:
                raise fail(f"probe {p['name']}: service {p['service']} has no address on network {p['network']}")
            probes.append({**common, "group": "edge", "kind": "starttls", "url": f"starttls://{address}:{p['port']}",
                           "method": None, "status": None})
    if len({p["name"] for p in probes}) != len(probes):
        raise fail("probe names repeat")

    backups = []
    for b in manifest.get("backup", []):
        if b["volume"] not in volume_names:
            raise fail(f"backup: volume {b['volume']} is not mounted by any service")
        if b["sqlite"] in (".", ".."):
            raise fail(f"backup: sqlite file {b['sqlite']} is not a file name")
        if any(x["file"] == b["sqlite"] for x in backups):
            raise fail(f"backup: sqlite file {b['sqlite']} is listed twice; both would land in {name}/ in the archive")
        backups.append({"tenant": name, "volume": volume_names[b["volume"]], "file": b["sqlite"], "uid": b["uid"]})

    # Names other tenants' (and, for some, the core's) can meet, each in the form it is finally used.
    of = f"of tenant {name}"
    claims = ([("OIDC client id", c["id"], f"the web client {of}" if c["kind"] == "web" else f"client {c['id'][len(name) + 1:]} {of}")
               for c in oidc_clients]
              + [("Gatus endpoint", p["name"].replace("_", "-"), f"probe {p['name'][len(name) + 1:]} {of}") for p in probes]
              + [("Caddy matcher", f"tenant_{name}_{r['name']}".replace("-", "_"), f"route {r['name']} {of}") for r in routes]
              + [("Compose service", s["name"], f"service {s['key']} {of}") for s in services]
              + [("Compose container", f"{name}-{s['name']}-1", f"service {s['key']} {of}") for s in services]
              + [("volume", v["name"], f"volume {v['key']} {of}") for v in volumes]
              + ([("directory account", ldap["account"], f"the directory account {of}")] if ldap else []))

    tenant = {
        "name": name, "dir": f"tenants/{name}", "subnet": str(subnet), "ip_range": str(_halves(subnet)[0]), "network": name,
        "services": services, "volumes": volumes, "secret_keys": secret_keys, "settings": settings,
        "secrets": declared, "setting_schemas": {k: d["schema"] for k, d in setting_decl.items() if d["type"] == "object"},
        "refs": refs, "ldap": ldap,
    }
    _check_references(tenant, setting_decl)
    for r in routes:
        del r["service"], r["container_port"]
    return {"tenant": tenant, "routes": routes, "probes": probes, "oidc_clients": oidc_clients, "lifespans": lifespans,
            "backups": backups, "generated": generated, "owner": owner, "oidc_pairs": oidc_pairs, "role_groups": role_groups,
            "claims": claims}


def _check_reference(tenant: dict, ref: str) -> bool:
    parts = ref.split(".")
    if ref in tenant["refs"] or ref == "platform.sso_issuer":
        return True
    if parts[0] == "secret" and len(parts) >= 2 and parts[1] in tenant["secrets"]:
        decl = tenant["secrets"][parts[1]]
        if decl.get("kind") == "tls_set":
            return len(parts) == 3 and parts[2] in TLS_MEMBERS
        return len(parts) == 2 or decl.get("type") == "object"
    if parts[0] == "setting" and len(parts) >= 2 and parts[1] in tenant["settings"]:
        return len(parts) == 2 or isinstance(tenant["settings"][parts[1]], dict)
    return ref == "oidc.web.secret" and "oidc.web" in tenant["secret_keys"]


def _check_references(tenant: dict, setting_decl: dict) -> None:
    values = [(f"services.{s['key']}.env", s["env"]) for s in tenant["services"]]
    values.append(("settings", tenant["settings"]))
    for base, value in values:
        for where, text in _strings(value, base):
            for ref in REF.findall(text):
                if not _check_reference(tenant, ref):
                    raise TenantError(tenant["name"], f"{where}: unknown reference ${{{ref}}}")
    for s in tenant["services"]:
        for var, v in s["env"].items():
            if isinstance(v, Mapping) and "when" in v:
                sname = v["when"].split(".", 1)[1]
                if setting_decl.get(sname, {}).get("type") != "boolean":
                    raise TenantError(tenant["name"], f"services.{s['key']}.env.{var}: when names {v['when']}, not a boolean setting")


def _core(vars: dict, root: Path) -> dict:
    """What the core owns, by class, each with the source a refusal names (never a value but a name)."""
    missing = [n for n in CORE_INPUT_VARS if n not in vars]
    if missing:
        raise TenantError("registry", f"core variables missing: {', '.join(missing)}")
    hosts = yaml.safe_load(f.read_text()) if (f := instance.inventory_file(root)).is_file() else {}
    try:
        core_keys = core_secret_keys.core_keys(vars, hosts)
    except ValueError as e:
        raise TenantError("registry", str(e)) from None
    bind_user = vars["authelia_ldap_bind_user"]
    if bind_user.lower().startswith(LDAP_ACCOUNT_PREFIX):
        raise TenantError("registry", f"authelia_ldap_bind_user {bind_user} is in the directory accounts' namespace ({LDAP_ACCOUNT_PREFIX})")
    sites, project = vars["edge_sites"], CORE_COMPOSE["project"]
    hostnames = {vars[v].lower(): f"the core ({v})" for v in CORE_CADDY["hostname_vars"]}
    hostnames |= {s["hostname"].lower(): f"the core (edge site {s['name']})" for s in sites}
    zones = {z: "the core (Caddyfile.j2)" for z in CORE_CADDY["zones"]}
    zones |= {f"{s['name']}{x}": f"the core (edge site {s['name']})" for s in sites for x in CORE_CADDY["site_zone_suffixes"]}
    return {
        "ports": {**CORE_HOST_PORTS, **{int(vars[n]): n for n in CORE_PORT_VARS}}, "hostnames": hostnames, "zones": zones,
        "keys": {k: f"the core ({source})" for k, source in core_keys.items()}
        | {m["key"]: f"the core (heartbeat {m['name']}, edge_monitors)" for m in vars["edge_monitors"] if m.get("kind") == "heartbeat"},
        "derived": {
            "OIDC client id": {c["id"]: f"core client {c['id']} (authelia_oidc_clients)" for c in vars["authelia_oidc_clients"]},
            "Gatus endpoint": {n.replace("_", "-"): f"core endpoint {n} (gatus-config.yaml.j2)" for n in CORE_GATUS_ENDPOINTS}
            | {m["name"].replace("_", "-"): f"core endpoint {m['name']} (edge_monitors)" for m in vars["edge_monitors"]},
            "Compose container": {f"{project}-{s}-1": f"core service {s}" for s in CORE_COMPOSE["services"]},
            "volume": {f"{project}_{v}": f"core volume {v}" for v in CORE_COMPOSE["volumes"]},
            "directory account": {bind_user: "Authelia's bind user (authelia_ldap_bind_user)"}},
    }


def _check_names(registry: dict) -> None:
    """Tenant and link names: each written bare into YAML reads back as itself, none is the core's (its Compose project,
    a service or a network of it), and a link's (a network key in the core's and its tenant's Compose files) is unique."""
    reserved = {CORE_COMPOSE["project"]: "the core Compose project (roles/stack/templates/compose.yml.j2)",
                **{n: f"core network {n}" for n in CORE_COMPOSE["networks"]}, **{s: f"core service {s}" for s in CORE_COMPOSE["services"]}}
    tenants, links = dict(reserved), dict(reserved)
    for label, name, table in [(n["name"], n["name"], tenants) for n in registry["edge_tenants"]] + [
            (f"link {lk['name']}", lk["name"], links) for lk in registry["edge_links"]]:
        problem = _bare_yaml_problem("name", name)
        if problem:
            raise TenantError(label, problem)
        _claim(table, "name" if table is tenants else "network name", name, label, f"tenant {name}" if table is tenants else label)
    for lk in registry["edge_links"]:
        if lk["name"] == lk["tenant"]:
            raise TenantError(f"link {lk['name']}", f"network name {lk['name']} is link {lk['name']} and the network of tenant {lk['tenant']}")


def _check_groups(built: list[dict], core_groups: list) -> None:
    """One directory group per name, compared as lldap compares them (case-insensitively). A tenant's name is reserved
    for its access group, whether or not it declares a client yet."""
    sources = {g.lower(): f"core group {g} (sso_groups)" for g in core_groups}
    for b in built:
        name = b["tenant"]["name"]
        for group, source in [(name, f"the access group of tenant {name}")] + [
                (g["name"], f"role {g['role']} of tenant {name}") for g in b["role_groups"]]:
            if group.lower() in sources:
                raise TenantError(name, f"group {group} is {source} and {sources[group.lower()]}")
            sources[group.lower()] = source


def _claim(table: dict, what: str, value: str, label: str, source: str) -> None:
    if value in table:
        raise TenantError(label, f"{what} {value} is {source} and {table[value]}")
    table[value] = source


def _check_collisions(built: list[dict], links: list[dict], core: dict) -> None:
    """One owner, the core included, per subnet, host port, hostname, rate-limit zone, SOPS key and derived name (Caddy
    matcher, Gatus endpoint, OIDC client id, Compose service and container, volume)."""
    networks = []
    for label, subnet in [(b["tenant"]["name"], b["tenant"]["subnet"]) for b in built] + [(f"link {lk['name']}", lk["subnet"]) for lk in links]:
        net = ipaddress.ip_network(subnet)
        for other_label, other in networks:
            if net.overlaps(other):
                raise TenantError(label, f"subnet {net} overlaps the subnet of {other_label} ({other})")
        networks.append((label, net))
    ports, hostnames, zones, keys = {}, dict(core["hostnames"]), dict(core["zones"]), dict(core["keys"])
    for b in built:
        name = b["tenant"]["name"]
        claimed = list(b["tenant"]["secret_keys"].values()) + [f"{k}_pbkdf2" for k in b["oidc_pairs"]]
        for key in claimed:
            if key in keys:
                raise TenantError(name, f"SOPS key {key} is already claimed by {keys[key]}")
            keys[key] = name
        for zone in [r["general_zone"] for r in b["routes"] if r["general_zone"]] + [z["zone"] for r in b["routes"] for z in r["rate_limits"]]:
            if zone in zones:
                raise TenantError(name, f"rate-limit zone {zone} is already used by {zones[zone]}")
            zones[zone] = name
        for r in b["routes"]:
            if r["host_port"] in core["ports"]:
                raise TenantError(name, f"host port {r['host_port']} is bound by the core ({core['ports'][r['host_port']]})")
            if r["host_port"] in ports:
                raise TenantError(name, f"host port {r['host_port']} is already used by {ports[r['host_port']]}")
            ports[r["host_port"]] = name
            if r["hostname"].lower() in hostnames:
                raise TenantError(name, f"hostname {r['hostname']} is already used by {hostnames[r['hostname'].lower()]}")
            hostnames[r["hostname"].lower()] = name
    derived = {what: dict(table) for what, table in core["derived"].items()}
    for b in built:
        for what, value, source in b["claims"]:
            _claim(derived.setdefault(what, {}), what, value, b["tenant"]["name"], source)


@_checked
def build(vars: dict, root: Path) -> dict:
    registry = {"edge_tenants": vars.get("edge_tenants") or [], "edge_links": vars.get("edge_links") or []}
    _validate("tenant-registry.schema.json", registry, "registry")
    names = [e["name"] for e in registry["edge_tenants"]]
    if len(set(names)) != len(names):
        raise TenantError("registry", "a tenant name repeats")
    _check_names(registry)
    core = _core(vars, root) if registry["edge_tenants"] else None

    links_by_tenant, directory_links = {}, {}
    for lk in registry["edge_links"]:
        label = f"link {lk['name']}"
        subnet = _subnet(label, lk["subnet"])
        if "address" in lk:
            _upper_half(label, "link", lk["address"], subnet)
        if lk["tenant"] not in names:
            raise TenantError(label, f"tenant {lk['tenant']} is not in the registry")
        if lk["core_service"] not in LINK_CORE_SERVICES:
            raise TenantError(label, f"core service {lk['core_service']} cannot join a link (only {', '.join(LINK_CORE_SERVICES)})")
        if lk["core_service"] == "lldap":
            if lk["tenant"] in directory_links:
                raise TenantError(label, f"{lk['tenant']} already has a directory link")
            directory_links[lk["tenant"]] = lk
            continue
        if lk["provides"] in links_by_tenant.setdefault(lk["tenant"], {}):
            raise TenantError(label, f"{lk['tenant']} provides.{lk['provides']} is already bound")
        links_by_tenant[lk["tenant"]][lk["provides"]] = lk

    built = [_build_tenant(e, Path(root), vars, links_by_tenant.get(e["name"], {}), directory_links.get(e["name"]))
             for e in registry["edge_tenants"]]
    if built:  # no tenant, no link: nothing to compare with the core
        _check_collisions(built, registry["edge_links"], core)
    _check_groups(built, vars.get("sso_groups") or [])

    model_links = []
    for lk in registry["edge_links"]:
        tenant = next(b["tenant"] for b in built if b["tenant"]["name"] == lk["tenant"])
        service = next(s for s in tenant["services"] if any(x["name"] == lk["name"] for x in s["links"]))
        model_links.append({"name": lk["name"], "network": f"edge_{lk['name']}", "subnet": lk["subnet"],
                            "ip_range": str(_halves(ipaddress.ip_network(lk["subnet"]))[0]), "core_service": lk["core_service"],
                            "tenant": lk["tenant"], "service": service["name"], "address": lk.get("address")})

    routes = [r for b in built for r in b["routes"]]
    ldap_tenants = [b["tenant"] for b in built if b["tenant"]["ldap"]]
    sso_groups = [b["tenant"]["name"] for b in built if b["oidc_clients"]]
    ldaps = None
    if ldap_tenants:
        keys = {m: k for m, k in _ldaps_keys().items() if m != "ca_key"}  # the CA's key stays in SOPS, for re-issuing
        names = [t["name"] for t in ldap_tenants]
        # What the deploy checks before lldap changes, by key, with the tenants that need it.
        required = ([{"key": t["ldap"]["password_key"], "tenants": [t["name"]], "pem": False} for t in ldap_tenants]
                    + [{"key": k, "tenants": names, "pem": True} for k in keys.values()])
        ldaps = {"host": LDAPS_HOST, "port": LDAPS_PORT, "key_names": keys, "required": required}
    return {
        "tenants": [b["tenant"] for b in built],
        "routes": routes,
        "probes": [p for b in built for p in b["probes"]],
        "oidc_clients": [c for b in built for c in b["oidc_clients"]],
        "sso_groups": sso_groups,
        "role_groups": [g for b in built for g in b["role_groups"]],
        "lifespans": {k: v for b in built for k, v in b["lifespans"].items()},
        "private_names": [r["hostname"] for r in routes if r["zone"] == "private"],
        "backups": [x for b in built for x in b["backups"]],
        "links": model_links,
        "generated_secrets": [g for b in built for g in b["generated"]]
                             + ([{"key": LDAPS_SET, "kind": "tls_set", "params": {"server_name": LDAPS_HOST}}] if ldaps else []),
        "owner_secrets": [k for b in built for k in b["owner"]],
        "oidc_pairs": [k for b in built for k in b["oidc_pairs"]],
        "tenant_name_pattern": python_pattern(TENANT_NAME_PATTERN),
        "ldaps": ldaps,
        "ldap_accounts": [{"tenant": t["name"], "name": t["ldap"]["account"], "email": t["ldap"]["email"],
                           "key": t["ldap"]["password_key"]} for t in ldap_tenants],
        "ldap_groups": [t["name"] for t in ldap_tenants if t["name"] not in sso_groups],
        "ldap_account_prefix": LDAP_ACCOUNT_PREFIX,
        "ldap_marker_domain": LDAP_MARKER_DOMAIN,
    }


def owned_keys(tenant: dict) -> dict[str, str]:
    """The SOPS keys that belong to the tenant's own file, each with its name there: the flat key without the tenant's
    prefix. The directory's and Authelia's keys for the tenant (client secret, bind password) stay the platform's."""
    prefix = f"{tenant['name']}_".replace("-", "_")
    return {key: key.removeprefix(prefix) for logical, key in tenant["secret_keys"].items()
            if logical.split(".")[0] in tenant["secrets"]}


def flat_secrets(tenant: dict, file: Mapping, secrets: Mapping) -> dict:
    """The secrets the renderer reads: the platform's, with the tenant's own file under its flat key names; a key the file
    lacks is the platform's."""
    return {**secrets, **{flat: file[name] for flat, name in owned_keys(tenant).items() if name in file}}


def flatten_files(model: dict, core: Mapping, tenant_files: Mapping[str, Mapping]) -> dict:
    """Every secret under its flat key name: the core files' and each tenant file's, by `owned_keys`."""
    out = dict(core)
    for t in model["tenants"]:
        out |= flat_secrets(t, tenant_files.get(t["name"], {}), {})
    return out


def secret_keys(root: Path, vars: dict) -> set[str]:
    model = build(vars, root)
    keys = {k for t in model["tenants"] for k in t["secret_keys"].values()}
    keys |= set(_ldaps_keys().values()) if model["ldaps"] else set()
    return keys | {f"{k}_pbkdf2" for k in model["oidc_pairs"]}


def bump_matrix(vars: dict, root: Path) -> list[dict]:
    """The bump workflow's matrix: each tenant's source repository and, in manifest order, its images' pin variables and
    repositories. A tenant with none of them is not bumped; these values reach a shell and the GitHub API."""
    defs = json.loads((SCHEMAS / "tenant-registry.schema.json").read_text())["$defs"]
    shapes = {"source": "<owner>/<repo> on GitHub", "image_repository": "<registry host>/<path>, without tag or digest"}
    skipped = set()
    for e in vars.get("edge_tenants") or []:
        if not isinstance(e, Mapping) or not isinstance(e.get("name"), str) or not isinstance(e.get("images"), Mapping):
            continue  # build() refuses the entry
        fields = [("source", e.get("source"), "source")] + [
            (f"images.{k}.repository", i.get("repository"), "image_repository") for k, i in e["images"].items() if isinstance(i, Mapping)]
        if all(value is None for _, value, _ in fields):
            skipped.add(e["name"])
            continue
        for field, value, shape in fields:
            if value is None:
                raise TenantError(e["name"], f"{field} is missing")
            if not isinstance(value, str) or not re.search(python_pattern(defs[shape]["pattern"]), value):
                raise TenantError(e["name"], f"{field} {value!r} is not {shapes[shape]}")
    build(vars, root)
    matrix = []
    for e in vars["edge_tenants"]:
        if e["name"] in skipped:
            continue
        images = []
        for key, image in yaml.safe_load((Path(root) / manifest_path(e)).read_text())["images"].items():
            repository = e["images"][key]["repository"]
            if repository != image["repository"]:
                raise TenantError(e["name"], f"images.{key}.repository {repository} is not the manifest's {image['repository']}")
            images.append({"name": key, "pin": e["images"][key]["pin"], "repository": repository})
        matrix.append({"tenant": e["name"], "source": e["source"], "images": images})
    return matrix


def _tojson(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).replace("'", "\\u0027")


class _Resolver:
    def __init__(self, tenant: dict, secrets: Mapping, vars: dict):
        self.tenant, self.secrets, self.vars = tenant, secrets, vars
        self.name = tenant["name"]

    def fail(self, message: str) -> TenantError:
        return TenantError(self.name, message)

    @staticmethod
    def walk(value, path: list[str], label: str, fail):
        for seg in path:
            if isinstance(value, Mapping) and seg in value:
                value = value[seg]
            else:
                raise fail(f"{label} has no {'.'.join(path)}")
        return value

    def lookup(self, ref: str, check: bool, depth: int):
        """Returns (value, SOPS key when the value is exactly one secret, else None)."""
        if depth > MAX_DEPTH:
            raise self.fail(f"references nest deeper than {MAX_DEPTH} at ${{{ref}}}")
        parts = ref.split(".")
        keys = self.tenant["secret_keys"]
        if parts[0] == "secret":
            tls = self.tenant["secrets"][parts[1]].get("kind") == "tls_set"
            key = keys[f"{parts[1]}.{parts[2]}"] if tls else keys[parts[1]]
            return self.walk(self.secrets[key], parts[3 if tls else 2:], key, self.fail), key
        if parts[0] == "setting":
            value = self.walk(self.tenant["settings"][parts[1]], parts[2:], f"setting {parts[1]}", self.fail)
            return self.value(value, check, depth + 1)
        if ref == "oidc.web.secret":
            return self.secrets[keys["oidc.web"]], keys["oidc.web"]
        if ref == "platform.sso_issuer":
            return f"https://{self.vars['authelia_public_hostname']}", None
        return self.tenant["refs"][ref], None

    def value(self, value, check: bool, depth: int = 0):
        """Resolves references inside a structure; a string that is exactly one reference keeps the referenced type."""
        if isinstance(value, str):
            whole = REF.fullmatch(value)
            if whole and not check:
                return self.lookup(whole.group(1), check, depth)
            return self.interpolate(value, check, depth), None
        if isinstance(value, Mapping):
            return {k: self.value(v, check, depth)[0] for k, v in value.items()}, None
        if isinstance(value, list):
            return [self.value(v, check, depth)[0] for v in value], None
        return value, None

    def interpolate(self, text: str, check: bool, depth: int) -> str:
        def one(m):
            value, key = self.lookup(m.group(1), check, depth)
            if isinstance(value, bool):
                value = "true" if value else "false"
            elif isinstance(value, (int, float)):
                value = str(value)
            elif not isinstance(value, str):
                raise self.fail(f"${{{m.group(1)}}} is not a scalar and cannot be part of a string")
            if check and any(c in value for c in ENV_FORBIDDEN):
                raise self.fail(f"{key or '${' + m.group(1) + '}'} holds a character an env file cannot carry (', \\, CR or LF)")
            return value
        return REF.sub(one, text)


def _shape_problems(tenant: dict, secrets: Mapping):
    """Each secret that is missing or does not fit its declaration, by key; never a value."""
    keys = tenant["secret_keys"]
    for sname, decl in tenant["secrets"].items():
        members = [keys[f"{sname}.{m}"] for m in TLS_MEMBERS] if decl.get("kind") == "tls_set" else [keys[sname]]
        for key in members:
            if key not in secrets:
                yield f"secret {key} is missing"
                continue
            value = secrets[key]
            if decl.get("type") == "object":
                errors = list(DeclaredValidator(decl["schema"]).iter_errors(value)) if isinstance(value, Mapping) else [None]
                slow = next((e for e in errors if e is not None and e.message.startswith(_SLOW)), None)
                if slow is not None:
                    yield f"secret {key} at {'.'.join(map(str, slow.absolute_path))} {slow.message[len('a string '):]}"
                elif errors:
                    yield f"secret {key} does not match its schema"
            elif not isinstance(value, str):
                yield f"secret {key} is not a string"
            elif decl.get("kind") == "tls_set" and not value.startswith("-----BEGIN "):
                yield f"secret {key} is not a PEM"
            elif len(value) < decl.get("min_length", 0):
                yield f"secret {key} is shorter than {decl['min_length']} characters"
            elif "pattern" in decl and (problem := _pattern_problem(decl["pattern"], value)):
                yield f"secret {key} {problem}"
    if "oidc.web" in keys and not (isinstance(secrets.get(keys["oidc.web"]), str) and secrets[keys["oidc.web"]]):
        yield f"secret {keys['oidc.web']} is missing"
    ldap = tenant.get("ldap")
    if ldap:
        password = secrets.get(ldap["password_key"])
        if not (isinstance(password, str) and password):
            yield f"secret {ldap['password_key']} is missing"
        elif any(c in password for c in ENV_FORBIDDEN):
            yield f"{ldap['password_key']} holds a character an env file cannot carry (', \\, CR or LF)"
        ca = secrets.get(ldap["ca_key"])
        if not isinstance(ca, str):
            yield f"secret {ldap['ca_key']} is missing"
        elif not ca.startswith("-----BEGIN "):
            yield f"secret {ldap['ca_key']} is not a PEM"


def _check_secrets(tenant: dict, secrets: Mapping) -> None:
    problem = next(_shape_problems(tenant, secrets), None)
    if problem:
        raise TenantError(tenant["name"], problem)


def _setting_problems(tenant: dict, r: _Resolver):
    """Each object setting that, resolved, fails its declared schema: by setting, path and rule, never a value (one may
    hold a secret's)."""
    for sname, schema in tenant["setting_schemas"].items():
        try:
            errors = list(DeclaredValidator(schema).iter_errors(r.value(tenant["settings"][sname], False)[0]))
        except TenantError as e:
            yield e.message
            continue
        slow = next((e for e in errors if e.message.startswith(_SLOW)), None)
        error = slow or best_match(errors)
        if error is not None:
            where = ".".join(str(p) for p in error.absolute_path) or "(top level)"
            yield (f"setting {sname} at {where} {slow.message[len('a string '):]}" if slow
                   else f"setting {sname} does not match its schema at {where} ({error.validator})")


@_checked
def secret_problems(tenant: dict, secrets: Mapping, vars: dict) -> list[str]:
    """What render() would refuse in the secrets and settings, as messages that name keys and setting paths only; empty
    when render() can proceed."""
    problems = list(_shape_problems(tenant, secrets))
    if problems:
        return problems
    r = _Resolver(tenant, secrets, vars)
    problems.extend(p for p in _setting_problems(tenant, r) if p not in problems)
    for s in tenant["services"]:
        for v in s["env"].values():
            if isinstance(v, Mapping) and "when" in v and tenant["settings"][v["when"].split(".", 1)[1]] is not True:
                continue
            try:
                if isinstance(v, Mapping) and "json" in v:
                    r.value(v["json"], False)  # a path into an object secret that is not there names its key and path
                else:
                    r.interpolate(v if isinstance(v, str) else v["value"], True, 0)
            except TenantError as e:
                if e.message not in problems:
                    problems.append(e.message)
    return problems


@_checked
def render(tenant: dict, secrets: Mapping, vars: dict) -> dict:
    _check_secrets(tenant, secrets)
    r = _Resolver(tenant, secrets, vars)
    problem = next(_setting_problems(tenant, r), None)
    if problem:
        raise r.fail(problem)
    env = {}
    for s in tenant["services"]:
        out = env[s["name"]] = {}
        for var, v in s["env"].items():
            if isinstance(v, str):
                text = v
            elif "json" in v:
                out[var] = _tojson(r.value(v["json"], False)[0])
                continue
            elif tenant["settings"][v["when"].split(".", 1)[1]] is True:
                text = v["value"]
            else:
                continue
            if any(c in REF.sub("", text) for c in ENV_FORBIDDEN):
                raise r.fail(f"{s['name']} {var} holds a character an env file cannot carry (', \\, CR or LF)")
            out[var] = r.interpolate(text, True, 0)
        ldap = tenant.get("ldap")
        if ldap and ldap["service"] == s["name"]:
            out |= ldap["env"] | {"LDAP_BIND_PASSWORD": secrets[ldap["password_key"]]}
    files = [{"path": f["source"], "content": secrets[f.get("key") or tenant["secret_keys"][f["secret"]]], "uid": f["uid"],
              "mode": f["mode"], "service": s["name"]} for s in tenant["services"] for f in s["files"]]
    return {"env": env, "files": files}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="bump-matrix: print the bump workflow's matrix for the instance's registry as one line of JSON")
    ap.add_argument("command", choices=["bump-matrix"])
    ap.parse_args()
    import instance
    try:
        print(json.dumps(bump_matrix(load_vars(*instance.edge_vars_files()), instance.instance_dir()), separators=(",", ":")))
    except TenantError as e:
        sys.exit(str(e))

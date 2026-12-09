#!/usr/bin/env python3
"""Captures what the tree renders for tenants (env files, Caddy handles, Gatus endpoints, OIDC clients, SSO groups,
private names, backup lines, compose services) from the instance's inventory and fake secrets, and diffs two captures.

  tenant-snapshot.py capture <out.json>
  tenant-snapshot.py diff <before.json> <after.json> [--allow <renames.yml>]

renames.yml maps a section to {old name: new name}; the names are the section's keys, plus Caddy matcher and
rate-limit zone names (section caddy) and custom lifespan names (section oidc_clients)."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import jinja2
import jinja2.nativetypes
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import instance  # noqa: E402
import tenant_model  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "roles/stack/templates"
TENANT_TASKS = ROOT / "roles/tenant/tasks/tenant.yml"
SECTIONS = ("env", "caddy", "gatus", "oidc_clients", "sso_groups", "private_names", "backups", "compose")


# ---------- fake secrets ----------

def fake(path: str) -> str:
    """43 hex characters per key path: meets the token minimums and the 43-character base64url key pattern in use."""
    return "f" + hashlib.sha256(path.encode()).hexdigest()[:42]


class FakeSecrets(dict):
    def __missing__(self, key):
        return fake(key)


def fake_secrets() -> FakeSecrets:
    """The committed SOPS file's shape (its key names and nesting are plaintext) with every leaf faked; a leaf inside a
    map (commsgun's sender map) is an address, the shape its manifest's schema checks."""
    def leaf(value, path):
        if isinstance(value, dict):
            return {k: leaf(v, f"{path}.{k}") for k, v in value.items()}
        if isinstance(value, list):
            return [leaf(v, f"{path}[{i}]") for i, v in enumerate(value)]
        return f"{fake(path)}@example.com" if "." in path else fake(path)
    core = {k: v for f in instance.secret_files() for k, v in yaml.safe_load(f.read_text()).items()}
    vars_ = tenant_model.load_vars(*instance.edge_vars_files())
    doc = tenant_model.flatten_files(tenant_model.build(vars_, instance.instance_dir()), core,
                                     {n: yaml.safe_load(f.read_text()) for n, f in instance.tenant_secret_files().items()})
    return FakeSecrets({k: leaf(v, k) for k, v in doc.items() if k != "sops"})


# ---------- rendering ----------

def deep_resolve(value, ctx: dict, env: jinja2.Environment):
    if isinstance(value, str) and "{{" in value:
        return env.from_string(value).render(**ctx)
    if isinstance(value, dict):
        return {k: deep_resolve(v, ctx, env) for k, v in value.items()}
    if isinstance(value, list):
        return [deep_resolve(v, ctx, env) for v in value]
    return value


def environments(ctx: dict):
    """A text and a native Jinja environment with the Ansible filters, tests and lookup the rendered sources use."""
    out = []
    for cls in (jinja2.Environment, jinja2.nativetypes.NativeEnvironment):
        e = cls(undefined=jinja2.StrictUndefined, loader=jinja2.FileSystemLoader([TEMPLATES, ROOT]))
        e.filters["to_json"] = lambda v, **kw: json.dumps(v, **kw)
        e.filters["to_nice_json"] = lambda v, **kw: json.dumps(v, indent=4, **kw)
        e.filters["regex_replace"] = lambda v, pattern, repl="": re.sub(pattern, repl, v)
        e.tests["match"] = lambda v, pattern: re.match(pattern, v) is not None
        out.append(e)
    text, native = out

    def lookup(kind, name):
        if kind not in ("template", "ansible.builtin.template"):
            raise ValueError(f"lookup {kind} is not supported")
        return text.get_template(name).render(**ctx)
    for e in out:
        e.globals["lookup"] = lookup
    return text, native


def context():
    raw = tenant_model.load_vars(*instance.edge_vars_files())
    model = tenant_model.build(raw, instance.instance_dir())
    # Deploy sets staging_vm_ips from headscale; a placeholder makes the staging guard's position part of the capture.
    ctx = {**raw, "ansible_managed": "tenant-snapshot", "staging_vm_ips": ["192.0.2.10"], "edge_secrets": fake_secrets(),
           "edge_tenant_model": model}
    text, native = environments(ctx)
    for _ in range(tenant_model.MAX_DEPTH):  # nested values reference each other too
        nxt = {k: deep_resolve(v, ctx, text) for k, v in ctx.items()}
        if nxt == ctx:
            break
        ctx.clear()
        ctx.update(nxt)
    ctx["edge_secrets"] = fake_secrets()
    return ctx, text, native, model


def all_tasks(tasks):
    """Every task, depth first through blocks."""
    for t in tasks or []:
        yield t
        for key in ("block", "rescue", "always"):
            yield from all_tasks(t.get(key))


# ---------- env ----------

def parse_dotenv(text: str) -> dict:
    """Compose's dotenv rules for unquoted and single-quoted values; double quotes and $ expansion are refused."""
    out, i = {}, 0
    while i < len(text):
        line_end = text.find("\n", i)
        line_end = len(text) if line_end < 0 else line_end
        line = text[i:line_end].strip()
        if not line or line.startswith("#"):
            i = line_end + 1
            continue
        m = re.match(r"[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*", text[i:])
        if not m:
            raise ValueError(f"not an env line: {line.split('=')[0]}")
        name, j = m.group(1), i + m.end()
        if text[j:j + 1] == "'":
            k = j + 1
            while True:
                k = text.find("'", k)
                if k < 0:
                    raise ValueError(f"{name}: unterminated single quote")
                if text[k - 1] != "\\":
                    break
                k += 1
            out[name] = text[j + 1:k]
            rest_end = text.find("\n", k)
            i = len(text) if rest_end < 0 else rest_end + 1
            continue
        if text[j:j + 1] == '"':
            raise ValueError(f"{name}: double-quoted values are not supported")
        end = text.find("\n", j)
        end = len(text) if end < 0 else end
        value = text[j:end].replace("\r", "").split(" #", 1)[0].rstrip()
        if "$" in value:
            raise ValueError(f"{name}: an unquoted value with $ would be expanded by Compose")
        out[name] = value
        i = end + 1
    return out


def short_service(tenant: str, service: str) -> str:
    return service[len(tenant) + 1:] if service.startswith(tenant + "-") else service


def tenant_files(text, ctx: dict, tenant: dict, rendered: dict) -> dict:
    """What roles/tenant writes in a tenant's directory, by file name: its compose file and one env file per service."""
    tasks = yaml.safe_load(TENANT_TASKS.read_text())
    env_task = next(t for t in all_tasks(tasks) if t.get("name") == "Env files")["ansible.builtin.copy"]
    out = {"compose.yml": text.get_template("roles/tenant/templates/compose.yml.j2").render(**{**ctx, "tenant": tenant})}
    for s in tenant["services"]:
        scope = {**ctx, "_tenant_rendered": rendered, "item": s, "_dir": "."}
        out[text.from_string(env_task["dest"]).render(**scope).removeprefix("./")] = text.from_string(env_task["content"]).render(**scope)
    return out


def capture_env(model, tenants) -> dict:
    return {f"{t['name']}/{s['key']}": parse_dotenv(tenants[t["name"]][f"{s['name']}.env"])
            for t in model["tenants"] for s in t["services"]}


# ---------- caddy ----------

def caddy_tree(source: str) -> list:
    """Nested [header, children] nodes; full-line comments and blank lines dropped."""
    root, stack = [], []
    cur = root
    for raw in source.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "}":
            cur = stack.pop()
            continue
        if line.endswith("{"):
            node = [line[:-1].rstrip(), []]
            cur.append(node)
            stack.append(cur)
            cur = node[1]
        else:
            cur.append([line, None])
    if stack:
        raise ValueError("unbalanced braces in the rendered Caddyfile")
    return root


def expand(nodes: list, snippets: dict) -> list:
    out = []
    for header, children in nodes:
        parts = header.split()
        if children is None and parts[0] == "import" and parts[1] in snippets:
            out.extend(expand(substitute(snippets[parts[1]], parts[2:]), snippets))
        else:
            out.append([header, None if children is None else expand(children, snippets)])
    return out


def substitute(nodes: list, args: list) -> list:
    def one(text):
        return re.sub(r"\{args\[(\d+)\]\}", lambda m: args[int(m.group(1))], text)
    return [[one(h), None if c is None else substitute(c, args)] for h, c in nodes]


def caddy_text(nodes: list, depth: int = 0) -> list:
    lines = []
    for header, children in nodes:
        if children is None:
            lines.append("\t" * depth + header)
        else:
            lines.append("\t" * depth + header + " {")
            lines.extend(caddy_text(children, depth + 1))
            lines.append("\t" * depth + "}")
    return lines


def placeholders(text: str):
    """Matcher and rate-limit zone names become m1.., z1.. in order of appearance; returns (text, names)."""
    names, mapping = [], {}

    def sub(kind, name):
        if (kind, name) not in mapping:
            mapping[(kind, name)] = f"{kind}{sum(1 for k, _ in mapping if k == kind) + 1}"
            names.append(name)
        return mapping[(kind, name)]
    text = re.sub(r"^(\t*zone) (\S+)( \{)$", lambda m: f"{m.group(1)} {sub('z', m.group(2))}{m.group(3)}", text, flags=re.M)
    text = re.sub(r"@([A-Za-z0-9_-]+)", lambda m: "@" + sub("m", m.group(1)), text)
    return text, names


def host_matcher(header: str):
    m = re.fullmatch(r"@(\S+) host (.+)", header)
    return (m.group(1), m.group(2).split()) if m else None


def capture_caddy(ctx, text) -> dict:
    """Per host, what a request for it meets in its site block: every directive except other hosts' matchers and handles."""
    nodes = caddy_tree(text.get_template("Caddyfile.j2").render(**ctx))
    snippets = {h[1:-1]: c for h, c in nodes if re.fullmatch(r"\(\S+\)", h)}
    out = {}
    for header, children in nodes:
        if children is None or not header or re.fullmatch(r"\(\S+\)", header):
            continue
        body = expand(children, snippets)
        hosts = dict(host_matcher(h) for h, c in body if c is None and host_matcher(h))

        def without(keep):
            gone = {f"@{n}" for n in hosts if n != keep}
            return [[h, c] for h, c in body
                    if not (c is None and host_matcher(h) and h.split()[0] in gone)
                    and not (c is not None and h.split() in (["handle", g] for g in gone))]
        views = {a: without(None) for a in re.split(r"[\s,]+", header) if a}
        for name, names in hosts.items():
            for host in names:
                views[host] = without(name)
        for host, view in views.items():
            if host in out:
                raise ValueError(f"caddy: host {host} is served twice")
            body_text, names = placeholders("\n".join(caddy_text(view)))
            out[host] = {"body": body_text, "names": names}
    return out


# ---------- gatus, authelia, names, backups, compose ----------

def capture_gatus(ctx, text) -> dict:
    cfg = yaml.safe_load(text.get_template("gatus-config.yaml.j2").render(**ctx))
    out = {}
    for e in cfg["endpoints"]:
        if e["name"] in out:
            raise ValueError(f"gatus: endpoint {e['name']} repeats")
        out[e["name"]] = {"url": e["url"], "group": e.get("group"), "conditions": e.get("conditions", []),
                          "interval": e.get("interval"), "method": e.get("method", "GET")}
    return out


def authelia(ctx, text) -> dict:
    rendered = text.get_template("authelia-config.yml.j2").render(**ctx)
    # Authelia expands its own {{ env "..." }} templates at start; scripts/authelia-config-test.py reads them the same way.
    rendered = re.sub(r'\{\{ env "(EDGE_[A-Z0-9_]+)"[^}]*\}\}', r"ENV:\1", rendered)
    return yaml.safe_load(rendered)["identity_providers"]["oidc"]


def capture_oidc_clients(oidc) -> dict:
    custom = (oidc.get("lifespans") or {}).get("custom") or {}
    out = {}
    for c in oidc["clients"]:
        c = dict(c)
        if "lifespan" in c:
            c["lifespan"] = {"name": c["lifespan"], **custom[c["lifespan"]]}
        out[c.pop("client_id")] = c
    return out


def capture_sso_groups(ctx, oidc, native) -> dict:
    tasks = yaml.safe_load((ROOT / "roles/stack/tasks/main.yml").read_text())
    commands = (t["ansible.builtin.command"] for t in all_tasks(tasks) if isinstance(t.get("ansible.builtin.command"), dict))
    argv = next(c["argv"] for c in commands if "'edge-sso-sync', 'ensure'" in str(c.get("argv", "")).replace("/usr/local/sbin/", ""))
    args = native.from_string(argv.strip()).render(**ctx)
    groups = args[args.index("--groups") + 1:args.index("--bind-user")]
    return {"lldap": sorted(groups), "policies": sorted(oidc["authorization_policies"])}


def capture_private_names(ctx, native) -> list:
    tasks = yaml.safe_load((ROOT / "roles/tailscale/tasks/main.yml").read_text())
    expr = next(t["vars"]["_names"] for t in all_tasks(tasks) if "_names" in (t.get("vars") or {}))
    return sorted(native.from_string(expr.strip()).render(**ctx))


def capture_backups(ctx, text) -> dict:
    script = text.get_template("roles/backup/templates/edge-backup.sh.j2").render(**ctx)
    verify = text.get_template("roles/backup/templates/edge-backup-verify.sh.j2").render(**ctx)
    prefix = re.search(r'local src_dir="\$vol_root/(.*?)\$1/_data"', script).group(1)
    checked = set(re.findall(r"""sqlite3 "\$work/([^"]+)" 'PRAGMA integrity_check;'""", verify))
    out = {}
    for volume, file, directory in re.findall(r"^snapshot_as_app (\S+) (\S+) (\S+)", script, flags=re.M):
        out[directory] = {"volume": prefix + volume, "file": file, "verified": f"{directory}/{file}" in checked}
    return out


def compose_volume(entry: str, volumes: dict) -> str | None:
    """A named volume as its Docker name and target; None for a bind mount."""
    source, target = entry.split(":")[:2]
    if source.startswith((".", "/")):
        return None
    return f"{(volumes.get(source) or {}).get('name') or 'edge_' + source}:{target}" + (":ro" if entry.endswith(":ro") else "")


def compose_services(compose: dict, tenants) -> dict:
    """Per tenant service, the settings a migration keeps; health checks, networks and bind mounts differ by design."""
    out = {}
    for name, s in compose["services"].items():
        tenant = next((t for t in tenants if name == t or name.startswith(t + "-")), None)
        if tenant is None:
            continue
        deps = s.get("depends_on") or []
        out[f"{tenant}/{short_service(tenant, name)}"] = {
            "image": s["image"], "ports": s.get("ports", []), "mem_limit": s.get("mem_limit"),
            "stop_grace_period": s.get("stop_grace_period"), "depends_on": sorted(deps),
            "extra_hosts": s.get("extra_hosts", []), "profiles": s.get("profiles", []),
            "volumes": [v for v in (compose_volume(x, compose.get("volumes") or {}) for x in s.get("volumes", [])) if v]}
    return out


def capture_compose(tenants: dict) -> dict:
    """Each tenant's own compose file as roles/tenant renders it."""
    return {k: v for name, files in tenants.items()
            for k, v in compose_services(yaml.safe_load(files["compose.yml"]), [name]).items()}


def capture() -> dict:
    ctx, text, native, model = context()
    secrets = ctx["edge_secrets"]
    tenants = {}
    for t in model["tenants"]:
        for logical, key in t["secret_keys"].items():  # a tls_set member ("<name>.<member>") must look like a PEM
            pem = logical.rpartition(".")[2] in tenant_model.TLS_MEMBERS
            secrets[key] = f"-----BEGIN FAKE-----\n{fake(key)}\n-----END FAKE-----\n" if pem else secrets.get(key, fake(key))
        tenants[t["name"]] = tenant_files(text, ctx, t, tenant_model.render(t, secrets, ctx))
    oidc = authelia(ctx, text)
    return {
        "env": capture_env(model, tenants),
        "caddy": capture_caddy(ctx, text),
        "gatus": capture_gatus(ctx, text),
        "oidc_clients": capture_oidc_clients(oidc),
        "sso_groups": capture_sso_groups(ctx, oidc, native),
        "private_names": capture_private_names(ctx, native),
        "backups": capture_backups(ctx, text),
        "compose": capture_compose(tenants),
    }


# ---------- diff ----------

def apply_renames(snapshot: dict, renames: dict) -> dict:
    snap = json.loads(json.dumps(snapshot))
    for section, mapping in renames.items():
        if section not in SECTIONS or not isinstance(snap.get(section), dict):
            raise ValueError(f"renames: {section} is not a section with names")
        data = snap[section]
        snap[section] = {mapping.get(k, k): v for k, v in data.items()}
        for v in snap[section].values():
            if section == "caddy":
                v["names"] = [mapping.get(n, n) for n in v["names"]]
            if section == "oidc_clients" and isinstance(v.get("lifespan"), dict):
                v["lifespan"]["name"] = mapping.get(v["lifespan"]["name"], v["lifespan"]["name"])
    return snap


def same_env_value(a, b) -> bool:
    if a == b:
        return True
    try:  # Commsgun and webhooks-mcp parse their JSON object values: compare those as parsed JSON
        x, y = json.loads(a), json.loads(b)
    except (TypeError, ValueError):
        return False
    return isinstance(x, (dict, list)) and x == y


def differences(before, after, path: str, env: bool = False):
    if isinstance(before, dict) and isinstance(after, dict):
        for k in sorted(set(before) | set(after)):
            p = f"{path}.{k}" if path else k
            if k not in after:
                yield f"{p}: removed"
            elif k not in before:
                yield f"{p}: added"
            else:
                yield from differences(before[k], after[k], p, env or p == "env")
    elif env and isinstance(before, str) and isinstance(after, str):
        if not same_env_value(before, after):
            yield f"{path}: {json.dumps(before)} -> {json.dumps(after)}"
    elif before != after:
        yield f"{path}: {json.dumps(before)} -> {json.dumps(after)}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("capture")
    c.add_argument("out")
    d = sub.add_parser("diff")
    d.add_argument("before")
    d.add_argument("after")
    d.add_argument("--allow")
    a = ap.parse_args()
    if a.command == "capture":
        Path(a.out).write_text(json.dumps(capture(), indent=2, sort_keys=True) + "\n")
        return 0
    before, after = (json.loads(Path(p).read_text()) for p in (a.before, a.after))
    if a.allow:
        before = apply_renames(before, yaml.safe_load(Path(a.allow).read_text()) or {})
    found = list(differences(before, after, ""))
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

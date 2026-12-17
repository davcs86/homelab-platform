#!/usr/bin/env python3
"""Vendors a tenant's platform-tenant.yml, as it was at the commit its images were built from, into the instance:
writes the file at the registry's manifest path and sets the registry's `manifest` to {path, source, commit}.
Exit 0 vendored, 3 no such file at that commit (nothing written), 1 anything else. Prints manifest=, registry= and
manifest_changed=; never a token or a manifest value."""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import instance  # noqa: E402
from child_env import isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

ROOT = Path(__file__).resolve().parent.parent
FILE = "platform-tenant.yml"
MAX_BYTES = 256 * 1024
TENANT_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
SOURCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")
COMMIT_RE = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})$")  # 64: a SHA-256 repository


class Refused(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # the token goes to one host only


def fetch(url: str, token: str | None) -> bytes | None:
    """The body, or None when the file does not exist at that commit."""
    headers = {"Authorization": f"token {token}"} if token else {}
    try:
        with urllib.request.build_opener(_NoRedirect).open(urllib.request.Request(url, headers=headers), timeout=30) as r:
            return r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise Refused(f"fetching {FILE}: HTTP {e.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise Refused(f"fetching {FILE}: no answer") from None


def validated(body: bytes) -> None:
    from jsonschema import Draft202012Validator
    if len(body) > MAX_BYTES:
        raise Refused(f"{FILE} is longer than {MAX_BYTES} bytes")
    try:
        manifest = yaml.safe_load(body)
    except yaml.YAMLError:
        raise Refused(f"{FILE} is not YAML") from None
    schema = json.loads((ROOT / "schemas/tenant-manifest.schema.json").read_text())
    found = sorted(f"{'.'.join(map(str, e.absolute_path)) or '(root)'}: {e.validator}" for e in Draft202012Validator(schema).iter_errors(manifest))
    if found:
        raise Refused(f"{FILE} does not match schemas/tenant-manifest.schema.json: " + "; ".join(found[:5]))


def with_record(text: str, tenant: str, path: str, source: str, commit: str) -> str:
    """The registry text with the tenant's `manifest:` line replaced; comments and every other line stay."""
    lines = text.splitlines(keepends=True)
    start = next((i for i, l in enumerate(lines) if l.rstrip() == f"  - name: {tenant}"), None)
    if start is None:
        raise Refused(f"no registry entry named {tenant}")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("  - name:")), len(lines))
    hits = [i for i in range(start + 1, end) if lines[i].startswith("    manifest:")]
    if len(hits) != 1 or "|" in lines[hits[0]] or lines[hits[0]].rstrip().endswith(":"):
        raise Refused(f"the registry's manifest of {tenant} is not on one line")
    lines[hits[0]] = f"    manifest: {{path: {path}, source: {source}, commit: {commit}}}\n"
    return "".join(lines)


def main(argv, fetch=fetch, token=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--commit", required=True)
    a = ap.parse_args(argv)
    try:
        if not (TENANT_RE.match(a.tenant) and SOURCE_RE.match(a.source) and COMMIT_RE.match(a.commit)):
            raise Refused("tenant, source or commit is not in its shape")
        registry = instance.registry_file()
        text = registry.read_text()
        entry = next((e for e in yaml.safe_load(text)["edge_tenants"] if e["name"] == a.tenant), None)
        if entry is None or entry.get("source") != a.source:
            raise Refused(f"the registry has no {a.tenant} with source {a.source}")
        manifest = entry["manifest"]
        path = manifest["path"] if isinstance(manifest, dict) else manifest
        body = fetch(f"https://raw.githubusercontent.com/{a.source}/{a.commit}/{FILE}", token or os.environ.get("TENANT_READ_TOKEN") or None)
        if body is None:
            return 3
        validated(body)
        target = instance.instance_dir() / path
        changed = not target.is_file() or target.read_bytes() != body
        updated = with_record(text, a.tenant, path, a.source, a.commit)
        check = next(e for e in yaml.safe_load(updated)["edge_tenants"] if e["name"] == a.tenant)
        if check["manifest"] != {"path": path, "source": a.source, "commit": a.commit}:
            raise Refused("the registry edit did not read back as the record")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
        registry.write_text(updated)
    except Refused as e:
        print(f"vendor_manifest: {e}", file=sys.stderr)
        return 1
    print(f"manifest={target}\nregistry={registry}\nmanifest_changed={'true' if changed else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

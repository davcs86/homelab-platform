#!/usr/bin/env python3
"""The two ends of the image scan; scripts/image-scan.sh runs the scanner between them.

  image_scan.py targets [--core]                  name<TAB>ref of every container image pin but Caddy's two bases (--core: versions.yml only)
  image_scan.py report <dir> --gate true|false    the Markdown summary of the Trivy reports in <dir>; exits 1 when the run must fail"""
import json
import re
import sys
from pathlib import Path

import instance

CADDY_BASE = ("caddy_builder_image", "caddy_runtime_image")  # the edge runs the image built from them, scanned as built
NOT_CONTAINER = ("ubuntu_image",)  # the droplet's operating system, a DigitalOcean slug
SEVERITIES = ("CRITICAL", "HIGH")
PIN = re.compile(r"^([A-Za-z0-9_]+_image):(.*)$", re.M)
VALUE = re.compile(r' "([^"\s@]+@sha256:[0-9a-f]{64})"')
FIELDS = ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity")


class ScanError(Exception):
    pass


def targets(*texts):
    """(name, ref) of every top-level *_image pin of the pin files' texts, in order. A pin in another shape is refused."""
    found = {}
    for text in texts:
        for key, rest in PIN.findall(text):
            if key in NOT_CONTAINER:
                continue
            value = VALUE.fullmatch(rest)
            if not value:
                raise ScanError(f'{key} is not one double-quoted "<image>@sha256:<64 hex>" value')
            if key in found:
                raise ScanError(f"{key} is pinned twice")
            found[key] = value.group(1)
    return [(key.removesuffix("_image"), ref) for key, ref in found.items() if key not in CADDY_BASE]


def findings(path):
    """The critical and high findings of one Trivy report, worst first; None when the file is not a report of a scan that saw a package."""
    try:
        doc = json.loads(path.read_text())
        if doc["SchemaVersion"] != 2 or not doc["Results"]:
            return None
        rows = {(*(str(v.get(f) or "") if f == "FixedVersion" else str(v[f]) for f in FIELDS),
                 str((v.get("PkgIdentifier") or {}).get("PURL") or "").partition("?")[0])
                for result in doc["Results"] for v in result.get("Vulnerabilities") or []}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return sorted((r for r in rows if r[4] in SEVERITIES), key=lambda r: (SEVERITIES.index(r[4]), r))


def cell(value):
    return " ".join(value.split()).replace("|", "\\|")


def report(directory, gate):
    """(summary, exit code): 1 when an image has no usable report, or when gated and an image has a finding."""
    try:
        names = Path(directory, "names").read_text().split()
    except OSError:
        names = []
    scanned = {name: findings(Path(directory, f"{name}.json")) for name in names}
    missing = [name for name, rows in scanned.items() if rows is None]
    total = sum(len(rows) for rows in scanned.values() if rows)
    hit = sum(1 for rows in scanned.values() if rows)
    lines = [f"**Image scan:** {len(names)} image(s), {hit} with findings, {len(missing)} not scanned; "
             f"{total} critical or high finding(s) not accepted."]
    if not names:
        lines.append("Nothing was scanned.")
    if not gate:
        lines.append("Report only: a finding does not fail this run; an image that was not scanned does.")
    for name, rows in scanned.items():
        if rows is None:
            lines += ["", f"### {name}: not scanned"]
            continue
        lines += ["", f"### {name}: {len(rows)} finding(s)"]
        if rows:
            lines += ["", "| CVE | Package | Installed | Fixed | Severity | Package URL |", "|---|---|---|---|---|---|"]
            lines += ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return "\n".join(lines) + "\n", 1 if missing or not names or (gate and total) else 0


def main(argv):
    if argv[:1] == ["targets"] and argv[1:] in ([], ["--core"]):
        texts = [instance.core_versions().read_text()]
        if not argv[1:]:
            texts.append(instance.tenant_versions().read_text())
        sys.stdout.write("".join(f"{name}\t{ref}\n" for name, ref in targets(*texts)))
        return 0
    if argv[:1] == ["report"] and len(argv) == 4 and argv[2] == "--gate" and argv[3] in ("true", "false"):
        summary, code = report(Path(argv[1]), argv[3] == "true")
        sys.stdout.write(summary)
        return code
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (ScanError, OSError) as e:
        print(f"image_scan: {e}", file=sys.stderr)
        sys.exit(2)

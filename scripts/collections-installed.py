#!/usr/bin/env python3
"""Every collection requirements.yml pins is installed under collections/ at exactly that version; exit 1 and name the others."""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def wrong(root=ROOT):
    """(name, pinned, installed or None) for each pin that collections/ does not hold at that version."""
    out = []
    for pin in yaml.safe_load((root / "requirements.yml").read_text())["collections"]:
        manifest = root / "collections/ansible_collections" / pin["name"].replace(".", "/") / "MANIFEST.json"
        installed = json.loads(manifest.read_text())["collection_info"]["version"] if manifest.is_file() else None
        if installed != pin["version"]:
            out.append((pin["name"], pin["version"], installed))
    return out


if __name__ == "__main__":
    bad = wrong()
    for name, pinned, installed in bad:
        print(f"::error::{name}: requirements.yml pins {pinned}, collections/ holds {installed or 'nothing'}", file=sys.stderr)
    sys.exit(1 if bad else 0)

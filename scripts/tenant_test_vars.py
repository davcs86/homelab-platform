#!/usr/bin/env python3
"""Template harnesses' vars: the inventory's plus edge_tenant_model, built from the resolved instance's registry or, given a
registry file (the example instance's, or scripts/tenant-fixtures/registry-ldap.yml), from its tenants, links and pins in
place of the inventory's (beside them with --beside-real).

  tenant_test_vars.py --out FILE [--beside-real] [registry.yml]   writes {"edge_tenant_model": ...} as JSON to FILE
                                                  (mode 0600), for `ansible ... -e @FILE`; prints nothing
  (--beside-real with no registry: the example instance's)"""
import argparse
import atexit
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import instance  # noqa: E402
import tenant_model  # noqa: E402
from child_env import child_env, flag, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples/instance"
EXAMPLE_HOME = ROOT / "examples/instance-home"  # the example plus the home peers, switches on
FIXTURE_REGISTRY = instance.registry_file(EXAMPLE)
FIXTURES_DIR = ROOT / "scripts/tenant-fixtures"  # fixtures used beside an instance: the LDAP tenant ok-ldap
LDAP_FIXTURE_REGISTRY = FIXTURES_DIR / "registry-ldap.yml"


EXTERNAL_MARKER = "<!-- platform-example -->"  # a sibling repo's example the platform's tests may run on


def _external_example() -> Path | None:
    """The instance.external_example() directory, only when its README.md carries the marker."""
    d = instance.external_example()
    return d if d and (d / "README.md").is_file() and EXTERNAL_MARKER in (d / "README.md").read_text() else None


def is_example() -> bool:
    return instance.instance_dir() in (EXAMPLE.resolve(), EXAMPLE_HOME.resolve(), _external_example())


def _home_switch() -> bool:
    """The inventory's (and the overlay's) pgbackrest_repo_enabled: a literal, read without the registry some trees lack."""
    v = {}
    for f in (*sorted(instance.vars_dir().glob("*.yml")), *filter(None, [instance.extra_vars_file()])):
        v.update(yaml.safe_load(f.read_text()) or {})
    return bool(v.get("pgbackrest_repo_enabled"))


HOME = _home_switch()  # the home switches are on
home_only = unittest.skipUnless(HOME, "needs the home peers: runs on examples/instance-home")


def home_example() -> Path | None:
    """The home example directory: in-tree if present, else the accepted external example when it is the instance and HOME is on."""
    if EXAMPLE_HOME.is_dir():
        return EXAMPLE_HOME
    ext = _external_example()
    return ext if HOME and ext and instance.instance_dir() == ext else None


def require_example() -> None:
    """The platform's tests assert the example instance's values: refuse any other instance, loudly."""
    if not is_example() and not flag("EDGE_CHECK_INSTANCE"):
        sys.exit(f"{Path(sys.argv[0]).name}: the platform's tests run on the example instance; set "
                 "PLATFORM_INSTANCE_DIR=examples/instance (scripts/check-instance.sh validates any other instance)")


def instance_env(extra: dict | None = None) -> dict:
    """child_env for a child that resolves the instance itself: the resolved one, made absolute."""
    overlay = instance.extra_vars_file()
    return child_env({"PLATFORM_INSTANCE_DIR": str(instance.instance_dir()), **({"EDGE_EXTRA_VARS": str(overlay)} if overlay else {}), **(extra or {})})


def registry_vars(registry: Path) -> dict:
    """A registry's tenants and links with their pins: an instance's from its tenant-versions.yml, a fixture's inline."""
    v = yaml.safe_load(Path(registry).read_text())
    inst = Path(registry).parent.parent
    if Path(registry) == instance.registry_file(inst) and instance.tenant_versions(inst).is_file():
        v = {**yaml.safe_load(instance.tenant_versions(inst).read_text()), **v}
    return v


def fixture_tree() -> Path:
    """One model root (removed at exit) laid out as an instance's tenants: the example's and the fixtures' (ok-ldap)."""
    d = Path(tempfile.mkdtemp(prefix="fixture-tree-"))
    atexit.register(shutil.rmtree, d, True)
    shutil.copytree(instance.tenants_dir(EXAMPLE), instance.tenants_dir(d))
    for m in FIXTURES_DIR.glob("*/manifest.yml"):
        shutil.copytree(m.parent, instance.tenants_dir(d) / m.parent.name)
    return d


def _tree_with(d: Path, *tenant_dirs: Path) -> None:
    instance.tenants_dir(d).mkdir(parents=True, exist_ok=True)
    for t in tenant_dirs:
        if t.is_dir():
            shutil.copytree(t, instance.tenants_dir(d), dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns(instance.registry_file(d).name))
    for m in FIXTURES_DIR.glob("*/manifest.yml"):
        shutil.copytree(m.parent, instance.tenants_dir(d) / m.parent.name, dirs_exist_ok=True)


def with_model(vars: dict, registry: Path | None = None) -> dict:
    if registry is None:
        return {**vars, "edge_tenant_model": tenant_model.build(vars, instance.instance_dir())}
    vars = {**vars, **registry_vars(registry)}
    d = Path(tempfile.mkdtemp())
    try:
        _tree_with(d, Path(registry).parent)
        return {**vars, "edge_tenant_model": tenant_model.build(vars, d)}
    finally:
        shutil.rmtree(d)


def with_fixtures_beside_real(vars: dict, registry: Path) -> dict:
    """with_model over the real registry plus a fixture registry's tenants, links and pins, as one model in one tree."""
    d = Path(tempfile.mkdtemp())
    try:
        _tree_with(d, instance.tenants_dir(), Path(registry).parent)
        fixture = registry_vars(registry)
        merged = {**vars, **fixture, **{k: (vars.get(k) or []) + (fixture.get(k) or []) for k in ("edge_tenants", "edge_links")}}
        return {**merged, "edge_tenant_model": tenant_model.build(merged, d)}
    finally:
        shutil.rmtree(d)


def with_edited_fixtures(vars: dict, manifests: dict | None = None, registry=None) -> dict:
    """with_model over a temporary copy of the example's tenants after editing manifests ({tenant: fn(manifest)}) and the
    registry."""
    d = Path(tempfile.mkdtemp())
    try:
        _tree_with(d, instance.tenants_dir(EXAMPLE))
        for name, edit in (manifests or {}).items():
            path = instance.tenants_dir(d) / name / "manifest.yml"
            manifest = yaml.safe_load(path.read_text())
            edit(manifest)
            path.write_text(yaml.safe_dump(manifest, sort_keys=False))
        reg = registry_vars(FIXTURE_REGISTRY)
        if registry:
            registry(reg)
        v = {**vars, **reg}
        return {**v, "edge_tenant_model": tenant_model.build(v, d)}
    finally:
        shutil.rmtree(d)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--beside-real", action="store_true")
    ap.add_argument("registry", nargs="?")
    args = ap.parse_args(argv)
    if args.beside_real and not args.registry:
        args.registry = str(FIXTURE_REGISTRY)
    v = tenant_model.load_vars(*instance.edge_vars_files())
    built = with_fixtures_beside_real(v, Path(args.registry)) if args.beside_real else with_model(
        v, Path(args.registry) if args.registry else None)
    model = built["edge_tenant_model"]
    Path(args.out).unlink(missing_ok=True)
    with os.fdopen(os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump({"edge_tenant_model": model}, f)


if __name__ == "__main__":
    main()

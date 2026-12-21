#!/usr/bin/env python3
"""Writes the example instance's SOPS files from fake values, encrypted to its committed test key (secrets/test-age-key.txt).

  example-secrets.py [--home] [--rotate KEY]...

--home writes examples/instance-home (the home peers and switches on) with the same test key; the key file exists once.

The edge file holds exactly the keys the example needs (what the roles and its tenant model read; with a database host,
the DB host's too), generated with scripts/init_secrets.py's own generators so each has the shape a deploy reads. A
value already in the file is kept unless named with --rotate; keys no longer needed are dropped. Prints each file's
outcome (unchanged or rewritten), never a key name or value: `git diff` of a SOPS file shows which key names changed
(they are plaintext). Runs under scripts/child_env.py's allow-list: sops sees the test key and no other."""
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import instance  # noqa: E402
import child_env as _child_env  # noqa: E402
from child_env import child_env, isolate  # noqa: E402

EXAMPLE = ROOT / ("examples/instance-home" if "--home" in sys.argv else "examples/instance")
KEY_FILE = instance.secrets_dir(ROOT / "examples/instance") / "test-age-key.txt"

_child_env.rerun(sys.argv, {"PLATFORM_INSTANCE_DIR": str(EXAMPLE), "SOPS_AGE_KEY_FILE": str(KEY_FILE)})  # the example, its key only

import yaml  # noqa: E402

import init_secrets  # noqa: E402  (its key sets come from the resolved instance: the example)
import secret_keys  # noqa: E402
import tenant_model  # noqa: E402

isolate({"SOPS_AGE_KEY_FILE": str(KEY_FILE)})  # init_secrets' sops calls see the test key and nothing else

# The example's owner values (the manifests' `source: owner` secrets) and operator values: fake, fixed.
OWNER = {
    "ok_admin_login": "example.admin",
    "ok_files_senders": {"a": {"senders": ["Example <a@example.com>"], "default_sender": "Example <a@example.com>"}},
}
OPERATOR = {
    "desec_token": "fake-desec-token-0000000000000000",
    "healthchecks_ping_url": "https://hc-ping.example.com/00000000-0000-4000-8000-000000000000",
    "admin_console_password_hash": lambda: init_secrets.run("openssl", "passwd", "-6", "-stdin",
                                                            stdin=b"fake-admin-console-password").decode().strip(),
    "ntfy_admin_password_bcrypt": lambda: init_secrets.bcrypt_hash("fake-ntfy-admin-password"),
}
# The DB host's role is the home repository's, so used_keys never sees its reads: held while the inventory has a database host.
DB_HOST_KEYS = {"db_role_admin_password", "db_role_superadmin_password", *init_secrets.DB_TLS_KEYS}
AUTHKEYS = {
    "ci-authkey.sops.yaml": {"tailscale_ci_authkey": "fake-ci-authkey-" + "0" * 32, "expires_at": "2099-01-01T00:00:00Z"},
    "deploy-authkey.sops.yaml": {"tailscale_deploy_authkey": "fake-deploy-authkey-" + "0" * 32, "expires_at": "2099-01-01T00:00:00Z"},
}


def ssh_public_key() -> str:
    """A throwaway ssh-ed25519 public key (the app gates' shape); its private half is deleted at once."""
    d = Path(tempfile.mkdtemp())
    try:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "example", "-f", str(d / "k")], check=True,
                       env=child_env())
        return " ".join((d / "k.pub").read_text().split()[:2])
    finally:
        shutil.rmtree(d)


def sets(wanted: set[str]) -> list[list[str]]:
    """Keys created together: a certificate set, the pgBackRest PKI with what its CA signs, a client secret and its hash."""
    pki = init_secrets.PKI_KEYS + init_secrets.PGBACKREST_DB_KEYS
    groups = [pki, init_secrets.DB_TLS_KEYS, *map(init_secrets.tenant_tls_keys, init_secrets.TENANT_TLS_SETS)]
    groups += [[k[:-len("_pbkdf2")], k] for k in wanted if k.endswith("_pbkdf2")]
    return [g for g in groups if set(g) & wanted]


def generate(keys: set[str], wanted: set[str], v: dict) -> dict:
    """A fake value for each of keys, each set it touches created whole."""
    out = {}
    for group in sets(wanted):
        if not set(group) & keys:
            continue
        keys |= set(group)
        if group[0] in init_secrets.PKI_KEYS:
            pki = init_secrets.pki(f"edge.{v['magicdns_base_domain']}", v["pgbackrest_client_cn"])
            out |= pki | init_secrets.pgbackrest_db_pki(pki["pgbackrest_tls_ca_crt"], pki["pgbackrest_tls_ca_key"])
        elif group == init_secrets.DB_TLS_KEYS:
            out |= init_secrets.db_tls_pki()
        elif group[-1].endswith("_pbkdf2"):
            out |= init_secrets.oidc_client_pairs([group[0]])
        else:
            base = next(b for b in init_secrets.TENANT_TLS_SETS if group[0] in init_secrets.tenant_tls_keys(b))
            out |= init_secrets.tls_set_pki(base, init_secrets.TENANT_TLS_SETS[base])
    for k in keys - out.keys():
        if k in init_secrets.GENERATED:
            out[k] = init_secrets.GENERATED[k]()
        elif k in OPERATOR or k in OWNER:
            g = {**OPERATOR, **OWNER}[k]
            out[k] = g() if callable(g) else g
        elif k.startswith("app_gate_") and k.endswith("_public_key"):
            out[k] = ssh_public_key()
        elif k.startswith("db_role_") and k.endswith("_password"):
            out[k] = secrets.token_urlsafe(32)
    missing = keys - out.keys()
    if missing:
        sys.exit("no fake generator for a wanted key: add one to generate()")
    return {k: out[k] for k in keys}


def wanted_keys(model: dict) -> set[str]:
    keys = secret_keys.used_keys(ROOT, EXAMPLE) | set(model["owner_secrets"]) | {g["key"] for g in model["generated_secrets"]}
    keys |= {k for p in model["oidc_pairs"] for k in (p, f"{p}_pbkdf2")}
    for base in init_secrets.TENANT_TLS_SETS:
        keys = (keys - {base}) | set(init_secrets.tenant_tls_keys(base))
    keys |= {k[:-len("_pbkdf2")] for k in keys if k.endswith("_pbkdf2")}
    keys |= {k for ks in init_secrets.BESZEL.values() for k in ks}  # each push system's pair, as init-secrets writes it
    if ((((init_secrets.HOSTS or {}).get("all") or {}).get("children") or {}).get("database") or {}).get("hosts"):
        keys |= DB_HOST_KEYS
    return keys.union(*sets(keys))  # a set is kept whole, its CA key included


def write(label: str, wanted: set[str], fresh, rotate: set[str]) -> None:
    # label is a literal file name; prints carry it and a fixed word only.
    path = instance.secrets_dir(EXAMPLE) / label
    current = init_secrets.flatten(label, init_secrets.decrypt(path)) if path.exists() else {}
    kept = {k: v for k, v in (current or {}).items() if k in wanted and k not in rotate}
    new = fresh(wanted - kept.keys()) if wanted - kept.keys() else {}
    doc = {**kept, **new}
    if doc.keys() != wanted:
        sys.exit(f"{label}: the generated keys are not the wanted ones")
    if doc == current:
        print(f"{label}: unchanged")
        return
    init_secrets.encrypt_to(init_secrets.place(doc)[label] if label.startswith("tenants/") else doc, str(path))
    print(f"{label}: rewritten")


def main(argv: list[str]) -> None:
    rotate = {argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--rotate"}
    if instance.instance_dir() != EXAMPLE.resolve():
        sys.exit("example-secrets.py writes only the example instance's files")
    v = tenant_model.load_vars(*instance.edge_vars_files())
    wanted = wanted_keys(tenant_model.build(v, instance.instance_dir()))
    labels = ["platform.sops.yaml", "home.sops.yaml", *(init_secrets.tenant_file(t) for t in sorted({t for t, _ in init_secrets.TENANT_OWNED.values()}))]
    for label in labels:
        own = {k for k in wanted if init_secrets.owner_file(k) == label}
        write(label, own, lambda missing: generate(set(missing), wanted, v), rotate)
    for label in ("ci-authkey.sops.yaml", "deploy-authkey.sops.yaml"):
        doc = AUTHKEYS[label]
        write(label, set(doc), lambda missing, doc=doc: doc, rotate)


if __name__ == "__main__":
    main(sys.argv[1:])

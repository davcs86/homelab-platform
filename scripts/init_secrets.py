#!/usr/bin/env python3
"""Generate the instance's SOPS files without plaintext ever touching disk.

Operator-chosen values come from the environment (GitHub environment secrets in CI):
  DESEC_TOKEN, HC_PING_URL, ADMIN_CONSOLE_PASSWORD, NTFY_ADMIN_PASSWORD
Everything else (ntfy publisher credentials, Gatus heartbeat tokens (the home ones only for the edge_monitors that name one,
the pgBackRest one only while pgbackrest_repo_enabled), database role passwords, pgBackRest mTLS PKI (only while pgbackrest_repo_enabled),
the database host's TLS CA, the Authelia and lldap secrets, the OIDC client secrets with their pbkdf2
hashes, the OIDC JWKS key, and what the tenant manifests declare as generated, with their OIDC client pairs) is generated here.
Usage: init_secrets.py <edge-tls-hostname> <secrets dir>        (needs: sops, openssl, python bcrypt) writes platform.sops.yaml,
                                                                 home.sops.yaml, the tenants' own files and, for a heartbeat
                                                                 with a site, nodes/<site>/heartbeat.sops.yaml
       init_secrets.py --fill-missing <secrets dir>             adds only the generated credentials the files lack; they are
                                                                 decrypted in memory and nothing existing changes, but a
                                                                 site's heartbeat token still in home.sops.yaml moves to its file
"""
import base64
import hashlib
import os
import re
import secrets
import string
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import bcrypt
import yaml

import instance
import tenant_model
from core_secret_keys import (BESZEL_FIXED_KEYS, DB_TLS_KEYS, LDAPS_KEYS, OPERATOR_KEYS, PGBACKREST_DB_KEYS, PGBACKREST_REPO_KEYS, PKI_KEYS,  # noqa: F401
                              beszel_keys, inventory_keys)

REQUIRED = ["DESEC_TOKEN", "HC_PING_URL", "ADMIN_CONSOLE_PASSWORD", "NTFY_ADMIN_PASSWORD"]


def run(*cmd: str, stdin: bytes | None = None, cwd: Path | None = None) -> bytes:
    return subprocess.run(cmd, input=stdin, check=True, capture_output=True, cwd=cwd).stdout


def ntfy_token() -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "tk_" + "".join(secrets.choice(alphabet) for _ in range(29))


def bcrypt_hash(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=10)).decode()


P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def generate_vapid_private_key() -> str:
    """Raw P-256 scalar d, 1 <= d < n, as unpadded base64url (43 characters)."""
    while True:
        raw = secrets.token_bytes(32)
        if 1 <= int.from_bytes(raw, "big") < P256_ORDER:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pbkdf2_sha512_digest(secret: str, salt: bytes | None = None, iterations: int = 310000) -> str:
    """Authelia's `$pbkdf2-sha512$<iterations>$<salt>$<digest>`, in adapted base64 (`+` as `.`, no padding)."""
    salt = secrets.token_bytes(16) if salt is None else salt
    digest = hashlib.pbkdf2_hmac("sha512", secret.encode(), salt, iterations, dklen=64)
    b64 = lambda b: base64.b64encode(b).decode().rstrip("=").replace("+", ".")  # noqa: E731
    return f"$pbkdf2-sha512${iterations}${b64(salt)}${b64(digest)}"


def rsa_private_key_pem() -> str:
    return run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048").decode()


def hub_private_key() -> str:
    """The Beszel hub's OpenSSH ed25519 private key; it exists only in a 0700 directory removed at once."""
    with tempfile.TemporaryDirectory() as d:
        run("ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-C", "", "-f", os.path.join(d, "k"))
        return Path(d, "k").read_text()


def public_line(private_key: str) -> str:
    """`ssh-ed25519 AAAA...` of an OpenSSH private key (the value of `beszel_hub_public_key`)."""
    with tempfile.TemporaryDirectory() as d:
        fd = os.open(os.path.join(d, "k"), os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(private_key)
        return run("ssh-keygen", "-y", "-f", os.path.join(d, "k")).decode().strip()


# Plain credentials that can be added to an existing file without touching anything else; one per name in
# core_secret_keys.CORE_GENERATED_KEYS, which the tenant model reads.
CORE_GENERATED = {
    "ntfy_alerts_password_bcrypt": lambda: bcrypt_hash(secrets.token_urlsafe(32)),
    "ntfy_alerts_token": ntfy_token,
    "gatus_heartbeat_backup_token": lambda: secrets.token_urlsafe(32),
    "db_role_admin_password": lambda: secrets.token_urlsafe(32),
    "db_role_superadmin_password": lambda: secrets.token_urlsafe(32),
    **{k: lambda: secrets.token_urlsafe(48) for k in (
        "authelia_session_secret", "authelia_storage_encryption_key", "authelia_reset_password_jwt_secret", "authelia_oidc_hmac_secret",
        "authelia_ldap_bind_password", "lldap_jwt_secret", "lldap_key_seed", "lldap_admin_password")},
    "authelia_oidc_jwks_key": rsa_private_key_pem,
}
BESZEL_GENERATED = {"beszel_hub_key": hub_private_key, "beszel_user_password": lambda: token(40)}


def token(length: int) -> str:
    return secrets.token_urlsafe(-(-3 * length // 4))[:length]


def key_sets(model: dict, vars: dict, hosts: dict) -> dict:
    """GENERATED, OIDC_CLIENT_KEYS and HAND_KEYS: the core's, the inventory's, the enabled features' and the tenant model's;
    TENANT_TLS_SETS: base key -> server name. HAND_KEYS are set with `sops set`: never written, not required, dropped by overwrite."""
    inv, generated, tls_sets = inventory_keys(vars, hosts), dict(CORE_GENERATED), {}
    generated |= BESZEL_GENERATED  # a name in BESZEL_FIXED_KEYS (core_secret_keys.py)
    for keys in inv["beszel"].values():
        generated |= {k: (lambda: str(uuid.uuid4())) if k.startswith("beszel_token_") else (lambda: secrets.token_hex(24)) for k in keys}
    generated |= {k: lambda: secrets.token_urlsafe(32) for k in inv["db_workloads"]}
    generated |= {m["key"]: lambda: secrets.token_urlsafe(32) for m in vars["edge_monitors"] if m.get("kind") == "heartbeat"}
    if vars["pgbackrest_repo_enabled"]:  # the one key only the edge's Gatus reads
        generated |= {k: lambda: secrets.token_urlsafe(32) for k in PGBACKREST_REPO_KEYS}
    for g in model["generated_secrets"]:
        if g["kind"] == "tls_set":
            tls_sets[g["key"]] = g["params"]["server_name"]
        elif g["kind"] == "p256_scalar":
            generated[g["key"]] = generate_vapid_private_key
        elif "length" not in g["params"]:
            sys.exit(f"tenant secret {g['key']} is a token without a length; the manifest must state one")
        else:
            generated[g["key"]] = lambda n=g["params"]["length"]: token(n)
    return {"GENERATED": generated, "OIDC_CLIENT_KEYS": inv["authelia_oidc_clients"] + model["oidc_pairs"],
            "HAND_KEYS": inv["gate_sops_key"] + model["owner_secrets"], "TENANT_TLS_SETS": tls_sets}


VARS = tenant_model.load_vars(*instance.edge_vars_files())
HOSTS = yaml.safe_load(instance.inventory_file().read_text())
PGBACKREST_REPO = bool(VARS["pgbackrest_repo_enabled"])  # the repository on the edge and the DB host's side of it
MODEL = tenant_model.build(VARS, instance.instance_dir())
_KEY_SETS = key_sets(MODEL, VARS, HOSTS)
GENERATED, OIDC_CLIENT_KEYS = _KEY_SETS["GENERATED"], _KEY_SETS["OIDC_CLIENT_KEYS"]
HAND_KEYS, TENANT_TLS_SETS = _KEY_SETS["HAND_KEYS"], _KEY_SETS["TENANT_TLS_SETS"]


PLATFORM_FILE, HOME_FILE = "platform.sops.yaml", "home.sops.yaml"
NODE_HEARTBEAT_FILE = "nodes/{site}/heartbeat.sops.yaml"  # also encrypted to production: the edge's Gatus reads it
SITE = re.compile(r"[a-z0-9][a-z0-9-]*")  # as schemas/instance.schema.json's edge_monitors[].site
# A node's heartbeat token: in that node's own file.
NODE_OWNED = {m["key"]: NODE_HEARTBEAT_FILE.format(site=m["site"]) for m in VARS["edge_monitors"] if m.get("kind") == "heartbeat" and "site" in m}
BESZEL = beszel_keys(VARS, HOSTS)  # a push system's pair: the edge's in the platform file, a site's in its node file, the rest at home
NODE_OWNED |= {k: NODE_HEARTBEAT_FILE.format(site=site) for k, site in BESZEL["node"].items()}
# Where a core key lives, first match wins; every other one is the platform's. A tenant's keys are in its own file (TENANT_OWNED).
OWNER_OF = {
    r"db_role_.*": HOME_FILE, r"db_tls_.*": HOME_FILE, r"app_gate_.*": HOME_FILE,
    r"gatus_heartbeat_(pve|db)_token": HOME_FILE,
    **{re.escape(k): HOME_FILE for k in BESZEL["home"]},
}


# A tenant's own keys: flat key -> (tenant, name in its file); the platform keeps the directory's and Authelia's.
TENANT_OWNED = {flat: (t["name"], name) for t in MODEL["tenants"] for flat, name in tenant_model.owned_keys(t).items()}
TENANT_FLAT = {v: k for k, v in TENANT_OWNED.items()}


def tenant_file(tenant: str) -> str:
    return f"tenants/{tenant}.sops.yaml"


def owner_file(key: str) -> str:
    if key in TENANT_OWNED:
        return tenant_file(TENANT_OWNED[key][0])
    if key in NODE_OWNED:
        return NODE_OWNED[key]
    return next((f for pattern, f in OWNER_OF.items() if re.fullmatch(pattern, key)), PLATFORM_FILE)


def place(doc: dict) -> dict[str, dict]:
    """The document (flat key names) divided by owner, a tenant's keys under their names in its file; a file with no key is not part of the result."""
    out: dict[str, dict] = {}
    for k, v in doc.items():
        out.setdefault(owner_file(k), {})[TENANT_OWNED[k][1] if k in TENANT_OWNED else k] = v
    return out


def flatten(name: str, doc: dict) -> dict:
    """What `place` divided, put back under flat key names."""
    tenant = Path(name).name.split(".")[0] if name.startswith("tenants/") else None
    return {TENANT_FLAT.get((tenant, k), k) if tenant else k: v for k, v in doc.items()}


def tenant_tls_keys(base: str) -> list[str]:
    return [f"{base}_{m}" for m in tenant_model.TLS_MEMBERS]


def oidc_client_pairs(keys: list[str] | None = None) -> dict:
    out = {}
    keys = OIDC_CLIENT_KEYS if keys is None else keys
    for k in keys:
        out[k] = secrets.token_urlsafe(48)
        out[f"{k}_pbkdf2"] = pbkdf2_sha512_digest(out[k])
    return out


def inventory_var(name: str) -> str:
    return str(VARS[name])


def encrypt_to(doc: dict, out: str) -> None:
    # sops looks for .sops.yaml upwards from its working directory: the file's own, as community.sops runs it.
    plaintext, target = yaml.safe_dump(doc, sort_keys=True).encode(), Path(out).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    encrypted = run("sops", "encrypt", "--input-type", "yaml", "--output-type", "yaml",
                    "--filename-override", str(target), "/dev/stdin", stdin=plaintext, cwd=target.parent)
    tmp = out + ".tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(encrypted)
        os.replace(tmp, out)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def decrypt(path: str | Path) -> dict:
    return yaml.safe_load(run("sops", "decrypt", "--output-type", "yaml", str(path))) or {}


def split_files(secrets_dir: Path) -> list[Path]:
    return [f for f in (secrets_dir / PLATFORM_FILE, secrets_dir / HOME_FILE, *sorted((secrets_dir / "tenants").glob("*.sops.yaml")),
                        *sorted(secrets_dir.glob(NODE_HEARTBEAT_FILE.format(site="*")))) if f.is_file()]


def read_flat(secrets_dir: Path) -> dict:
    return {k: v for f in split_files(secrets_dir) for k, v in flatten(str(f.relative_to(secrets_dir)), decrypt(f)).items()}


def fill_missing(path: str) -> None:
    """`path` is the instance's secrets directory."""
    target = Path(path)
    current = read_flat(target)
    cannot = [k for k in OPERATOR_KEYS if k not in current]
    if cannot:
        sys.exit(f"{path} lacks keys this mode cannot create: {', '.join(cannot)} "
                 "(operator values come from environment secrets; regenerate with overwrite)")
    pki_set = PKI_KEYS + PGBACKREST_DB_KEYS
    held = [k for k in pki_set if k in current]
    if PGBACKREST_REPO and held and any(k not in current for k in PKI_KEYS):
        sys.exit(f"{path} holds only part of the pgBackRest certificate set ({', '.join(held)}); a set is created whole, "
                 "so fix it by hand or regenerate with overwrite")
    for group in (DB_TLS_KEYS, *([PGBACKREST_DB_KEYS] if PGBACKREST_REPO else []), *map(tenant_tls_keys, TENANT_TLS_SETS)):
        have = [k for k in group if k in current]
        if have and len(have) != len(group):
            sys.exit(f"{path} holds only part of the set {', '.join(group)}; a certificate set is created whole, so fix it by hand or regenerate with overwrite")
    for k in OIDC_CLIENT_KEYS:
        if (k in current) != (f"{k}_pbkdf2" in current):
            sys.exit(f"{path} holds only half of the client secret pair {k}, {k}_pbkdf2; a pair is created whole, so fix it by hand or regenerate with overwrite")
    new = {k: GENERATED[k]() for k in GENERATED if k not in current}
    new |= oidc_client_pairs([k for k in OIDC_CLIENT_KEYS if k not in current])
    if not all(k in current for k in DB_TLS_KEYS):
        new |= db_tls_pki()
    for base, server_name in TENANT_TLS_SETS.items():
        if not all(k in current for k in tenant_tls_keys(base)):
            new |= tls_set_pki(base, server_name)
    if PGBACKREST_REPO:
        if not held:
            new |= (ca := pki(f"edge.{VARS['magicdns_base_domain']}", VARS["pgbackrest_client_cn"]))
            new |= pgbackrest_db_pki(ca["pgbackrest_tls_ca_crt"], ca["pgbackrest_tls_ca_key"])
        elif not all(k in current for k in PGBACKREST_DB_KEYS):
            new |= pgbackrest_db_pki(current["pgbackrest_tls_ca_crt"], current["pgbackrest_tls_ca_key"])
    home = decrypt(target / HOME_FILE) if NODE_OWNED and (target / HOME_FILE).is_file() else {}
    in_nodes = {k for name in set(NODE_OWNED.values()) if (target / name).is_file() for k in decrypt(target / name)}
    both = sorted(k for k in NODE_OWNED if k in home and k in in_nodes)
    if both:
        sys.exit(f"{path}: {HOME_FILE} and a node's file both hold {', '.join(both)}; keep one by hand")
    moved = {k: home[k] for k in NODE_OWNED if k in home}
    if not new and not moved:
        print("nothing to add")
        return
    parts = place({**new, **moved})
    if moved:
        parts.setdefault(HOME_FILE, {})  # rewritten without the moved keys
    for name in sorted(parts, key=lambda n: n == HOME_FILE):  # a moved key reaches its node's file before it leaves home
        old = decrypt(target / name) if (target / name).is_file() else {}
        encrypt_to({**{k: v for k, v in old.items() if name != HOME_FILE or k not in moved}, **parts[name]}, str(target / name))
    for k in moved:
        print(f"moved {k} from {HOME_FILE} to {NODE_OWNED[k]}")
    if new:
        print(f"added {', '.join(new)} to {path}")
    if "beszel_hub_key" in new:
        print(f"set beszel_hub_public_key in the inventory to:\n{public_line(new['beszel_hub_key'])}")


def pki(edge_host: str, client_cn: str) -> dict:
    """Private CA plus server/client certs for pgBackRest mutual TLS (ECDSA P-256 for broad TLS 1.2 support; 10y CA, 3y leaves)."""
    with tempfile.TemporaryDirectory() as d:
        p = lambda n: os.path.join(d, n)  # noqa: E731
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", p("ca.key"))
        run("openssl", "req", "-x509", "-new", "-key", p("ca.key"), "-days", "3650",
            "-subj", "/CN=homelab-pgbackrest-ca", "-out", p("ca.crt"))
        for name, cn, ext in (
            ("server", edge_host, f"subjectAltName=DNS:{edge_host}\nextendedKeyUsage=serverAuth"),
            ("client", client_cn, "extendedKeyUsage=clientAuth"),
        ):
            run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", p(f"{name}.key"))
            run("openssl", "req", "-new", "-key", p(f"{name}.key"), "-subj", f"/CN={cn}", "-out", p(f"{name}.csr"))
            with open(p(f"{name}.ext"), "w") as f:
                f.write(ext + "\n")
            run("openssl", "x509", "-req", "-in", p(f"{name}.csr"), "-CA", p("ca.crt"), "-CAkey", p("ca.key"),
                "-CAcreateserial", "-days", "1095", "-extfile", p(f"{name}.ext"), "-out", p(f"{name}.crt"))
        read = lambda n: open(p(n)).read()  # noqa: E731
        return {
            "pgbackrest_tls_ca_crt": read("ca.crt"),
            "pgbackrest_tls_ca_key": read("ca.key"),
            "pgbackrest_tls_server_crt": read("server.crt"),
            "pgbackrest_tls_server_key": read("server.key"),
            "pgbackrest_tls_client_crt": read("client.crt"),
            "pgbackrest_tls_client_key": read("client.key"),
        }


def issue(ca_crt: str, ca_key: str, cn: str, ext: str) -> tuple[str, str]:
    """ECDSA P-256 leaf signed by a CA given as PEM text, with a random serial (3y)."""
    with tempfile.TemporaryDirectory() as d:
        p = lambda n: os.path.join(d, n)  # noqa: E731
        for name, pem in (("ca.crt", ca_crt), ("ca.key", ca_key)):
            fd = os.open(p(name), os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(pem)
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", p("leaf.key"))
        run("openssl", "req", "-new", "-key", p("leaf.key"), "-subj", f"/CN={cn}", "-out", p("leaf.csr"))
        # The extensions go on stdin: nothing but the CA's files and openssl's own output is written here.
        run("openssl", "x509", "-req", "-in", p("leaf.csr"), "-CA", p("ca.crt"), "-CAkey", p("ca.key"),
            "-set_serial", "0x" + secrets.token_hex(8), "-days", "1095", "-extfile", "/dev/stdin", "-out", p("leaf.crt"),
            stdin=(ext + "\n").encode())
        return Path(p("leaf.crt")).read_text(), Path(p("leaf.key")).read_text()


def db_host() -> str:
    return f"db.{inventory_var('magicdns_base_domain').replace('{{ domain }}', inventory_var('domain'))}"


def db_tls_pki() -> dict:
    """Separate private CA (10y) and a server cert for PostgreSQL and PgBouncer; not shared with the pgBackRest PKI."""
    with tempfile.TemporaryDirectory() as d:
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", os.path.join(d, "ca.key"))
        run("openssl", "req", "-x509", "-new", "-key", os.path.join(d, "ca.key"), "-days", "3650",
            "-subj", "/CN=homelab-db-tls-ca", "-out", os.path.join(d, "ca.crt"))
        ca_crt, ca_key = Path(d, "ca.crt").read_text(), Path(d, "ca.key").read_text()
    host = db_host()
    crt, key = issue(ca_crt, ca_key, host, f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth")
    return {"db_tls_ca_crt": ca_crt, "db_tls_ca_key": ca_key, "db_tls_server_crt": crt, "db_tls_server_key": key}


def tls_set_pki(base: str, server_name: str) -> dict:
    """Private CA (10y) and a server cert (3y) for server_name, as <base>_ca_crt, _ca_key, _server_crt, _server_key."""
    with tempfile.TemporaryDirectory() as d:
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", os.path.join(d, "ca.key"))
        run("openssl", "req", "-x509", "-new", "-key", os.path.join(d, "ca.key"), "-days", "3650",
            "-subj", f"/CN=homelab-{base.replace('_', '-')}-ca", "-out", os.path.join(d, "ca.crt"))
        ca_crt, ca_key = Path(d, "ca.crt").read_text(), Path(d, "ca.key").read_text()
    crt, key = issue(ca_crt, ca_key, server_name, f"subjectAltName=DNS:{server_name}\nextendedKeyUsage=serverAuth")
    return {f"{base}_ca_crt": ca_crt, f"{base}_ca_key": ca_key, f"{base}_server_crt": crt, f"{base}_server_key": key}


def pgbackrest_db_pki(ca_crt: str, ca_key: str) -> dict:
    """The database host's pgBackRest server cert and the edge's client cert, from the existing pgBackRest CA."""
    host = db_host()
    server = issue(ca_crt, ca_key, host, f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth")
    client = issue(ca_crt, ca_key, inventory_var("pgbackrest_edge_client_cn"), "extendedKeyUsage=clientAuth")
    return {"pgbackrest_db_server_crt": server[0], "pgbackrest_db_server_key": server[1],
            "pgbackrest_edge_client_crt": client[0], "pgbackrest_edge_client_key": client[1]}


def main() -> None:
    sites = [m["site"] for m in VARS["edge_monitors"] if "site" in m] + [s for s in BESZEL["node"].values()]
    bad = [str(x) for x in sites if not SITE.fullmatch(str(x))]
    if bad:
        sys.exit(f"edge_monitors: a heartbeat's site names a directory under secrets/nodes/; not one: {', '.join(bad)}")
    if len(sys.argv) == 3 and sys.argv[1] == "--fill-missing":
        fill_missing(sys.argv[2])
        return
    edge_host, out, client_cn = sys.argv[1], sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else "db-pgbackrest")
    missing = [k for k in REQUIRED if not os.environ.get(k)]
    if missing:
        sys.exit(f"missing environment: {', '.join(missing)}")
    if len(os.environ["ADMIN_CONSOLE_PASSWORD"]) < 16 or len(os.environ["NTFY_ADMIN_PASSWORD"]) < 16:
        sys.exit("ADMIN_CONSOLE_PASSWORD and NTFY_ADMIN_PASSWORD must be at least 16 characters")

    doc = {
        "desec_token": os.environ["DESEC_TOKEN"],
        "healthchecks_ping_url": os.environ["HC_PING_URL"],
        "admin_console_password_hash": run("openssl", "passwd", "-6", "-stdin",
                                           stdin=os.environ["ADMIN_CONSOLE_PASSWORD"].encode()).decode().strip(),
        "ntfy_admin_password_bcrypt": bcrypt_hash(os.environ["NTFY_ADMIN_PASSWORD"]),
        **{k: gen() for k, gen in GENERATED.items()},
        **oidc_client_pairs(),
        **db_tls_pki(),
        **{k: v for base, name in TENANT_TLS_SETS.items() for k, v in tls_set_pki(base, name).items()},
    }
    if PGBACKREST_REPO:
        doc |= (base := pki(edge_host, client_cn)) | pgbackrest_db_pki(base["pgbackrest_tls_ca_crt"], base["pgbackrest_tls_ca_key"])
    parts = place(doc)
    for name, part in parts.items():
        encrypt_to(part, str(Path(out) / name))
    names = [HOME_FILE, PLATFORM_FILE, *(tenant_file(t) for t in sorted({t for t, _ in TENANT_OWNED.values()})),
             *sorted(set(NODE_OWNED.values()))]  # constants, never read from a secret
    counts = [f"{n} {len(parts[n])}" for n in names if n in parts]
    print(f"wrote {out} ({len(doc)} keys: " + ", ".join(counts) + ")")
    print(f"set beszel_hub_public_key in the inventory to:\n{public_line(doc['beszel_hub_key'])}")


if __name__ == "__main__":
    main()

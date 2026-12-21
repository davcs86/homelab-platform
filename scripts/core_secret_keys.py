"""The SOPS keys of the instance's core files the core owns, by set: scripts/init_secrets.py creates or requires them, and
scripts/tenant_model.py refuses a tenant key equal to one. Names only, so the model can import it."""

# init_secrets.CORE_GENERATED holds one generator per name (scripts/init-secrets-test.py keeps the two equal).
CORE_GENERATED_KEYS = (
    "ntfy_alerts_password_bcrypt", "ntfy_alerts_token", "gatus_heartbeat_backup_token",
    "db_role_admin_password", "db_role_superadmin_password", "authelia_session_secret",
    "authelia_storage_encryption_key", "authelia_reset_password_jwt_secret", "authelia_oidc_hmac_secret",
    "authelia_ldap_bind_password", "lldap_jwt_secret", "lldap_key_seed", "lldap_admin_password", "authelia_oidc_jwks_key",
)
OPERATOR_KEYS = ["desec_token", "healthchecks_ping_url", "admin_console_password_hash", "ntfy_admin_password_bcrypt"]
# Generated only while `pgbackrest_repo_enabled` is true; reserved always. The home heartbeats' keys are the inventory's (edge_monitors).
PGBACKREST_REPO_KEYS = ["gatus_heartbeat_pgbackrest_token"]
PKI_KEYS = [f"pgbackrest_tls_{n}_{k}" for n in ("ca", "server", "client") for k in ("crt", "key")]
# Sets that are created whole, never completed: the TLS CA of the database host, and the certs the pull direction adds.
DB_TLS_KEYS = [f"db_tls_{n}_{k}" for n in ("ca", "server") for k in ("crt", "key")]
PGBACKREST_DB_KEYS = ["pgbackrest_db_server_crt", "pgbackrest_db_server_key", "pgbackrest_edge_client_crt", "pgbackrest_edge_client_key"]
# The directory's LDAPS set (tenant_model.LDAPS_SET): reserved always, generated whole only while a tenant sets `ldap: true`.
LDAPS_KEYS = [f"lldap_ldaps_{n}_{k}" for n in ("ca", "server") for k in ("crt", "key")]
# The hub's SSH private key and the owner account's password; the platform file holds both.
BESZEL_FIXED_KEYS = ["beszel_hub_key", "beszel_user_password"]


def _host_values(node, name: str) -> list[str]:
    if isinstance(node, dict):
        return [v for k, v in node.items() if k == name] + [x for v in node.values() for x in _host_values(v, name)]
    return []


def beszel_keys(vars: dict, hosts: dict) -> dict[str, dict[str, str | None]]:
    """The token and fingerprint key of each push system (a pull system holds none), by where it lives: `edge` (a host of the
    inventory group `edge`: the platform file), `node` (a system with a site: that site's file) or `home`; each maps key -> site."""
    edge_hosts = (((hosts or {}).get("all") or {}).get("children") or {}).get("edge", {}) or {}
    on_edge = set(edge_hosts.get("hosts") or {})
    out: dict[str, dict[str, str | None]] = {"edge": {}, "node": {}, "home": {}}
    for s in vars.get("beszel_systems") or []:
        if s["mode"] != "push":
            continue
        where = "edge" if s["name"] in on_edge else "node" if s.get("site") else "home"
        for kind in ("token", "fingerprint"):
            out[where][f"beszel_{kind}_{s['name'].replace('-', '_')}"] = s.get("site") if where == "node" else None
    return out


def beszel_hub_keys(vars: dict) -> list[str]:
    """The keys the hub reads at deploy (roles/stack): its two and each push system's token, wherever that system's file is."""
    return BESZEL_FIXED_KEYS + [f"beszel_token_{s['name'].replace('-', '_')}" for s in vars.get("beszel_systems") or [] if s["mode"] == "push"]


def inventory_keys(vars: dict, hosts: dict) -> dict[str, list[str]]:
    """The keys the inventory names: each DB workload's password (generated), each core OIDC client's secret (created whole
    with its `_pbkdf2` hash, Authelia's copy; fill-missing refuses half a pair), each host's gate public key (set by hand)."""
    clients = [c["key"] for c in vars["authelia_oidc_clients"] if "key" in c]
    if bad := [k for k in clients if not k.endswith("_pbkdf2")]:
        raise ValueError(f"authelia_oidc_clients: key {bad[0]} does not end in _pbkdf2")
    return {"db_workloads": [w["password_key"] for w in vars.get("db_workloads") or []],
            "authelia_oidc_clients": [k.removesuffix("_pbkdf2") for k in clients],
            "gate_sops_key": sorted(set(_host_values(hosts or {}, "gate_sops_key"))),
            "beszel": {where: sorted(keys) for where, keys in beszel_keys(vars, hosts).items()}}


def core_keys(vars: dict, hosts: dict) -> dict[str, str]:
    """Each core key and where it is declared: its set here, or the inventory variable; a client secret's `_pbkdf2` half included."""
    inv = inventory_keys(vars, hosts)
    sets = {f"{n}, scripts/core_secret_keys.py": keys for n, keys in (
        ("CORE_GENERATED", CORE_GENERATED_KEYS), ("OPERATOR_KEYS", OPERATOR_KEYS), ("PKI_KEYS", PKI_KEYS), ("DB_TLS_KEYS", DB_TLS_KEYS),
        ("PGBACKREST_DB_KEYS", PGBACKREST_DB_KEYS), ("PGBACKREST_REPO_KEYS", PGBACKREST_REPO_KEYS), ("LDAPS_KEYS", LDAPS_KEYS),
        ("BESZEL_FIXED_KEYS", BESZEL_FIXED_KEYS))}
    sets |= {"beszel_systems": [k for keys in inv["beszel"].values() for k in keys]}
    sets |= {"db_workloads": inv["db_workloads"], "gate_sops_key, hosts.yml": inv["gate_sops_key"],
             "authelia_oidc_clients": inv["authelia_oidc_clients"] + [f"{k}_pbkdf2" for k in inv["authelia_oidc_clients"]]}
    return {key: source for source, keys in sets.items() for key in keys}

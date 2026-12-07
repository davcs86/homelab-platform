"""The SOPS keys of the instance's core files the core owns, by set: scripts/init_secrets.py creates or requires them, and
scripts/tenant_model.py refuses a tenant key equal to one. Names only, so the model can import it."""

# init_secrets.CORE_GENERATED holds one generator per name (scripts/init-secrets-test.py keeps the two equal).
CORE_GENERATED_KEYS = (
    "ntfy_alerts_password_bcrypt", "ntfy_alerts_token", "gatus_heartbeat_backup_token",
    "db_role_admin_password", "db_role_superadmin_password",
    "db_role_xstockstrat_production_password", "db_role_xstockstrat_staging_password", "authelia_session_secret",
    "authelia_storage_encryption_key", "authelia_reset_password_jwt_secret", "authelia_oidc_hmac_secret",
    "authelia_ldap_bind_password", "lldap_jwt_secret", "lldap_key_seed", "lldap_admin_password", "authelia_oidc_jwks_key",
)
# Each is created whole with its `<key>_pbkdf2` hash (Authelia's copy); fill-missing refuses half a pair.
CORE_OIDC_CLIENT_KEYS = ["authelia_client_secret_xstockstrat_web", "authelia_client_secret_xstockstrat_staging_web"]
OPERATOR_KEYS = ["desec_token", "healthchecks_ping_url", "admin_console_password_hash", "ntfy_admin_password_bcrypt"]
# Generated only while `pgbackrest_repo_enabled` is true; reserved always. The home heartbeats' keys are the inventory's (edge_monitors).
PGBACKREST_REPO_KEYS = ["gatus_heartbeat_pgbackrest_token"]
PKI_KEYS = [f"pgbackrest_tls_{n}_{k}" for n in ("ca", "server", "client") for k in ("crt", "key")]
# Values the owner adds with `sops set` (gate public keys, and the tenants' owner secrets); neither mode writes them,
# fill-missing does not require them, and overwrite drops them (add them again).
CORE_HAND_KEYS = [f"app_gate_xstockstrat_{env}_public_key" for env in ("staging", "production")]
# Sets that are created whole, never completed: the TLS CA of the database host, and the certs the pull direction adds.
DB_TLS_KEYS = [f"db_tls_{n}_{k}" for n in ("ca", "server") for k in ("crt", "key")]
PGBACKREST_DB_KEYS = ["pgbackrest_db_server_crt", "pgbackrest_db_server_key", "pgbackrest_edge_client_crt", "pgbackrest_edge_client_key"]
# The directory's LDAPS set (tenant_model.LDAPS_SET): reserved always, generated whole only while a tenant sets `ldap: true`.
LDAPS_KEYS = [f"lldap_ldaps_{n}_{k}" for n in ("ca", "server") for k in ("crt", "key")]


def core_keys() -> dict[str, str]:
    """Each core key and the set it belongs to; a client secret's `_pbkdf2` half included."""
    sets = {"CORE_GENERATED": CORE_GENERATED_KEYS, "CORE_OIDC_CLIENT_KEYS": CORE_OIDC_CLIENT_KEYS + [f"{k}_pbkdf2" for k in CORE_OIDC_CLIENT_KEYS],
            "OPERATOR_KEYS": OPERATOR_KEYS, "PKI_KEYS": PKI_KEYS, "CORE_HAND_KEYS": CORE_HAND_KEYS, "DB_TLS_KEYS": DB_TLS_KEYS,
            "PGBACKREST_DB_KEYS": PGBACKREST_DB_KEYS, "PGBACKREST_REPO_KEYS": PGBACKREST_REPO_KEYS, "LDAPS_KEYS": LDAPS_KEYS}
    return {key: name for name, keys in sets.items() for key in keys}

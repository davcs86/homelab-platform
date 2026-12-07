#!/usr/bin/env python3
"""Runs scripts/init_secrets.py --fill-missing against a throwaway SOPS file (real sops, throwaway ssh-ed25519 key)."""
import base64
import contextlib
import hashlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import atexit
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/init_secrets.py"
sys.path.insert(0, str(ROOT / "scripts"))
import core_secret_keys  # noqa: E402
import init_secrets  # noqa: E402
import instance  # noqa: E402
import scratch_checkout  # noqa: E402
import secret_keys  # noqa: E402
import tenant_model  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, isolate, flag  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

def _overlay(text):
    f = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)
    f.write(text)
    f.close()
    atexit.register(Path(f.name).unlink, True)
    return {"EDGE_EXTRA_VARS": f.name}


# The examples differ in the switch and the trimmed one holds no CN: each fill states both.
REPO_ON = _overlay("edge_monitors: []\npgbackrest_repo_enabled: true\npgbackrest_client_cn: db-pgbackrest\npgbackrest_edge_client_cn: edge-pgbackrest\n")
REPO_OFF = _overlay("edge_monitors: []\npgbackrest_repo_enabled: false\n")
OFF_VARS = {**init_secrets.VARS, "edge_monitors": [], "pgbackrest_repo_enabled": False}

PEM = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----\n"
OLD = {  # what the 2026-10-15 file held: no gatus_heartbeat_backup_token
    "desec_token": "desec-OLD", "healthchecks_ping_url": "https://hc.example.test/ping/OLD",
    "admin_console_password_hash": "$6$salt$hash", "ntfy_admin_password_bcrypt": "$2b$10$admin",
    "ntfy_alerts_password_bcrypt": "$2b$10$alerts", "ntfy_alerts_token": "tk_oldoldoldoldoldoldoldoldold",
    **{k: PEM for k in init_secrets.PKI_KEYS},
}
OLD = {**OLD, "db_role_admin_password": "adm-OLD", "db_role_superadmin_password": "sup-OLD", "gatus_heartbeat_pgbackrest_token": "pgbr-OLD", "db_role_xstockstrat_production_password": "prod-OLD",
       "db_role_xstockstrat_staging_password": "stg-OLD", **{k: PEM for k in init_secrets.DB_TLS_KEYS + init_secrets.PGBACKREST_DB_KEYS}}

# The example instance's tenants: ok-files' app key and SMTP TLS set, ok's token and P-256 key, their owner keys.
APP_KEYS = ["ok_files_app_key_a"]
SMTP_TLS = [f"ok_files_smtp_tls_{n}_{k}" for n in ("ca", "server") for k in ("crt", "key")]
SMTP_SERVER_NAME = "smtp.ok-files.invalid"
OWNER_KEYS = ["ok_admin_login", "ok_files_senders"]
OK_GENERATED = ["ok_internal_api_token", "ok_vapid_private_key"]
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
SSO_TOKENS = ["authelia_session_secret", "authelia_storage_encryption_key", "authelia_reset_password_jwt_secret", "authelia_oidc_hmac_secret",
              "authelia_ldap_bind_password", "lldap_jwt_secret", "lldap_key_seed", "lldap_admin_password"]
SSO_GENERATED = SSO_TOKENS + ["authelia_oidc_jwks_key"]
OIDC_PAIR_KEYS = [k + s for k in getattr(init_secrets, "OIDC_CLIENT_KEYS", []) for s in ("", "_pbkdf2")]
PBKDF2 = re.compile(r"^\$pbkdf2-sha512\$310000\$([./A-Za-z0-9]{22})\$([./A-Za-z0-9]{86})$")
SENDERS = {"a": {"senders": ["Alerts <alerts@example.com>"], "default_sender": "Alerts <alerts@example.com>"},
           "b": {"senders": ["Ops <ops@example.com>"], "default_sender": "Ops <ops@example.com>"}}


@unittest.skipUnless(shutil.which("sops") and shutil.which("ssh-keygen"), "sops and ssh-keygen are required")
class FillMissing(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        key = self.tmp / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, env=child_env())
        instance.sops_config(self.tmp).write_text(yaml.safe_dump({"creation_rules": [
            {"path_regex": r"secrets/.*\.sops\.yaml$", "age": (self.tmp / "key.pub").read_text().strip()}]}))
        # self.tmp stands in for an instance: .sops.yaml at its root, the SOPS file in its secrets directory.
        (self.tmp / instance.secrets_dir(Path())).mkdir()
        self.env = tenant_test_vars.instance_env({"SOPS_AGE_SSH_PRIVATE_KEY_FILE": str(key)})
        self.file = str(instance.secrets_dir(Path()) / "edge.sops.yaml")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sops(self, *args, stdin=None):
        return subprocess.run(["sops", *args], cwd=self.tmp, env=self.env, input=stdin, capture_output=True, text=True, check=True).stdout

    def write(self, doc):
        (self.tmp / self.file).write_text(self.sops("encrypt", "--input-type", "yaml", "--output-type", "yaml", "--filename-override", self.file,
                                                    "/dev/stdin", stdin=yaml.safe_dump(doc, sort_keys=True)))

    def read(self):
        return yaml.safe_load(self.sops("decrypt", "--output-type", "yaml", self.file))

    def fill(self, repo_on=False):
        env = tenant_test_vars.instance_env({"SOPS_AGE_SSH_PRIVATE_KEY_FILE": self.env["SOPS_AGE_SSH_PRIVATE_KEY_FILE"], **(REPO_ON if repo_on else REPO_OFF)})
        return subprocess.run([sys.executable, str(SCRIPT), "--fill-missing", self.file], cwd=self.tmp, env=env, capture_output=True, text=True, check=False)

    def test_adds_only_the_missing_token_and_changes_nothing_else(self):
        self.write(OLD)
        r = self.fill()
        self.assertEqual(r.returncode, 0, r.stderr)
        got = self.read()
        self.assertEqual({k: v for k, v in got.items() if k in OLD}, OLD)
        self.assertEqual(set(got) - set(OLD), {"gatus_heartbeat_backup_token", *APP_KEYS, *OK_GENERATED,
                                               *SSO_GENERATED, *OIDC_PAIR_KEYS, *SMTP_TLS})
        self.assertRegex(got["gatus_heartbeat_backup_token"], r"^[A-Za-z0-9_-]{43}$")
        self.assertRegex(got["ok_files_app_key_a"], r"^[A-Za-z0-9_-]{36}$")
        self.assertRegex(got["ok_internal_api_token"], r"^[A-Za-z0-9_-]{48}$")
        self.assertRegex(got["ok_vapid_private_key"], r"^[A-Za-z0-9_-]{43}$")
        self.assertTrue(set(OWNER_KEYS).isdisjoint(got))
        self.assertIn("added gatus_heartbeat_backup_token", r.stdout)

    def test_a_file_that_already_holds_the_owner_keys_keeps_them_including_the_nested_map(self):
        owner = {"ok_admin_login": "owner-OLD", "ok_files_senders": SENDERS}
        self.write({**OLD, **owner})
        r = self.fill()
        self.assertEqual(r.returncode, 0, r.stderr)
        got = self.read()
        self.assertEqual({k: got[k] for k in owner}, owner)
        self.assertEqual({k: got[k] for k in OLD}, OLD)
        added = r.stdout.split("added ", 1)[1].splitlines()[0].split(", ")
        self.assertLessEqual({"gatus_heartbeat_backup_token", *APP_KEYS, *OK_GENERATED}, set(added))
        before = (self.tmp / self.file).read_bytes()
        self.assertEqual(self.fill().stdout.strip(), "nothing to add")
        self.assertEqual((self.tmp / self.file).read_bytes(), before)

    def test_the_new_value_is_never_printed_or_left_in_plaintext(self):
        self.write(OLD)
        r = self.fill()
        token = self.read()["gatus_heartbeat_backup_token"]
        self.assertNotIn(token, r.stdout + r.stderr)
        self.assertNotIn(token, (self.tmp / self.file).read_text())
        self.assertEqual(sorted(p.name for p in (self.tmp / instance.secrets_dir(Path())).iterdir()), ["edge.sops.yaml"])

    def test_a_second_run_does_nothing_and_does_not_rewrite_the_file(self):
        self.write(OLD)
        self.fill()
        before = (self.tmp / self.file).read_bytes()
        r = self.fill()
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "nothing to add"))
        self.assertEqual((self.tmp / self.file).read_bytes(), before)

    def test_several_missing_credentials_are_all_generated_with_the_right_shape(self):
        self.write({k: v for k, v in OLD.items() if k not in ("ntfy_alerts_token", "ntfy_alerts_password_bcrypt")})
        r = self.fill()
        self.assertEqual(r.returncode, 0, r.stderr)
        got = self.read()
        self.assertRegex(got["ntfy_alerts_token"], r"^tk_[a-z0-9]{29}$")
        self.assertTrue(got["ntfy_alerts_password_bcrypt"].startswith("$2b$10$"))
        self.assertRegex(got["gatus_heartbeat_backup_token"], r"^[A-Za-z0-9_-]{43}$")

    def test_refuses_when_an_operator_value_or_part_of_the_pki_is_missing_and_leaves_the_file_alone(self):
        for dropped, repo_on, said in (("desec_token", False, "desec_token"),
                                       ("pgbackrest_tls_client_key", True, "part of the pgBackRest certificate set")):
            self.write({k: v for k, v in OLD.items() if k != dropped})
            before = (self.tmp / self.file).read_bytes()
            r = self.fill(repo_on)
            self.assertNotEqual(r.returncode, 0, dropped)
            self.assertIn(said, r.stderr)
            self.assertEqual((self.tmp / self.file).read_bytes(), before, dropped)

    def test_fill_missing_skips_a_disabled_feature(self):
        pgbackrest = set(init_secrets.PKI_KEYS + init_secrets.PGBACKREST_DB_KEYS + init_secrets.PGBACKREST_REPO_KEYS)
        self.write({k: v for k, v in OLD.items() if k not in pgbackrest})
        r = self.fill()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(set(self.read()) & pgbackrest, set())

    def test_fill_missing_creates_the_set_when_the_feature_is_enabled(self):
        pgbackrest = set(init_secrets.PKI_KEYS + init_secrets.PGBACKREST_DB_KEYS + init_secrets.PGBACKREST_REPO_KEYS)
        old = {k: v for k, v in OLD.items() if k not in pgbackrest}
        self.write(old)
        r = self.fill(repo_on=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = self.read()
        self.assertEqual({k: got[k] for k in old}, old)  # nothing existing changed
        self.assertLessEqual(pgbackrest, set(got))
        for leaf in ("pgbackrest_tls_server_crt", "pgbackrest_tls_client_crt", "pgbackrest_db_server_crt", "pgbackrest_edge_client_crt"):
            self.assertTrue(self.verify(got["pgbackrest_tls_ca_crt"], got[leaf]), leaf)
        self.assertIn("DNS:edge.ts.example.com", self.openssl("x509", "-noout", "-text", stdin=got["pgbackrest_tls_server_crt"]))
        self.assertNotIn("PRIVATE KEY", r.stdout + r.stderr)
        before = (self.tmp / self.file).read_bytes()
        self.assertEqual(self.fill(repo_on=True).stdout.strip(), "nothing to add")
        self.assertEqual((self.tmp / self.file).read_bytes(), before)

    def test_the_pgbackrest_leaves_without_their_ca_are_refused(self):
        self.write({k: v for k, v in OLD.items() if k not in init_secrets.PKI_KEYS})  # the DB leaves stay, the CA is gone
        before = (self.tmp / self.file).read_bytes()
        r = self.fill(repo_on=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("part of the pgBackRest certificate set", r.stderr)
        self.assertEqual((self.tmp / self.file).read_bytes(), before)

    def openssl(self, *args, stdin=None):
        return subprocess.run(["openssl", *args], input=stdin, capture_output=True, text=True, check=True, env=child_env()).stdout

    def verify(self, ca, leaf):
        d = Path(tempfile.mkdtemp())
        (d / "ca.crt").write_text(ca)
        (d / "leaf.crt").write_text(leaf)
        return subprocess.run(["openssl", "verify", "-CAfile", str(d / "ca.crt"), str(d / "leaf.crt")], capture_output=True, text=True, env=child_env()).returncode == 0

    def test_a_file_from_before_the_database_host_gets_passwords_and_both_certificate_sets(self):
        base = init_secrets.pki("edge.ts.example.test", "db-pgbackrest")
        old = {k: v for k, v in OLD.items() if k not in init_secrets.DB_TLS_KEYS + init_secrets.PGBACKREST_DB_KEYS
               and not k.startswith("db_role_") and k != "gatus_heartbeat_pgbackrest_token"}
        self.write({**old, **base})
        r = self.fill(repo_on=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = self.read()
        self.assertEqual({k: got[k] for k in old | base.keys()}, {**old, **base})  # nothing existing changed
        self.assertEqual(set(got) - set(old) - set(base),
                         {"gatus_heartbeat_backup_token", "gatus_heartbeat_pgbackrest_token", "db_role_admin_password", "db_role_superadmin_password", "db_role_xstockstrat_production_password", "db_role_xstockstrat_staging_password",
                          *APP_KEYS, *OK_GENERATED, *SSO_GENERATED, *OIDC_PAIR_KEYS, *SMTP_TLS, *init_secrets.DB_TLS_KEYS, *init_secrets.PGBACKREST_DB_KEYS})
        host = init_secrets.db_host()
        self.assertEqual(host, "db.ts.example.com")
        # the database TLS CA is its own: it signs the server cert and is not the pgBackRest CA
        self.assertTrue(self.verify(got["db_tls_ca_crt"], got["db_tls_server_crt"]))
        self.assertFalse(self.verify(base["pgbackrest_tls_ca_crt"], got["db_tls_server_crt"]))
        self.assertNotEqual(got["db_tls_ca_crt"], base["pgbackrest_tls_ca_crt"])
        # the pull direction: a server cert for the database host and a client cert for the edge, from the pgBackRest CA
        self.assertTrue(self.verify(base["pgbackrest_tls_ca_crt"], got["pgbackrest_db_server_crt"]))
        self.assertTrue(self.verify(base["pgbackrest_tls_ca_crt"], got["pgbackrest_edge_client_crt"]))
        server = self.openssl("x509", "-noout", "-text", stdin=got["pgbackrest_db_server_crt"])
        self.assertIn(f"DNS:{host}", server)
        self.assertIn("TLS Web Server Authentication", server)
        client = self.openssl("x509", "-noout", "-subject", "-ext", "extendedKeyUsage", stdin=got["pgbackrest_edge_client_crt"])
        self.assertIn("CN=edge-pgbackrest", client.replace(" = ", "="))
        self.assertIn("TLS Web Client Authentication", client)
        self.assertNotIn("PRIVATE KEY", r.stdout + r.stderr)

    def test_leaf_serials_are_distinct(self):
        base = init_secrets.pki("edge.ts.example.test", "db-pgbackrest")
        with mock.patch.dict(init_secrets.VARS, {"pgbackrest_edge_client_cn": "edge-pgbackrest"}):
            a = init_secrets.pgbackrest_db_pki(base["pgbackrest_tls_ca_crt"], base["pgbackrest_tls_ca_key"])
        serials = [self.openssl("x509", "-noout", "-serial", stdin=a[k]) for k in ("pgbackrest_db_server_crt", "pgbackrest_edge_client_crt")]
        self.assertEqual(len(set(serials)), 2)

    def test_part_of_a_certificate_set_is_refused_and_the_file_is_left_alone(self):
        for group in (init_secrets.DB_TLS_KEYS, init_secrets.PGBACKREST_DB_KEYS):
            self.write({k: v for k, v in OLD.items() if k != group[0]})
            before = (self.tmp / self.file).read_bytes()
            r = self.fill(repo_on=True)
            self.assertNotEqual(r.returncode, 0, group)
            self.assertIn("only part of the set", r.stderr)
            self.assertEqual((self.tmp / self.file).read_bytes(), before)

    def test_a_file_sops_cannot_decrypt_fails_without_writing(self):
        self.write(OLD)
        self.env["SOPS_AGE_SSH_PRIVATE_KEY_FILE"] = str(self.tmp / "key.pub")  # wrong key
        before = (self.tmp / self.file).read_bytes()
        self.assertNotEqual(self.fill().returncode, 0)
        self.assertEqual((self.tmp / self.file).read_bytes(), before)


OPERATOR_ENV = {"DESEC_TOKEN": "desec-test-token", "HC_PING_URL": "https://hc.example.test/ping/x",
                "ADMIN_CONSOLE_PASSWORD": "a" * 20, "NTFY_ADMIN_PASSWORD": "n" * 20}


@unittest.skipUnless(shutil.which("sops") and shutil.which("ssh-keygen"), "sops and ssh-keygen are required")
class Split(unittest.TestCase):
    tearDown, sops, write = FillMissing.tearDown, FillMissing.sops, FillMissing.write
    HOME_KEYS = ["db_role_admin_password", "db_role_superadmin_password", *init_secrets.DB_TLS_KEYS]

    def setUp(self):
        FillMissing.setUp(self)
        self.dir = str(instance.secrets_dir(Path()))
        self.old = {**OLD, "ntfy_david_password_bcrypt": "$2b$10$admin"}
        self.old.pop("ntfy_admin_password_bcrypt")

    def run_split(self):
        env = tenant_test_vars.instance_env({"SOPS_AGE_SSH_PRIVATE_KEY_FILE": self.env["SOPS_AGE_SSH_PRIVATE_KEY_FILE"], **REPO_ON})
        return subprocess.run([sys.executable, str(SCRIPT), "--split", self.dir], cwd=self.tmp, env=env, capture_output=True, text=True, check=False)

    def decrypt(self, name):
        return yaml.safe_load(self.sops("decrypt", "--output-type", "yaml", f"{self.dir}/{name}"))

    def test_split_moves_every_key_exactly_once(self):
        self.write(self.old)
        r = self.run_split()
        self.assertEqual(r.returncode, 0, r.stderr)
        platform, home = self.decrypt("platform.sops.yaml"), self.decrypt("home.sops.yaml")
        self.assertEqual(set(platform) & set(home), set())
        self.assertEqual(set(platform) | set(home), {init_secrets.RENAMED.get(k, k) for k in self.old})
        self.assertTrue(set(self.HOME_KEYS) <= set(home) and set(self.HOME_KEYS).isdisjoint(platform))
        self.assertFalse((self.tmp / self.file).exists())

    def test_split_changes_no_value_and_renames_the_ntfy_key(self):
        self.write(self.old)
        self.assertEqual(self.run_split().returncode, 0)
        got = {**self.decrypt("platform.sops.yaml"), **self.decrypt("home.sops.yaml")}
        self.assertEqual(got, {init_secrets.RENAMED.get(k, k): v for k, v in self.old.items()})
        self.assertNotIn("ntfy_david_password_bcrypt", got)

    def test_split_prints_only_counts(self):
        self.write(self.old)
        r = self.run_split()
        values = [v for v in self.old.values() if isinstance(v, str) and len(v) > 6]
        self.assertTrue(all(v not in r.stdout + r.stderr for v in values))
        self.assertRegex(r.stdout, r"split edge\.sops\.yaml \(\d+ keys\): home\.sops\.yaml \(\d+ keys\), platform\.sops\.yaml \(\d+ keys\)")

    def test_split_is_restartable(self):
        self.write(self.old)
        (self.tmp / self.dir).joinpath("platform.sops.yaml").write_text("stale: ENC[x]\n")  # a run killed after its first write
        r = self.run_split()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("stale", self.decrypt("platform.sops.yaml"))
        self.assertFalse((self.tmp / self.file).exists())

    def test_split_refuses_an_unplaced_key(self):
        self.write({**self.old, "zz_unplaced_key": "VALUE-NOT-TO-PRINT"})
        r = self.run_split()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("zz_unplaced_key", r.stderr)
        self.assertNotIn("VALUE-NOT-TO-PRINT", r.stdout + r.stderr)
        self.assertEqual([p.name for p in (self.tmp / self.dir).iterdir()], ["edge.sops.yaml"])

    def test_split_drops_only_the_retired_keys_naming_them(self):
        retired = {k: f"RETIRED-VALUE-{i}" for i, k in enumerate(sorted(init_secrets.RETIRED))}
        self.write({**self.old, **retired})
        r = self.run_split()
        self.assertEqual(r.returncode, 0, r.stderr)
        got = {**self.decrypt("platform.sops.yaml"), **self.decrypt("home.sops.yaml")}
        self.assertEqual(got, {init_secrets.RENAMED.get(k, k): v for k, v in self.old.items()})
        self.assertIn(f"dropped retired {', '.join(sorted(retired))}", r.stdout)
        self.assertTrue(all(v not in r.stdout + r.stderr for v in retired.values()))
        self.assertFalse((self.tmp / self.file).exists())

    def test_split_with_retired_keys_still_refuses_an_unplaced_key(self):
        self.write({**self.old, "commsgun_admin_password": "x" * 12, "zz_unplaced_key": "v" * 12})
        r = self.run_split()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no rule places: zz_unplaced_key;", r.stderr)
        self.assertEqual([p.name for p in (self.tmp / self.dir).iterdir()], ["edge.sops.yaml"])

    def test_split_refuses_two_names_of_the_ntfy_key_with_different_values(self):
        self.write({**self.old, "ntfy_admin_password_bcrypt": "$2b$10$other"})
        r = self.run_split()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual([p.name for p in (self.tmp / self.dir).iterdir()], ["edge.sops.yaml"])

    def test_fill_missing_works_per_file_after_the_split(self):
        self.write(self.old)
        self.assertEqual(self.run_split().returncode, 0)
        before = {**self.decrypt("platform.sops.yaml"), **self.decrypt("home.sops.yaml")}
        env = tenant_test_vars.instance_env({"SOPS_AGE_SSH_PRIVATE_KEY_FILE": self.env["SOPS_AGE_SSH_PRIVATE_KEY_FILE"], **REPO_ON})
        r = subprocess.run([sys.executable, str(SCRIPT), "--fill-missing", self.dir], cwd=self.tmp, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        platform, home = self.decrypt("platform.sops.yaml"), self.decrypt("home.sops.yaml")
        self.assertIn("gatus_heartbeat_backup_token", platform)
        self.assertIn("db_role_xstockstrat_production_password", home)
        self.assertTrue(all({**platform, **home}[k] == v for k, v in before.items()))
        self.assertTrue(all(init_secrets.owner_file(k) == "home.sops.yaml" for k in home))


@unittest.skipUnless(shutil.which("sops") and shutil.which("ssh-keygen"), "sops and ssh-keygen are required")
class InstanceLayout(unittest.TestCase):
    """init-secrets' own steps, run as the workflow runs them (from the checkout's root, after the setup action) against
    an instance at the default place and one outside the checkout, with a throwaway key: create, re-encrypt, clobber guard."""

    def checkouts(self):
        for outside in (False, True):
            with self.subTest(outside=outside), tempfile.TemporaryDirectory() as d:
                yield scratch_checkout.Checkout(Path(d), outside)

    def step(self, co, name, **env):
        step = scratch_checkout.workflow_step("init-secrets", name)
        return subprocess.run(["bash", "-e", "-c", scratch_checkout.step_script(step)], cwd=co.root,
                              env=co.env(**env), capture_output=True, text=True, check=False)

    def test_generate_writes_the_instance_file_for_its_recipient_and_the_guard_then_refuses(self):
        for co in self.checkouts():
            r = self.step(co, "Refuse to clobber unless asked")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            r = self.step(co, "Generate and encrypt", **OPERATOR_ENV)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(sorted(p.name for p in instance.secrets_dir(co.inst).iterdir()), ["home.sops.yaml", "platform.sops.yaml", "tenants"])
            self.assertEqual(sorted(p.name for p in (instance.secrets_dir(co.inst) / "tenants").iterdir()), ["ok-files.sops.yaml", "ok.sops.yaml"])
            self.assertIn("internal_api_token", co.read("tenants/ok.sops.yaml"))
            for name in ("platform.sops.yaml", "home.sops.yaml"):
                self.assertEqual(co.recipients(name), [co.recipient])  # found the instance's .sops.yaml
            doc = co.read("platform.sops.yaml")
            self.assertEqual(doc["desec_token"], OPERATOR_ENV["DESEC_TOKEN"])
            self.assertNotIn(OPERATOR_ENV["DESEC_TOKEN"], co.secrets("platform.sops.yaml").read_text())
            self.assertIn("db_role_admin_password", co.read("home.sops.yaml"))
            r = self.step(co, "Refuse to clobber unless asked")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("::error::the instance already holds platform.sops.yaml; re-run with overwrite", r.stdout)

    def test_fill_missing_re_encrypts_the_instance_file_in_place(self):
        for co in self.checkouts():
            self.assertEqual(self.step(co, "Generate and encrypt", **OPERATOR_ENV).returncode, 0)
            before = co.read("platform.sops.yaml")
            # Run from the checkout's root, as the runbooks write it: unset needs no creation rule.
            co.sops("unset", str(co.secrets("platform.sops.yaml")), '["gatus_heartbeat_backup_token"]')
            self.assertNotIn("gatus_heartbeat_backup_token", co.read("platform.sops.yaml"))
            r = self.step(co, "Add the missing generated credentials")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("added gatus_heartbeat_backup_token", r.stdout)
            after = co.read("platform.sops.yaml")
            self.assertEqual({k: v for k, v in after.items() if k != "gatus_heartbeat_backup_token"},
                             {k: v for k, v in before.items() if k != "gatus_heartbeat_backup_token"})
            self.assertEqual(co.recipients("platform.sops.yaml"), [co.recipient])

    def test_the_split_step_divides_an_old_file_and_removes_it(self):
        for co in self.checkouts():
            co.write("edge.sops.yaml", {**OLD, "ntfy_david_password_bcrypt": "$2b$10$admin", "ntfy_admin_password_bcrypt": "$2b$10$admin", "ok_internal_api_token": "tok-1"})
            r = self.step(co, "Split the old file by owner")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(sorted(p.name for p in instance.secrets_dir(co.inst).iterdir()), ["home.sops.yaml", "platform.sops.yaml", "tenants"])
            self.assertEqual(sorted(p.name for p in (instance.secrets_dir(co.inst) / "tenants").iterdir()), ["ok.sops.yaml"])
            self.assertEqual(co.read("tenants/ok.sops.yaml"), {"internal_api_token": "tok-1"})
            self.assertNotIn("ok_internal_api_token", co.read("platform.sops.yaml"))
            self.assertEqual(co.read("platform.sops.yaml")["ntfy_admin_password_bcrypt"], "$2b$10$admin")
            self.assertIn("db_role_admin_password", co.read("home.sops.yaml"))

    def test_fill_missing_refuses_a_missing_file(self):
        for co in self.checkouts():
            r = self.step(co, "Add the missing generated credentials")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("::error::the instance holds no core SOPS file", r.stdout)

    def test_sops_from_the_checkout_root_finds_no_rule_for_the_instance(self):  # the trap init_secrets.py avoids
        for co in self.checkouts():
            r = co.sops("encrypt", "--filename-override", str(co.secrets("x.sops.yaml")), "/dev/stdin", stdin="a: 1\n", check=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("creation rules", r.stderr)


class TenantFiles(unittest.TestCase):
    """A tenant's own secrets live in its file under their short names; everything else stays flat in the core files."""

    def test_place_puts_a_tenant_key_in_its_file_and_flatten_reverses_it(self):
        doc = {"ok_internal_api_token": "t", "desec_token": "d"}
        placed = init_secrets.place(doc)
        self.assertEqual(placed["tenants/ok.sops.yaml"], {"internal_api_token": "t"})
        self.assertEqual(placed["platform.sops.yaml"], {"desec_token": "d"})
        flat = {k: v for n, d in placed.items() for k, v in init_secrets.flatten(n, d).items()}
        self.assertEqual(flat, doc)

    def test_a_tenant_file_overrides_the_platform_value_and_a_missing_key_falls_back(self):
        tenant = next(t for t in tenant_model.build(tenant_model.load_vars(*instance.edge_vars_files()), instance.instance_dir())["tenants"] if t["name"] == "ok")
        self.assertEqual(tenant_model.owned_keys(tenant)["ok_internal_api_token"], "internal_api_token")
        merged = tenant_model.flat_secrets(tenant, {"internal_api_token": "new"}, {"ok_internal_api_token": "old", "x": 1})
        self.assertEqual((merged["ok_internal_api_token"], merged["x"]), ("new", 1))
        self.assertEqual(tenant_model.flat_secrets(tenant, {}, {"ok_internal_api_token": "old"})["ok_internal_api_token"], "old")


class RequireSops(unittest.TestCase):
    @unittest.skipUnless(flag("INIT_SECRETS_TEST_REQUIRE_SOPS"), "only enforced in CI")
    def test_ci_has_sops_so_the_tests_above_cannot_skip(self):
        self.assertTrue(shutil.which("sops") and shutil.which("ssh-keygen"))


class Registry(unittest.TestCase):
    def test_the_full_generator_and_the_fill_mode_agree_on_the_key_set(self):
        src = SCRIPT.read_text()
        full = set(re.findall(r'^        "([a-z_]+)": ', src, re.M))  # operator keys written in main()
        self.assertEqual(full, set(init_secrets.OPERATOR_KEYS))
        self.assertEqual(set(init_secrets.GENERATED) & set(init_secrets.OPERATOR_KEYS + init_secrets.PKI_KEYS), set())
        self.assertEqual(len(OIDC_PAIR_KEYS), 6)  # the two core web clients init_secrets names and the example's ok
        self.assertEqual(set(OIDC_PAIR_KEYS) & (set(init_secrets.GENERATED) | set(init_secrets.OPERATOR_KEYS + init_secrets.PKI_KEYS)), set())
        self.assertIn("**oidc_client_pairs()", src)

    def test_a_heartbeat_token_is_generated_only_for_a_heartbeat_the_inventory_lists(self):
        beat = {"name": "x-heartbeat", "group": "home", "kind": "heartbeat", "key": "gatus_heartbeat_x_token", "env": "X", "interval": "3m"}
        probe = {"name": "x-probe", "group": "machines", "url": "tcp://x:1", "interval": "1m", "client": "tailnet", "conditions": []}
        for monitors, expect in (([beat, probe], {"gatus_heartbeat_x_token"}), ([probe], set()), ([], set())):
            got = init_secrets.key_sets(FIXTURE_MODEL, {**init_secrets.VARS, "edge_monitors": monitors, "pgbackrest_repo_enabled": False})["GENERATED"]
            self.assertEqual({k for k in got if k.startswith("gatus_heartbeat_") and k != "gatus_heartbeat_backup_token"}, expect)

    def test_the_pgbackrest_heartbeat_token_follows_the_repository_switch(self):
        for enabled in (True, False):
            got = init_secrets.key_sets(FIXTURE_MODEL, {**init_secrets.VARS, "edge_monitors": [], "pgbackrest_repo_enabled": enabled})["GENERATED"]
            self.assertEqual("gatus_heartbeat_pgbackrest_token" in got, enabled)

    def test_the_core_keys_the_tenant_model_refuses_are_the_ones_init_secrets_owns(self):
        self.assertEqual(set(init_secrets.CORE_GENERATED), set(core_secret_keys.CORE_GENERATED_KEYS))
        core = (set(init_secrets.CORE_GENERATED) | set(init_secrets.OPERATOR_KEYS + init_secrets.PKI_KEYS + init_secrets.DB_TLS_KEYS
                                                       + init_secrets.PGBACKREST_DB_KEYS + init_secrets.CORE_HAND_KEYS + init_secrets.PGBACKREST_REPO_KEYS
                                                       + init_secrets.LDAPS_KEYS)
                | {k + s for k in init_secrets.CORE_OIDC_CLIENT_KEYS for s in ("", "_pbkdf2")} | set(core_secret_keys.LEGACY_KEYS.values()))
        self.assertEqual(set(core_secret_keys.core_keys()), core)
        tenant = set(FIXTURE_MODEL["owner_secrets"]) | {g["key"] for g in FIXTURE_MODEL["generated_secrets"]}
        self.assertEqual(set(core_secret_keys.core_keys()) & tenant, set())

    def test_owner_keys_are_never_generated_or_required_by_fill_missing_but_are_known(self):
        for k in OWNER_KEYS:
            self.assertNotIn(k, init_secrets.GENERATED)
            self.assertNotIn(k, init_secrets.OPERATOR_KEYS + init_secrets.PKI_KEYS)
            self.assertIn(k, init_secrets.HAND_KEYS)
        self.assertEqual(set(APP_KEYS + OK_GENERATED) - set(init_secrets.GENERATED), set())

    def test_tenant_generated_keys_are_filled_when_missing_and_kept_when_present(self):
        held = {**OLD, **{k: PEM for k in SMTP_TLS}, **{k: "fake" for k in [*init_secrets.GENERATED, *OIDC_PAIR_KEYS] if k not in OK_GENERATED}}
        for present in ({}, {"ok_vapid_private_key": "vapid-OLD"}):
            written = {}
            with mock.patch.object(init_secrets, "run", return_value=yaml.safe_dump({**held, **present}).encode()), \
                    mock.patch.object(init_secrets, "encrypt_to", lambda doc, out: written.update(doc)), \
                    contextlib.redirect_stdout(io.StringIO()):
                init_secrets.fill_missing("unused.sops.yaml")
            self.assertEqual({k: written[k] for k in held | present.keys()}, {**held, **present})
            self.assertEqual(set(written) - set(held) - set(present), set(OK_GENERATED) - set(present))
            if present:
                self.assertEqual(written["ok_vapid_private_key"], "vapid-OLD")

    def test_the_vapid_key_is_43_url_safe_characters_of_a_valid_p256_scalar(self):
        for _ in range(50):
            key = init_secrets.generate_vapid_private_key()
            self.assertRegex(key, r"^[A-Za-z0-9_-]{43}$")
            raw = base64.urlsafe_b64decode(key + "=")
            self.assertEqual(len(raw), 32)
            self.assertTrue(1 <= int.from_bytes(raw, "big") < P256_ORDER)
        self.assertIs(init_secrets.GENERATED["ok_vapid_private_key"], init_secrets.generate_vapid_private_key)

    def test_the_vapid_generator_rejects_zero_and_n(self):
        valid = (P256_ORDER - 1).to_bytes(32, "big")
        draws = [bytes(32), P256_ORDER.to_bytes(32, "big"), valid]
        with mock.patch.object(init_secrets.secrets, "token_bytes", side_effect=draws) as draw:
            key = init_secrets.generate_vapid_private_key()
        self.assertEqual(draw.call_count, 3)
        self.assertEqual(key, base64.urlsafe_b64encode(valid).rstrip(b"=").decode())

    def test_no_generated_tenant_secret_contains_a_quote_backslash_or_line_break(self):
        for k in APP_KEYS + OK_GENERATED:
            for _ in range(50):
                self.assertIsNone(re.search(r"[\"'\\\r\n]", init_secrets.GENERATED[k]()), k)

    def test_the_full_generator_writes_every_certificate_set(self):
        src = SCRIPT.read_text()
        self.assertIn("**db_tls_pki()", src)
        self.assertIn("pgbackrest_db_pki(base[", src)

    @unittest.skipIf(tenant_test_vars.is_example(), "init_secrets names the owner's tenant keys until the tenant names leave it; "
                     "scripts/check-instance.sh runs this on the owner's instance")
    def test_every_secret_the_roles_use_is_generated_or_known(self):
        known = (set(init_secrets.GENERATED) | set(init_secrets.OPERATOR_KEYS) | set(init_secrets.PKI_KEYS)
                 | set(init_secrets.DB_TLS_KEYS) | set(init_secrets.PGBACKREST_DB_KEYS) | set(init_secrets.HAND_KEYS) | set(OIDC_PAIR_KEYS) | set(init_secrets.LEGACY_KEYS.values())
                 | {k for base in init_secrets.TENANT_TLS_SETS for k in init_secrets.tenant_tls_keys(base)})
        used = secret_keys.used_keys()
        self.assertTrue(used)
        self.assertEqual(used - known, set())



def fill_in_memory(held):
    """fill_missing against a decrypted document held in memory; openssl runs for real, sops is never called."""
    real, written = init_secrets.run, {}
    fake = lambda *cmd, stdin=None: yaml.safe_dump(held).encode() if cmd[0] == "sops" else real(*cmd, stdin=stdin)  # noqa: E731
    with mock.patch.object(init_secrets, "run", side_effect=fake), \
            mock.patch.object(init_secrets, "encrypt_to", lambda doc, out: written.update(doc)), \
            contextlib.redirect_stdout(io.StringIO()):
        init_secrets.fill_missing("unused.sops.yaml")
    return written


def adapted_b64decode(s):
    return base64.b64decode(s.replace(".", "+") + "=" * (-len(s) % 4))


class LegacyNtfyKey(unittest.TestCase):
    def test_fill_missing_accepts_the_old_ntfy_key_name_and_does_not_add_the_new_one(self):
        held = {**OLD, **{k: PEM for k in SMTP_TLS}, **{k: "fake" for k in init_secrets.GENERATED if k not in SSO_GENERATED}}
        held["ntfy_david_password_bcrypt"] = held.pop("ntfy_admin_password_bcrypt")
        written = fill_in_memory(held)
        self.assertNotIn("ntfy_admin_password_bcrypt", written)

    def test_fill_missing_still_refuses_when_neither_ntfy_key_is_held(self):
        held = {k: v for k, v in OLD.items() if k != "ntfy_admin_password_bcrypt"}
        with self.assertRaises(SystemExit):
            fill_in_memory(held)


class Sso(unittest.TestCase):
    def test_sso_generated_keys_are_filled_when_missing_and_kept_when_present(self):
        held = {**OLD, **{k: PEM for k in SMTP_TLS}, **{k: "fake" for k in init_secrets.GENERATED if k not in SSO_GENERATED}}
        written = fill_in_memory(held)
        self.assertEqual({k: written[k] for k in held}, held)
        self.assertEqual(set(written) - set(held), {*SSO_GENERATED, *OIDC_PAIR_KEYS})
        present = {"lldap_key_seed": "seed-OLD", "authelia_oidc_jwks_key": "jwks-OLD"}
        written = fill_in_memory({**held, **present})
        self.assertEqual({k: written[k] for k in present}, present)
        self.assertEqual(set(written) - set(held) - set(present), {*SSO_GENERATED, *OIDC_PAIR_KEYS} - set(present))

    def test_sso_secrets_are_64_url_safe_characters(self):
        for k in SSO_TOKENS:
            self.assertRegex(init_secrets.GENERATED[k](), r"^[A-Za-z0-9_-]{64}$", k)
        for k in init_secrets.OIDC_CLIENT_KEYS:
            self.assertRegex(init_secrets.oidc_client_pairs()[k], r"^[A-Za-z0-9_-]{64}$", k)

    def test_the_jwks_key_is_a_2048_bit_rsa_pkcs8_pem(self):
        pem = init_secrets.GENERATED["authelia_oidc_jwks_key"]()
        self.assertTrue(pem.startswith("-----BEGIN PRIVATE KEY-----\n"), "PKCS#8")
        text = subprocess.run(["openssl", "pkey", "-noout", "-text"], input=pem, capture_output=True, text=True, check=True, env=child_env()).stdout
        self.assertRegex(text, r"Private-Key: \(2048 bit")
        self.assertIn("publicExponent", text)

    def test_the_client_digest_has_authelias_pbkdf2_format_and_rederives(self):
        secret = "throwaway-value"
        a, b = init_secrets.pbkdf2_sha512_digest(secret), init_secrets.pbkdf2_sha512_digest(secret)
        self.assertNotEqual(a, b)
        for digest in (a, b):
            m = PBKDF2.match(digest)
            self.assertIsNotNone(m, digest)
            salt, key = adapted_b64decode(m[1]), adapted_b64decode(m[2])
            self.assertEqual((len(salt), len(key)), (16, 64))
            self.assertEqual(hashlib.pbkdf2_hmac("sha512", secret.encode(), salt, 310000, dklen=64), key)
        pairs = init_secrets.oidc_client_pairs()
        for k in init_secrets.OIDC_CLIENT_KEYS:
            m = PBKDF2.match(pairs[f"{k}_pbkdf2"])
            self.assertEqual(hashlib.pbkdf2_hmac("sha512", pairs[k].encode(), adapted_b64decode(m[1]), 310000, dklen=64), adapted_b64decode(m[2]), k)

    def test_a_client_pair_is_created_whole_and_a_half_pair_is_refused(self):
        held = {**OLD, **{k: PEM for k in SMTP_TLS}, **{k: "fake" for k in init_secrets.GENERATED}}
        written = fill_in_memory(held)
        self.assertEqual(set(written) - set(held), set(OIDC_PAIR_KEYS))
        key = init_secrets.OIDC_CLIENT_KEYS[0]
        for half in ({key: "plain-OLD"}, {f"{key}_pbkdf2": "$pbkdf2-sha512$OLD"}):
            with mock.patch.object(init_secrets, "run", return_value=yaml.safe_dump({**held, **half}).encode()), \
                    mock.patch.object(init_secrets, "encrypt_to") as enc, self.assertRaises(SystemExit) as e:
                init_secrets.fill_missing("unused.sops.yaml")
            enc.assert_not_called()  # the file is left untouched
            msg = str(e.exception.code)
            self.assertIn(key, msg)
            self.assertNotIn("OLD", msg)

    def test_no_sso_secret_contains_a_quote_backslash_or_line_break(self):
        for _ in range(20):
            values = {k: init_secrets.GENERATED[k]() for k in SSO_TOKENS} | init_secrets.oidc_client_pairs()
            for k, v in values.items():
                self.assertIsNone(re.search(r"[\"'\\\r\n]", v), k)


class SmtpTls(unittest.TestCase):
    """The linked tenant's app key for Authelia's notifier and the STARTTLS set of its SMTP listener (ok-files)."""

    def openssl(self, *args, stdin=None, check=True):
        return subprocess.run(["openssl", *args], input=stdin, capture_output=True, text=True, check=check, env=child_env())

    def held(self):
        return {**OLD, **{k: "fake" for k in [*init_secrets.GENERATED, *OIDC_PAIR_KEYS]}}

    def test_the_notifiers_app_key_is_generated_like_the_other_app_keys(self):
        self.assertIn("ok_files_app_key_a", init_secrets.GENERATED)
        for _ in range(20):
            self.assertRegex(init_secrets.GENERATED["ok_files_app_key_a"](), r"^[A-Za-z0-9_-]{36}$")

    def test_the_set_is_the_tenants_manifests_and_its_name_is_the_notifiers(self):
        self.assertEqual(init_secrets.tenant_tls_keys("ok_files_smtp_tls"), SMTP_TLS)
        self.assertEqual(init_secrets.TENANT_TLS_SETS["ok_files_smtp_tls"], SMTP_SERVER_NAME)
        sso_smtp = yaml.safe_load((instance.vars_dir() / "main.yml").read_text())["sso_smtp"]
        self.assertEqual(sso_smtp["tls_server_name"], SMTP_SERVER_NAME)

    def test_fill_missing_creates_the_smtp_tls_set_whole(self):
        held = self.held()
        written = fill_in_memory(held)
        self.assertEqual({k: written[k] for k in held}, held)  # nothing existing changed
        self.assertEqual(set(written) - set(held), set(SMTP_TLS))
        self.assertEqual(fill_in_memory({**held, **{k: written[k] for k in SMTP_TLS}}), {})  # a second run adds nothing

    def test_fill_missing_refuses_part_of_the_smtp_tls_set(self):
        for k in SMTP_TLS:
            part = {**self.held(), **{o: PEM for o in SMTP_TLS if o != k}}
            with mock.patch.object(init_secrets, "run", return_value=yaml.safe_dump(part).encode()), \
                    mock.patch.object(init_secrets, "encrypt_to") as enc, self.assertRaises(SystemExit) as e:
                init_secrets.fill_missing("unused.sops.yaml")
            enc.assert_not_called()
            self.assertIn("only part of the set", str(e.exception.code))
            self.assertNotIn("BEGIN", str(e.exception.code))

    def test_the_smtp_server_cert_chains_to_its_ca_and_names_the_notifier_server_name(self):
        s = init_secrets.tls_set_pki("ok_files_smtp_tls", init_secrets.TENANT_TLS_SETS["ok_files_smtp_tls"])
        self.assertEqual(set(s), set(SMTP_TLS))
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "ca.crt").write_text(s["ok_files_smtp_tls_ca_crt"])
        (d / "server.crt").write_text(s["ok_files_smtp_tls_server_crt"])
        v = self.openssl("verify", "-CAfile", str(d / "ca.crt"), "-verify_hostname", SMTP_SERVER_NAME, "-purpose", "sslserver",
                         str(d / "server.crt"), check=False)
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertNotEqual(self.openssl("verify", "-CAfile", str(d / "ca.crt"), "-verify_hostname", "other.invalid",
                                         str(d / "server.crt"), check=False).returncode, 0)
        san = self.openssl("x509", "-noout", "-ext", "subjectAltName", stdin=s["ok_files_smtp_tls_server_crt"]).stdout
        self.assertEqual(re.findall(r"(?:DNS|IP Address|email|URI):[^,\s]+", san), [f"DNS:{SMTP_SERVER_NAME}"])
        text = self.openssl("pkey", "-noout", "-text", stdin=s["ok_files_smtp_tls_server_key"]).stdout
        self.assertIn("prime256v1", text)
        pub = lambda pem, *a: self.openssl(*a, stdin=pem).stdout  # noqa: E731
        self.assertEqual(pub(s["ok_files_smtp_tls_server_key"], "pkey", "-pubout"),
                         pub(s["ok_files_smtp_tls_server_crt"], "x509", "-noout", "-pubkey"))
        self.assertNotEqual(s["ok_files_smtp_tls_ca_crt"], s["ok_files_smtp_tls_server_crt"])

    def test_the_full_generator_writes_the_smtp_tls_set(self):
        self.assertIn("ok_files_smtp_tls", init_secrets.TENANT_TLS_SETS)
        self.assertIn("for base, name in TENANT_TLS_SETS.items() for k, v in tls_set_pki(base, name).items()}", SCRIPT.read_text())


FIXTURE_MODEL = tenant_test_vars.with_model(tenant_model.load_vars(*instance.edge_vars_files()))["edge_tenant_model"]
FIXTURE_TLS = [f"ok_files_smtp_tls_{m}" for m in tenant_model.TLS_MEMBERS]
FIXTURE_GENERATED = ["ok_internal_api_token", "ok_vapid_private_key", "ok_files_app_key_a", "authelia_client_secret_ok", "authelia_client_secret_ok_pbkdf2"]


class TenantSecrets(unittest.TestCase):
    """fill_missing on a file holding the core's keys only: the example's tenants add theirs."""

    def held(self):
        core_pairs = [k + s for k in init_secrets.CORE_OIDC_CLIENT_KEYS for s in ("", "_pbkdf2")]
        return {**OLD, **{k: "fake" for k in [*init_secrets.CORE_GENERATED, *core_pairs]}}

    def fill(self, held):
        with mock.patch.multiple(init_secrets, **init_secrets.key_sets(FIXTURE_MODEL, OFF_VARS)), \
                mock.patch.object(init_secrets, "PGBACKREST_REPO", False):
            return fill_in_memory(held)

    def refused(self, held):
        with mock.patch.multiple(init_secrets, **init_secrets.key_sets(FIXTURE_MODEL, OFF_VARS)), \
                mock.patch.object(init_secrets, "PGBACKREST_REPO", False), \
                mock.patch.object(init_secrets, "run", return_value=yaml.safe_dump(held).encode()), \
                mock.patch.object(init_secrets, "encrypt_to") as enc, self.assertRaises(SystemExit) as e:
            init_secrets.fill_missing("unused.sops.yaml")
        enc.assert_not_called()
        return str(e.exception.code)

    def test_fixture_generated_secret_is_filled(self):
        held = self.held()
        written = self.fill(held)
        self.assertEqual({k: written[k] for k in held}, held)
        self.assertEqual(set(written) - set(held), {*FIXTURE_GENERATED, *FIXTURE_TLS})
        self.assertRegex(written["ok_internal_api_token"], r"^[A-Za-z0-9_-]{48}$")
        self.assertRegex(written["ok_files_app_key_a"], r"^[A-Za-z0-9_-]{36}$")
        m = PBKDF2.match(written["authelia_client_secret_ok_pbkdf2"])
        self.assertEqual(hashlib.pbkdf2_hmac("sha512", written["authelia_client_secret_ok"].encode(), adapted_b64decode(m[1]), 310000,
                                             dklen=64), adapted_b64decode(m[2]))
        owner = {"ok_admin_login", "ok_files_senders"}
        self.assertTrue(owner.isdisjoint(written))
        self.assertLessEqual(owner, set(init_secrets.key_sets(FIXTURE_MODEL, init_secrets.VARS)["HAND_KEYS"]))
        old = {"ok_internal_api_token": "tok-OLD"}
        again = self.fill({**held, **old})
        self.assertEqual(again["ok_internal_api_token"], "tok-OLD")  # never replaced
        self.assertEqual(self.fill({**held, **{k: written[k] for k in set(written) - set(held)}}), {})
        msg = self.refused({**held, "authelia_client_secret_ok": "plain-OLD"})
        self.assertIn("authelia_client_secret_ok", msg)
        self.assertNotIn("OLD", msg)

    def test_fixture_tls_set_is_created_whole(self):
        written = self.fill(self.held())
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "ca.crt").write_text(written["ok_files_smtp_tls_ca_crt"])
        (d / "server.crt").write_text(written["ok_files_smtp_tls_server_crt"])
        v = subprocess.run(["openssl", "verify", "-CAfile", str(d / "ca.crt"), "-verify_hostname", "smtp.ok-files.invalid",
                            "-purpose", "sslserver", str(d / "server.crt")], capture_output=True, text=True, env=child_env())
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        for k in FIXTURE_TLS:
            with self.subTest(k):
                msg = self.refused({**self.held(), **{o: PEM for o in FIXTURE_TLS if o != k}})
                self.assertIn("only part of the set", msg)
                self.assertNotIn("BEGIN", msg)


def _ldap_model():
    """The real instance plus the fixture LDAP tenant ok-ldap and its directory link."""
    v = tenant_model.load_vars(*instance.edge_vars_files())
    return tenant_test_vars.with_fixtures_beside_real(v, tenant_test_vars.LDAP_FIXTURE_REGISTRY)["edge_tenant_model"]


class DirectorySecrets(unittest.TestCase):
    """With an LDAP tenant: its bind password and the directory's LDAPS set, created whole; without one, neither."""

    def test_nothing_of_it_without_an_ldap_tenant(self):
        self.assertFalse([k for k in init_secrets.GENERATED if k.startswith("lldap_bind_password_")])
        self.assertNotIn("lldap_ldaps", init_secrets.TENANT_TLS_SETS)

    def test_fill_missing_adds_the_bind_password_and_the_ldaps_set(self):
        held = {**OLD, **{k: PEM for k in SMTP_TLS}, **{k: "fake" for k in [*init_secrets.GENERATED, *OIDC_PAIR_KEYS]}}
        with mock.patch.multiple(init_secrets, **init_secrets.key_sets(_ldap_model(), init_secrets.VARS)):
            written = fill_in_memory(held)
        self.assertEqual(set(written) - set(held), {"ok_ldap_internal_api_token", "lldap_bind_password_ok_ldap", *init_secrets.LDAPS_KEYS})
        self.assertRegex(written["lldap_bind_password_ok_ldap"], r"^[A-Za-z0-9_-]{48}$")
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "ca.crt").write_text(written["lldap_ldaps_ca_crt"])
        (d / "server.crt").write_text(written["lldap_ldaps_server_crt"])
        v = subprocess.run(["openssl", "verify", "-CAfile", str(d / "ca.crt"), "-verify_hostname", "lldap", "-purpose", "sslserver",
                            str(d / "server.crt")], capture_output=True, text=True, env=child_env())
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertTrue(written["lldap_ldaps_server_key"].startswith("-----BEGIN PRIVATE KEY-----\n"))  # PKCS#8, as lldap reads it


if __name__ == "__main__":
    unittest.main()

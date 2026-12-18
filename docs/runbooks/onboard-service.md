# Onboarding a workload (service or environment)

Tags name **workloads**, not tiers: `tag:xstockstrat`, `tag:xstockstrat-staging`, `tag:agent`, … A new workload gets its own
tag and reaches nothing until a grant says so (default deny). Prod and staging of the same product are separate tags.

## 1. Tailnet (this repo)

1. `instance/policy/policy.hujson`: add the tag to `tagOwners` and only the grants it needs (src = the new tag).
2. Add a `tests` entry: every `accept` it needs and `deny` for the ports of every *other* workload.
3. PR → CI policy tests must pass → merge → run `deploy`.
4. Hostname equals the tag name without `tag:` (`xstockstrat`, `xstockstrat-staging`). Hostnames are unique; a duplicate registers as `name-1`.
5. Join it with a pre-auth key carrying only that tag (`tailnet-devices.md`).

Migrating from the old `tag:app`: no node may still carry `tag:app` when the policy that drops it is deployed. Check
`node-admin → list-devices`; if one does, re-tag it to `tag:xstockstrat` first.
The edge's Caddy and Gatus upstreams resolve `xstockstrat.<ts domain>` (and `xstockstrat-staging` for staging): the VM
must be registered under that hostname before the deploy. Gatus probes each machine directly, by its tag name plus `-vm` in group `machines` (`machines_xstockstrat-ui-vm`,
`machines_xstockstrat-agent-vm`, `machines_xstockstrat-staging-ui-vm`, `machines_xstockstrat-staging-agent-vm`), and alerts through ntfy. Each environment's public name is also probed from the internet
(`public_xstockstrat-ui-public`, `public_xstockstrat-staging-ui-public`: `/trader/api/health`, 200 + `status == ok`); a probe for a
VM that does not exist yet alerts after 3 failed minutes, so register the node first. Renaming a probe starts a new history;
the old key stays in Gatus's database and nowhere on the status page.

Deploying it from GitHub Actions: `deploy-compose-app.md`. CI reaches a workload only through a `tag:ci` grant on its
tag; add it (and flip the `tag:ci` test for that tag from `deny` to `accept`) in the same PR as the tag.

## 2. Shared Postgres (database-level isolation)

The DB server is shared, so the tailnet cannot separate databases. `playbooks/db.yml` applies every item below from `db_workloads`
(`docs/runbooks/db-host.md`), except the per-role limits you have not given values for (`settings:`). Per workload, on the DB host:

- Own database and own login role(s); never share a role across environments.
- `REVOKE CONNECT ON DATABASE <db> FROM PUBLIC;` then `GRANT CONNECT` to that workload's role only; `REVOKE CREATE ON SCHEMA public FROM PUBLIC`.
- `pg_hba.conf`: one `hostssl <db> <role> <app tailnet IP>/32 scram-sha-256` line per workload, before any broader line.
- `CREATE EXTENSION timescaledb` in that database (extensions are per database).
- Limits: `ALTER ROLE <role> CONNECTION LIMIT n`, `statement_timeout`, `idle_in_transaction_session_timeout`.
- PgBouncer: its own `[databases]` entry pinned to `dbname` (a forced `user=` cannot use the SCRAM verifiers in `userlist.txt`; the role is kept out by `REVOKE CONNECT` and `pg_hba`), its own `userlist.txt` entry and `pool_size`; keep the sum of pools below Postgres `max_connections`.

## 3. Secrets and recovery

- Separate encryption keys, DB credentials and mTLS identities per workload. Never restore prod rows holding broker or
  config secrets into staging unless staging holds prod's keys on purpose.
- pgBackRest is cluster-wide: one retention policy and one restore point for every database. Restoring one workload
  means restoring to a scratch instance and dumping that database out.

## 4. Edge exposure (only if it needs a public or tailnet name)

**New portals go under the two wildcard zones; nothing is registered in Cloudflare or deSEC for them.** `*.ts` is for
machines only: a new service is never added there, and a machine never gets a `*.private` or `*.public` name
(`CLAUDE.md` rule 8; CI enforces it).

- `<service>.public.<domain>` (internet): a route with `zone: public` of an edge tenant ([Edge tenants](#edge-tenants)), or,
  for an app on a home VM, an `edge_sites` entry with `zone: public`. Either way its handle in the `*.public` site and its
  `tls-check` entry are generated, and it gets no split-horizon record. Any other name under the zone answers 404.
- `<service>.private.<domain>` (tailnet-only): a tenant route with `zone: private` gets its hostname, its handle in the
  `*.private` site and its split-horizon name from the model, and its Gatus probe from the manifest's `probes`. A core
  service's name is wired by hand in four places (EDGE-07): a hostname var, a `host` handle in the `*.private` site of
  `Caddyfile.j2`, the name in `_names` (`roles/tailscale/tasks/main.yml`), and a Gatus probe. The zone has no public DNS
  records; tailnet nodes resolve it through headscale's DNS route for the zone, so a node joined with `--accept-dns=false`
  cannot resolve it.

An app that holds a single origin (commsgun's `ORIGIN`, xstockstrat's `APP_URL`) works on one name at a time: serving a second
name proves DNS, certificate, routing and health only, and login or OAuth move with the origin.

Besides the core's own `hs` and `auth.public`, every public hostname on 443 is an `edge_sites` entry
(`instance/inventory/group_vars/all/main.yml`) or a tenant's route.
`edge_sites` holds the home-VM apps: `kind: app` is an xstockstrat-style app (MCP and OAuth routes; `ui_public` also serves
the whole UI; no tailnet bypass), and their Gatus probes are written by hand. A tenant route of `kind: mcp` is one path (and
its RFC 9728 metadata) to the tenant's container behind the app's own auth. The webhooks ingest is
`webhooks.private.<domain>` (the webhooks-mcp tenant's route `ingest`) on 443, one URL for every environment: it is the
one `*.private` name the staging VM may reach (see `docs/decisions.md`).
A workload that must send email or SMS needs no route of its own: it POSTs to commsgun's tailnet-only enqueue name
(the commsgun tenant's route `enqueue`, `comms.private.<domain>`) with its own app key, over the `tag:edge:443` grant its tag already needs;
register the app as in `instance/docs/runbooks/commsgun.md` § 2.

A new public hostname with its own certificate also needs three things outside this repo, **all before the deploy**
that introduces it:

1. Cloudflare, DNS-only: `<label>` A → the reserved IPv4.
2. Cloudflare, DNS-only: `_acme-challenge.<label>` CNAME → `<label>.acme.<domain>`.
3. deSEC: a `TXT` write policy for `<label>` on the existing ACME token —
   [`acme-token.md` § Add a name](acme-token.md#add-a-name-required-before-the-first-deploy-of-a-new-public-hostname).

Skip step 3 and the deploy fails at the certificate check; a `*.public` or `*.private` name needs none of the three.

Staging is `xstockstrat-staging.public.<domain>`, a `zone: public` entry: no DNS or token step, one view for every client, and the
staging VM's `APP_URL` is set to it. The VM's tailnet address is denied on every 443 site, its own included, by `deny_staging_vm` (grants are per port,
so the grant alone cannot do it); Caddy learns the address from headscale on each deploy, so a re-registered VM keeps the old address
in the rule until the next deploy.

### Which staging name goes where

| Name | Is | Use for |
|---|---|---|
| `xstockstrat-staging.ts.<domain>` | the VM's MagicDNS node name (`staging_tailnet_host`; inventory host, `known_hosts`, tag name) | `DEPLOY_HOST`, SSH, `--limit`, and the upstream Caddy and Gatus connect to |
| `xstockstrat-staging.public.<domain>` | the edge's public name (`staging_public_hostname`) | `APP_URL`, `AGENT_PUBLIC_URL`, the OAuth `resource`, and what browsers and clients open |
| `xstockstrat-staging.<domain>` | the former public name | nothing: it is no longer served. Point MCP clients and bookmarks at the name above |

The Gatus endpoint named `xstockstrat-staging-ui-vm` is a probe label; it probes the node name, not the public name.

### Edge tenants

A service that runs on the edge is a **tenant**: a manifest, `instance/tenants/<name>/manifest.yml` (what the app is and needs; shape
`schemas/tenant-manifest.schema.json`), plus an entry in `edge_tenants`, `instance/tenants/registry.yml` (where
and how it runs here; shape `schemas/tenant-registry.schema.json`). `scripts/tenant_model.py` is their only reader
(EDGE-15): from them the deploy renders the tenant's own Compose project in `/opt/edge/tenants/<name>/` (project `<name>`,
services `<name>-<service key>`) and its share of the core's Caddy handles, Gatus probes, split-horizon names, Authelia
client and group, backup lines and `tls-check` entries. No role or template is edited.

**Add one:**

1. **Manifest.** Start from the closest existing one: `instance/tenants/happybabytracker/manifest.yml` (a web UI and an API, SSO,
   login rate limits, a SQLite backup), `instance/tenants/webhooks-mcp/manifest.yml` (an `mcp` route and a `zone: private` route
   the staging VM may reach), `instance/tenants/commsgun/manifest.yml` (fixed addresses, secret files, a CLI profile service, a
   core link). Values are data: `${...}` references (`secret.`, `setting.`, `route.`, `service.`, `oidc.web.`,
   `platform.sso_issuer`), never Jinja. Every service needs a `mem_limit`; host ports, host paths, capabilities and uid 0
   cannot be written. Give each secret the `min_length` and `pattern` the app checks at start (EDGE-11), and declare a
   Gatus probe for each route. Patterns are checked with Python's `re`: keep to what reads alike in ECMA-262 (no `\A`/`\Z`
   or Unicode `\d`/`\w`; the spec's § 6.3 lists the differences). What the model refuses is listed
   under "What a manifest may not hold or be named" below.
2. **Pins.** Each image is a digest pin: a new line in `instance/inventory/group_vars/all/tenant-versions.yml` and its
   row in `instance/docs/tenant-versions.md` (`CLAUDE.md` rule 4). `bump-tenants` bumps them once step 3 names their repositories on ghcr.io.
3. **Registry entry.** `name` (the manifest's), `source` (the tenant's GitHub repository, `<owner>/<repo>`), `manifest`,
   `images` (`<key>: {pin: <variable>, repository: <registry host>/<path>}`, the manifest's repository without tag or
   digest), a `subnet`: a `/28` inside `172.16.200.0/22` that no tenant or `edge_links` entry holds, and per route a
   `zone` (`public` or `private`), a `label` (or the manifest's `default_label`) and a `host_port` (1024 or above, not
   bound by the core). The subnet and port must be free in `instance/tenants/registry.yml`. Optional: `settings`, `adopt_volumes`, `secret_keys`,
   `extra_secrets`.
   `source` and each `repository` render nothing; `python3 scripts/tenant_model.py bump-matrix` lists them as the matrix
   of image bumps the `bump-tenants` workflow runs (`docs/versions.md` § Tenant image bumps). A tenant with neither
   field is not bumped automatically (its pins are edited by hand); one with some but not all of them, or with another
   shape, is refused there, naming the tenant and the field.
   `manifest` is the path, or the record `{path, source, commit}` once a bump has vendored the tenant's own
   `platform-tenant.yml` (`docs/versions.md` § Tenant image bumps); both forms are read. A tenant whose repository has no
   `platform-tenant.yml` at its images' commit is not bumped until it has one.
4. **Check.** Run `scripts/check-instance.sh instance` (after `pip install -r requirements.txt`): it builds the model
   from the instance's registry, so an overlap, a taken port, an unknown reference or a forbidden field fails there,
   naming the tenant and the field; it renders and validates the edge's files, and `--start-images` starts the tenant's
   pinned images on fresh volumes and fails unless every service is still running, with no restart, 10 s later. A rule
   check that skipped a test prints SKIP with the reason; `--require-rules` (as CI runs it) makes that a failure. A tenant
   that cannot start on an empty volume (it needs a first step, such as an administrator made with its CLI) is exempted
   with `--start-skip <tenant>=<reason>`: reported as SKIP with the reason, never as passed. No platform test names the tenant: they run on `examples/instance`. The one stated exception,
   pending the owner's answer to keep, retire or generalise it: `scripts/owner-instance-test.py` (SSO P5 through the
   commsgun images, and happybabytracker's first start after its CLI makes the administrator) runs on the owner's
   instance and refuses any other.
5. **Secrets.** Push the branch and open its PR; CI's `instance` job (`scripts/check-instance.sh`) stays red until every key the
   tenant reads is in its SOPS file, `instance/secrets/tenants/<name>.sops.yaml`. Run **Actions → init-secrets** with `fill_missing` on the PR's branch: it
   creates the manifest's generated secrets (and the OIDC client pair) and keeps every present key. The `production`
   approval and branch restriction, and what to read before approving, are in `instance/docs/runbooks/commsgun.md` § 2, step 3.
   Then add each `source: owner` secret with `sops set` on the same branch (`instance/secrets/README.md`).
   A tenant whose manifest sets `ldap: true` (people sign in through the directory) needs, in the same PR: an
   `edge_links` entry `{name: <link>, subnet: <a free /28>, core_service: lldap, tenant: <name>}` (no `provides`, no
   `address`; the free-subnet rule of step 3 applies), and a service keyed `api` in the manifest; `fill_missing` then also
   creates `lldap_bind_password_<name>` and, for the first such tenant, the directory's LDAPS set. Before the deploy,
   look in lldap's UI for existing `svc-` users; after it, read the ensure summary's `deleted_ldap_accounts` and
   `left_ldap_accounts`, and put each person in the tenant's group and a role group `<name>-<role>` in lldap's UI
   (`instance/docs/runbooks/sso.md` § 9.10).
6. **Merge**, run **Actions → deploy** (`tailnet`), then **Actions → verify**. Check the tenant's Gatus endpoints
   (`<name>-<probe name>`) on `status.private.<domain>` and its log with
   `sudo docker compose -f /opt/edge/tenants/<name>/compose.yml logs`.

**What a manifest may not hold or be named.** The model refuses each of these at "Tenant model", naming the tenant, the
field and, for a clash, both sources; nothing on the edge changes:

- **The core's names.** A tenant or link may not be named after the core's Compose project (`edge`), one of its services
  or networks (`default` included): the model reads them from `roles/stack/templates/compose.yml.j2`. A hostname may not
  be one the core serves (the `host` matchers and site addresses of `Caddyfile.j2`, the `edge_sites` names), a rate-limit
  zone not one of the core's (`authelia_*`, `<site>_<zone>`), a SOPS key not one of the core's sets
  (`scripts/core_secret_keys.py`; a tenant `lldap-jwt` with a secret `secret` would be `lldap_jwt_secret`), an OIDC
  client id not an `authelia_oidc_clients` id, a Gatus endpoint not one of `gatus-config.yaml.j2`'s, a volume not
  `edge_<core volume>`.
- **Another tenant's derived names.** Names built from the tenant's name are compared as they are used: OIDC client ids,
  Gatus endpoints (`_` read as `-`), Caddy matchers (`-` read as `_`), Compose service and container names
  (`<tenant>-<service key>`, `<tenant>-<tenant>-<service key>-1`), volumes, link names (unique, and not the bound tenant's
  own name), besides the subnets, host ports, hostnames, zones, SOPS keys and groups checked before.
- **Values outside their syntax.** A URL path (`redirect_path`, a route's `path`, a probe's and a healthcheck's `path`) is
  letters, digits and `. _ ~ / -`; a rate limit's `paths` may add `*`. A secret file's `path` and a backup's `sqlite` have no
  `.` or `..` component. A tenant, link, volume, adopted-volume or profile name must read back from YAML as itself
  (`null`, `true`, `on` and the like do not).
- **Patterns.** The guarantee is time: every match of a manifest-declared pattern (a secret's, a setting's, one inside
  a declared schema) runs in a child process killed after 1 s (`MATCH_SECONDS`), and a pattern that has not answered
  by then is refused for that value, naming the key or setting path, never the value; the later checks of that build,
  pre-flight call or render are then refused unrun, and all of one call's checking stops at 5 s
  (`PATTERN_SECONDS_TOTAL`). A child that does not start, dies, answers out of turn, or cannot run the pattern is a
  refusal too, in its own words. The child is per process and its matches are serialised by a lock; a budget assumes
  one thread runs the model at a time, as each Ansible worker does. The rest is a courtesy that
  refuses earlier and more readably: at most 256 characters; no `{,n}` and no inline flag group such as `(?i)` (ECMA-262
  reads them differently); a value over 1024 characters is not checked; and no repeated group holding an alternation or
  a variably counted atom. That last rule also refuses common hostname and IPv4 forms: write
  `^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$` rather than `^([a-z0-9-]+\.)+[a-z]+$`, and
  `^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$` rather than `^[0-9]{1,3}(\.[0-9]{1,3}){3}$`.
- **The directory's values.** With `ldap: true`: no started service keyed `api`, one of `LDAP_URL`, `LDAP_BASE_DN`,
  `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`, `LDAP_CA_FILE` in its `env`, a file of its own at `/etc/ssl/ldap-ca.pem` (or
  named `ldap-ca.pem`), or not exactly one `edge_links` entry with `core_service: lldap` for the tenant; and such an
  entry for a tenant without `ldap: true`.
- `mem_limit` has no upper bound in the model: the right ceiling depends on the droplet the owner picks, so the
  registry's reviewer checks it.

**What the deploy does with it:**

- **Pre-flight.** A tenant with no directory on the edge yet (its first deploy, a move out of the core, a rebuilt edge)
  has its secrets checked before any role changes the edge: a secret that is missing, too short, off its pattern or
  schema, or holding a character an env file cannot carry, or an object setting that does not match its declared schema
  once resolved, stops the deploy there, naming the tenant and the keys (the setting, path and failed rule), never a
  value. A first deploy that failed after creating the tenant's directory counts as deployed on the re-run, so then
  only that tenant fails.
- **Failure isolation.** Once deployed, each tenant runs alone: a secret problem, or an image that does not start or is
  not healthy within 300 s, fails only that tenant. The core, the other tenants and the later roles (monitoring, backup)
  still converge, and the play then fails at its end with `Tenants that failed to deploy: <name>…` (followed by the keys,
  or the setting path and rule, at fault). A setting that fails its schema is caught before the tenant's directory is
  written. Fix and re-run.
- `adopt_volumes` makes the project use an existing Docker volume by name (`external`). The deploy creates that volume
  when Docker reports it missing (a new host, a lost volume), and never removes or recreates one; an empty new volume
  holds no data, so restore it from the backup.
- A service mounts a volume read-only with `{path: /legacy, read_only: true}` in place of the path (rendered `:ro`).
  A service whose `env` sets `IMPORT_FROM` (a tenant kit's one-time import) must mount the adopted volume `legacy`
  read-only at that path, and `data` must be a different volume: the model refuses anything else, so the legacy
  database can be neither written nor mistaken for the new one.

**Retire one:** in one PR remove its registry entry, its `edge_links` entry, its manifest, its pin lines with their
`instance/docs/tenant-versions.md` rows (rule 4; without its registry entry `bump-tenants` no longer bumps it), its runbook and its rows
in `CLAUDE.md` and `README.md`, and
the step 4 test entries; then deploy. Before the core starts, the deploy runs `docker compose -p <directory name> down` (never `-v`; with
`-f <its compose file>` when there is one; without one, from `/`, after checking `/` holds no compose file or `.env`,
which Compose would read) for each directory under `/opt/edge/tenants/`
whose name is not a registered tenant, then removes the directory. The directory's name always names the project,
never the file's own `name:`. Its volumes stay, and so does its SOPS file `instance/secrets/tenants/<name>.sops.yaml` until you
remove it. A leftover directory whose name is not a valid tenant name (lowercase letters, digits and `-`, the registry's
pattern; `OK` and `ok.bak` are not) stops the deploy before anything is stopped or removed, naming it: remove it by hand
(`sudo rm -r /opt/edge/tenants/<name>`, after checking nothing of it runs).

**Roll back a move out of the core** (happybabytracker, pull request #182, merge commit `3d70d4e`; webhooks-mcp, #183,
`fe4e7ca`; commsgun, #185, `4a851eb`).

What holds whatever you do: the data is on the adopted volume (`edge_happybabytracker-data`, `edge_webhooks-data`,
`edge_commsgun-data`) throughout, and neither a move nor a rollback removes or recreates it; a departed tenant is
brought down without `-v`, and the core starts the service on the same volume.

**Fix forward first.** A tenant that fails deploys alone: the core and the other tenants still converge, and the play
names it at the end. A bad image is rolled back by reverting the tenant's last pin bump (its `bump/<tenant>` pull request: the
pin lines in `tenant-versions.yml` and the row in `tenant-versions.md`, so `git revert -m 1 <merge>`), which applies cleanly
while it is the latest bump of that image (checked 2026-12-02: `git revert -m 1 4bafb02`, happybabytracker's bump #184,
applies cleanly on top of the stage 1 clean-up). A secret or setting fault is fixed in SOPS, the registry or the
manifest. Move a service back only when the tenant path itself cannot run it and no forward fix is at hand.

**Moving back** takes hand work. Each move's pull request added one-time settings that removed what the core left
behind: the registry's `retire_paths` (the service's hand-wired env directory, all three) and `retire_networks` (the
core's network for the service: `edge_happybabytracker`, `edge_commsgun`; webhooks-mcp was on the core's default
network, which stays), and for commsgun a stack task removing Authelia's CA under its old name,
`certs/commsgun-smtp-ca.crt`. A later clean-up removed them with the code that read them (the tenant role's tasks, the
model, the schema keys, which the schema now refuses). Find it by content, whatever the merge style:
`git log -S retire_networks --oneline -- schemas/tenant-registry.schema.json` (the newest commit; its title was
"refactor(tenant): drop the migrations' one-time retire settings and the old CA name"). Going back is one deploy; going
out again afterwards is two more, in order:

1. **Back to the core.** On a branch, revert the clean-up as one commit (`git revert <clean-up commit>`; it applied
   cleanly on 2026-12-02), then the move as another (`git revert -m 1 <merge>`: the moves are merge commits). The
   move's revert conflicts for all three, because later work built on each move (tested 2026-12-02; the files are
   listed below and in the tenant's runbook). Resolve each conflict toward the service's pre-move wiring in the core
   (`git show <merge>^1:<path>` shows it) plus today's version of everything else; keep the other tenants' registry
   entries as they are after the clean-up's revert. The branch must pass `ci` before a deploy. Then deploy: the tenant
   leaves the registry, so it is stopped as above before the core's "Start the stack" starts the services again on the
   same volume, and recreates the env directory and (happybabytracker, commsgun) the network. The other tenants'
   restored entries find nothing to remove. The clean-up is reverted here, not later, so that step 2 is a plain revert:
   without it the schema refuses the move's registry entry and the deploy stops at the model. Then the tenant's
   runbook's own manual step, if any (`instance/docs/runbooks/commsgun.md` § 11).
2. **Out again.** Revert step 1's move-revert commit only, so the move returns with its one-time settings (and, for
   commsgun, the CA task) while the code that reads them is still present; check it passes `ci`; deploy. The core drops
   the services but keeps their network (happybabytracker, commsgun), which Compose `up` does not remove; the tenant's
   deploy removes it before the tenant starts, then the env directory once the tenant is healthy, and the stack removes
   commsgun's old CA file. Re-applying the clean-up in this same deploy would leave all three behind; for commsgun it
   fails the move, since the core's `edge_commsgun` holds the subnet its tenant takes (172.16.200.0/28) and the
   tenant's network then overlaps it.
3. **Clean up again**, in a later pull request once step 2's deploy is verified: revert step 1's clean-up-revert commit;
   deploy. Its tasks are then no-ops, as they were the first time.

Files where the move's revert conflicted on 2026-12-02 (after the clean-up's revert, on top of the stage 1 clean-up):
- happybabytracker (#182): `.github/workflows/ci.yml`, `docs/context-constitution.md`, `instance/docs/runbooks/happybabytracker.md`,
  `instance/docs/runbooks/sso.md`, `instance/inventory/group_vars/all/main.yml`, `instance/tenants/registry.yml`,
  `roles/backup/tasks/main.yml`, `roles/backup/templates/edge-backup.sh.j2`, `roles/stack/tasks/main.yml`,
  `roles/stack/templates/Caddyfile.j2`, `roles/stack/templates/compose.yml.j2`, `roles/stack/templates/gatus-config.yaml.j2`,
  `scripts/authelia-config-test.py`, `scripts/edge-backup-test.py`, `scripts/init_secrets.py`,
  `scripts/tenant-manifest-test.py`, `scripts/tenant-snapshot.py`, `scripts/tenant-stack-test.py`.
- webhooks-mcp (#183): `.github/workflows/ci.yml`, `CLAUDE.md`, `docs/context-constitution-findings.md`,
  `docs/context-constitution.md`, `docs/decisions.md`, `docs/runbooks/onboard-service.md`,
  `instance/inventory/group_vars/all/main.yml`, `instance/tenants/registry.yml`, `roles/stack/tasks/main.yml`,
  `roles/stack/templates/compose.yml.j2`, `roles/stack/templates/gatus-config.yaml.j2`, `roles/tailscale/tasks/main.yml`,
  `scripts/authelia-config-test.py`, `scripts/caddy-routing-test.sh`, `scripts/portal-zones-test.py`,
  `scripts/tenant-manifest-test.py`, `scripts/tenant-snapshot.py`, `scripts/tenant-stack-test.py`.
- commsgun (#185): `CLAUDE.md`, `README.md`, `docs/context-constitution-findings.md`, `docs/context-constitution.md`,
  `instance/docs/runbooks/commsgun.md`, `docs/runbooks/onboard-service.md`, `roles/tenant/tasks/preflight.yml` (deleted by the
  revert, changed since: keep it), `scripts/authelia-config-test.py`, `scripts/sso-stack-test.py`,
  `scripts/tenant-manifest-test.py`, `scripts/tenant-snapshot.py`, `scripts/tenant-stack-test.py`. #185 also brought
  the secrets pre-flight and the check of Authelia's SMTP password; keep both as they are today.

## 5. SSO (only if people log in)

The design is `instance/docs/superpowers/specs/2026-11-23-authelia-sso-respec.md`; § 3 there is the contract the app implements
(`AUTH_MODE`, the `OIDC_*` names, users and roles in the app, explicit "Link SSO", a "create if empty" admin CLI).

1. **App side.** It speaks plain OIDC (or, for an MCP server, validates JWTs against JWKS with an audience) and defaults to
   `AUTH_MODE=local`, so its repo runs without Authelia; the homelab sets `oidc`. Third-party software that has no OIDC may
   use Caddy `forward_auth` instead; our own apps never do.
2. **Authelia.** An edge tenant declares its client in the manifest's `oidc`: `client: web` (confidential, client id
   `<tenant>`, a `redirect_path` on one of its routes) or `client: mcp` (public PKCE, both Claude.ai callbacks, client id
   `<tenant>-<name>`, its route as audience, `scopes`, optional `access_token`/`refresh_token` lifespans), and `groups: true`
   on a client that needs the person's groups (the `groups` claim: `sso.md` § 1). A top-level `roles` list makes one lldap
   group `<tenant>-<role>` per role, the app's role assignments; a name another group already has (a tenant `a-b` and
   role `b` of tenant `a`, or a core group) is refused, naming both. The model adds
   the client, the group and authorization policy `<tenant>`, and for a web client the pair `authelia_client_secret_<tenant>`
   (plain and `_pbkdf2`), which **init-secrets** `fill_missing` creates ([Edge tenants](#edge-tenants), step 5). Any other
   app: an `authelia_oidc_clients` entry in `instance/inventory/group_vars/all/main.yml`, `kind: web` (`redirect_uri` and
   `key`, the SOPS key of its pbkdf2 hash) or `kind: mcp` (`audience` and `scopes`; `redirect_uris` for a client that is not
   Claude.ai, whose two callbacks are the default), with its `group`, which goes in
   `sso_groups` (each group but `sso_people` is an authorization policy of that name); a web client's `key` ends in
   `_pbkdf2`, and **init-secrets** `fill_missing` on the branch creates the pair (the plain secret is the key without
   `_pbkdf2`).
3. **Edge.** A `*.public` name. A tenant service sets `needs_sso_issuer: true` (`auth.public.<domain>` at `host-gateway`)
   and its route `strip_sso_cookie: true` (drops `authelia_session` before the app; the `edge_sites` upstreams do it
   already, and a hand-written handle copies their `header_up Cookie` line). Caddy login limits on its local-login POST
   (a tenant route's `rate_limits`; local login is off in steady state: `AUTH_MODE=oidc`), token-path redaction if its
   URL paths carry tokens (the `*.public` and `*.private` logs already drop every query, `Referer` and `Location`), a Gatus
   probe, and its database in the edge backup if it holds identities (a tenant's `backup`).
4. **People.** The deploy creates the group in lldap (step 2's group); add each person to it in lldap's
   UI, and each person links in the app (`sso.md` § 5), with the app in `both` for that window. A tenant with `roles`
   needs no link: add the person to the tenant's group and to a role group (`sso.md` § 1).

# homelab platform (DigitalOcean control node)

Self-hosted [headscale](https://github.com/juanfont/headscale) control plane, embedded DERP/STUN relay, and the only
public entry point into a homelab behind CGNAT. Everything is Ansible, run from GitHub Actions; secrets are SOPS.

**[How this is built](docs/how-this-is-built.md)**: one engineer runs this with AI agents. This repository is the standard
environment every app runs in, and the tenant kit is the harness: the guides and checks agents work within.

| Repository | What it is |
|---|---|
| `homelab-platform` (this one) | The public entry point, and the tenants that run on it |
| [`homelab-proxmox`](../../../homelab-proxmox) | The home side: Proxmox nodes, the DB host, app VMs |
| [`homelab-platform-config`](../../../homelab-platform-config) | The template to start your own instance from |
| [`homelab-tenant-kit`](../../../homelab-tenant-kit) | The harness the tenants are built with: guides and checks for agents, shared libraries, a generator |

```mermaid
flowchart LR
  subgraph internet["internet"]
    joining["devices joining<br/>the tailnet"]
    clients["browsers, Claude.ai,<br/>MCP clients"]
  end

  subgraph callers["tailnet sources"]
    members["member devices<br/>laptop, phone"]
    pushers["home machines<br/>db, pve: heartbeats<br/>staging: webhooks only<br/>agents push Beszel metrics"]
  end

  subgraph edge["edge-01 (tag:edge) — public: 80, 443, 3478/udp"]
    subgraph caddy["Caddy: the only reverse proxy, DNS-01 certificates"]
      hs["hs.‹domain›"]
      pub["*.public.‹domain›<br/>internet services"]
      priv["*.private.‹domain›<br/>tailnet-only services"]
    end
    headscale["headscale<br/>+ DERP / STUN"]
    gatus["Gatus"]
    beszel["Beszel hub<br/>(PocketBase)"]
    ntfy["ntfy"]
    subgraph tenants["tenants: one Compose project each, from tenants/‹name›/manifest.yml"]
      wmcp["webhooks-mcp<br/>MCP :9100, ingest :9101"]
      commsgun["commsgun<br/>API :9200, dashboard :9202"]
      happybaby["happybabytracker<br/>UI :9212, API (unpublished)"]
      more["trackstand, printqueue, …"]
    end
    authelia["Authelia (SSO portal)<br/>:9091"]
    lldap["lldap: people, passwords<br/>UI :17170, LDAP (unpublished)"]
    repo["pgBackRest repo :8432"]
    backupjob["twice-daily age backup"]
  end

  subgraph home["home machines: *.ts.‹domain› (WireGuard, default-deny grants)"]
    app["xstockstrat :3000 / :9000<br/>tag:xstockstrat"]
    staging["xstockstrat-staging :3000 / :9000<br/>tag:xstockstrat-staging"]
    db["db :5432 / :6432 PgBouncer<br/>tag:db"]
    backuphost["backup<br/>tag:backup"]
    pve["pve<br/>tag:pve"]
    llm["llm<br/>Beszel agent, pulled"]
  end

  joining -- "https" --> hs
  joining -. "STUN 3478/udp" .-> headscale
  hs --> headscale

  clients -- "xstockstrat.public<br/>xstockstrat-staging.public<br/>webhooks-mcp.public<br/>auth.public<br/>commsgun.public<br/>happybaby.public<br/>monitor.public" --> pub
  pub -- "/mcp, OAuth" --> wmcp
  pub --> app
  pub --> staging
  pub -- "auth" --> authelia
  pub --> happybaby
  pub -- "dashboard" --> commsgun
  pub -- "SSO login" --> beszel
  authelia -- "LDAP" --> lldap

  members -- "status, ntfy,<br/>comms, webhooks, lldap" --> priv
  pushers -- "status.private<br/>webhooks.private<br/>monitor.private" --> priv
  priv -- "ingest" --> wmcp
  priv --> gatus
  priv -- "agents (push)" --> beszel
  priv --> ntfy
  priv -- "comms (enqueue)" --> commsgun
  priv --> lldap
  gatus -- "alerts" --> ntfy

  app --> db
  staging --> db
  repo <-- "pgBackRest TLS" --> db
  backupjob -- "rsync / rrsync" --> backuphost
  gatus -. "probe :8006" .-> pve
  beszel -. "pull :45876" .-> llm
```

Public exposure is exactly **80/tcp, 443/tcp, 3478/udp** (DO Cloud Firewall). SSH is reachable only over the tailnet
(`tag:deploy` runners and admin devices). The apps are `xstockstrat.public.<domain>` and `xstockstrat-staging.public.<domain>` on 443: the whole UI plus the MCP and OAuth routes,
behind per-IP rate limits, one view for every client (no tailnet bypass); other `/agent` paths, the unauthenticated tool catalog among
them, are 404. Their former names `xstockstrat.<domain>` and `xstockstrat-staging.<domain>` are not served. Every 443 hostname is an entry in `edge_sites` or a tenant's route.
Each zone holds one kind of name: `*.ts.<domain>` is machines only (named by headscale; Caddy serves nothing there), `<service>.private.<domain>` is a tailnet-only service
(status, ntfy, commsgun's enqueue API `comms`, the webhooks ingest, lldap's admin UI, the Beszel agents' `monitor`) and `<service>.public.<domain>` an internet service (the apps, webhooks-mcp, the SSO portal `auth`, the commsgun dashboard, happybabytracker, the Beszel hub `monitor`), both served by the edge's Caddy wherever the service runs. A new portal under either zone needs no DNS or token registration; see [`docs/runbooks/onboard-service.md`](docs/runbooks/onboard-service.md) § 4.

The edge runs a **core** Compose project (headscale, Caddy, Gatus, ntfy, lldap, Authelia, Beszel; `/opt/edge/compose.yml`) and
one project per **tenant**, a service that runs on the edge (webhooks-mcp, commsgun, happybabytracker, trackstand and others; under
`/opt/edge/tenants/<name>/`). A tenant is a manifest plus an `edge_tenants` registry entry, which `scripts/tenant_model.py`
validates and turns into its project and its share of the core's Caddy, Gatus, Authelia, DNS and backup configuration;
a tenant that fails to start leaves the core and the other tenants running.

## Repository map

| Path | What |
|---|---|
| `playbooks/instance-check.yml` | imported first by every playbook: fails unless the inventory in use is the instance's (`PLATFORM_INSTANCE_DIR` set without sourcing `scripts/instance.sh`) |
| `playbooks/provision.yml` | DO droplet, reserved IPv4, Cloud Firewall (API via `uri`) |
| `playbooks/bootstrap-users.yml` | admin + deploy users (as root on a fresh droplet; every tailnet deploy re-applies them) |
| `playbooks/site.yml` | everything on the host: hardening, Docker, stack, tailscale, alerts, backups, pgBackRest repo, deploy key |
| `playbooks/verify-tailnet.yml` | ephemeral `tag:ci` test node: join, list, extra-record DNS, removal when offline |
| `playbooks/backup-now.yml` | run backup + restore drill now (the **backup-drill** workflow) |
| `playbooks/node-admin.yml` | list / approve / tag / force-reauth / remove devices, mint CI key; writes a run summary |
| `playbooks/diag-stun.yml` | read-only STUN evidence from both ends (run by verify) |
| `playbooks/diag-boot.yml` | read-only boot and container diagnosis after a reboot (node-admin → `diagnose-boot`) |
| `roles/beszel_agent/` | the Beszel agent on a machine: pinned binary, systemd unit, push or pull (`docs/runbooks/monitoring.md`) |
| `roles/usage_report/` | the weekly usage email, where the instance sets `usage_report` (`docs/runbooks/monitoring.md` § Usage report) |
| `scripts/` | `check-instance.sh` (validates an instance, the owner's in its own repository's CI, without comparing its values with a literal); offline tests, run on `examples/instance` (`PLATFORM_INSTANCE_DIR=examples/instance`; `policy-test.sh`, `caddy-routing-test.sh`, `authelia-config-test.py`, `sso-sync-test.py`, `sso-stack-test.py`, `tenant-manifest-test.py`, `tenant-stack-test.py`, `check-mode-test.py`, `plan-report-test.py`), `tenant_model.py` (the tenant model), `plan-report.py` (a plan's changed tasks, against `plan-allow.txt`), `stun-probe.py`, `tls-check.py`, `runner-tailnet.sh`, `init_secrets.py`, `sso_sync.py` (lldap ensure and `sub` reconcile, run by the deploy) |
| `instance/tenants/<name>/manifest.yml` | what each tenant is and needs (shape: `schemas/tenant-manifest.schema.json`) |
| `roles/tenant/`, `filter_plugins/tenant.py` | each tenant's Compose project; the filters through which Ansible reads the model |
| `instance/policy/policy.hujson` | headscale grants + `tests` (tests run in CI only; see `docs/decisions.md`) |
| `roles/stack/templates/` | `Caddyfile`, headscale `config.yaml`, ntfy `server.yml`, Gatus `config.yaml`, Authelia `configuration.yml`, `compose.yml` |
| `examples/instance/` | the example instance on `example.com` the platform's tests run on, its secrets encrypted to a committed test key (`examples/instance/README.md`) |
| `instance/` | the owner's instance, every path into it resolved by `scripts/instance.py` (`PLATFORM_INSTANCE_DIR`, default `instance`; shell twin `scripts/instance.sh`, Ansible `playbooks/group_vars/all/instance.yml`) |
| `instance/inventory/group_vars/all/` | `main.yml` (settings), `tenant-versions.yml` (tenant image pins; rationale in `instance/docs/tenant-versions.md`), `generated.yml` (reserved IP) |
| `instance/tenants/registry.yml` | the tenant registry and core links (shape: `schemas/tenant-registry.schema.json`) |
| `versions.yml` | core pins (rationale in `docs/versions.md`); the home side's are in homelab-proxmox's `pins.yml` |
| `instance/secrets/` | SOPS files only (`instance/secrets/README.md`) |
| `.github/workflows/` | `ci`; the reusable `platform-deploy`, `platform-verify`, `platform-backup-drill`, `platform-init-secrets`, `platform-node-admin`, `platform-bump-tenants`, `platform-bump-platform`, `platform-check-instance`, `platform-scan-images`, which hold every step; `release`. The home side's are in homelab-proxmox. A config repository's callers hold only triggers and calls: one each, and in `deploy` a second that runs verify after a `tailnet` deploy (`docs/decisions.md`). |

## Rebuild from scratch

Everything below except steps 1, 4 and the device logins is a button in GitHub Actions; every workflow touching
the VPS waits for approval on the `production` environment, and runs only from `main` unless its caller's `allowed_refs` lists
other refs (`docs/decisions.md`). **deploy** also asks for `confirm`: type the edge host's name as
`instance/inventory/hosts.yml` spells it; anything else stops the run before the approval is asked or a secret is read.

1. **Keys** (once): five ed25519 keys — `sops_admin`, `backup`, `sops_deploy`, `id_ed25519_admin`, `id_ed25519_deploy`.
   Public halves go into `instance/.sops.yaml` (`sops_admin`, `sops_deploy`), `instance/inventory/group_vars/all/main.yml`
   (`admin_ssh_public_keys`, `deploy_ssh_public_key`, `backup_age_recipients`). Private halves: see `instance/secrets/README.md`.
2. **GitHub → Settings → Environments → `production`**: required reviewer (you); secrets
   `DIGITALOCEAN_TOKEN` (custom scopes: droplet, firewall, reserved_ip, ssh_key, tag; read regions/sizes/images),
   `DEPLOY_SSH_KEY`, `SOPS_AGE_SSH_PRIVATE_KEY`.
   **Settings → Secrets and variables → Actions → Repository secrets**: `DIGITALOCEAN_READ_TOKEN`, a second DO token
   with the single custom scope `firewall:read`. The daily **verify** schedule uses it without the `production` gate.
   **Settings → Actions → General → Workflow permissions → "Allow GitHub Actions to create and approve pull requests"**:
   tick it once; the daily **bump-tenants** workflow opens its PRs with the workflow token. Without it the PR step fails with a clear GitHub error.
3. **Actions → deploy → `provision`**. Creates the droplet and reserved IPv4 and commits `generated.yml`.
4. **DNS and tokens** (needs the reserved IP from `generated.yml`):
   - Cloudflare (`example.com`, all **DNS-only / grey cloud**):

     | Name | Type | Value |
     |---|---|---|
     | `hs` | A | reserved IPv4 |
     | `_acme-challenge.hs` | CNAME | `hs.acme.example.com` |
     | `*.public` | A | reserved IPv4 (wildcard zone; every `zone: public` site) |
     | `_acme-challenge.public` | CNAME | `public.acme.example.com` (wildcard `*.public…`) |
     | `_acme-challenge.private` | CNAME | `private.acme.example.com` (wildcard `*.private…`; the zone itself has no public records) |

   - deSEC: create a token that can only write those three TXT RRsets (`hs`, `public`, `private`), only from the droplet's egress addresses
     (see [`docs/runbooks/acme-token.md`](docs/runbooks/acme-token.md)). Store it as environment secret `DESEC_TOKEN`.
   - healthchecks.io: one check, period 5 min, grace 10 min, email to you; ping URL → secret `HC_PING_URL`
     ([`docs/runbooks/alerts.md`](docs/runbooks/alerts.md)).
   - Choose and store (≥ 16 chars, also in your password manager): `ADMIN_CONSOLE_PASSWORD`, `NTFY_ADMIN_PASSWORD`.
5. **Actions → init-secrets**. Generates ntfy publisher credentials and the pgBackRest mTLS PKI, encrypts everything
   into `instance/secrets/platform.sops.yaml`, `home.sops.yaml` and one `tenants/<name>.sops.yaml` per tenant that owns
   secrets, commits them.
6. **Actions → deploy → `bootstrap`**. Opens 22/tcp to the runner's IP only, pins the host key in
   `instance/inventory/known_hosts`, configures everything, mints the `tag:deploy` key, then **closes 22/tcp and proves
   it from the runner** (also on failure). From here on use mode `tailnet`.
7. **Actions → verify**. External scan + HTTPS/routing/rate-limit checks, then the tailnet test node. It leaves nothing
   behind, and a `tailnet` deploy runs it as its second job. **Actions → backup-drill** runs the backup job now: archive,
   push, restore drill.
   Every target comes from the instance (`scripts/verify-external.py`); an offline app fails Gatus, not verify.
8. **Home side**: see homelab-proxmox's [`home-side.md`](../../../homelab-proxmox/blob/main/docs/runbooks/home-side.md).

Rebuilding onto a new droplet: delete the old droplet in DO, run `provision` (re-attaches the same reserved IP, so no
DNS change), delete the `edge-01` line from `known_hosts`, replace the deSEC token (the new droplet has new
egress addresses, see [`docs/runbooks/acme-token.md`](docs/runbooks/acme-token.md)), run `bootstrap`, then
[restore headscale](docs/runbooks/recovery.md) so existing nodes keep working, and restore Authelia and lldap
([`docs/runbooks/recovery.md`](docs/runbooks/recovery.md) § Restore Authelia or lldap), and each tenant's database
(§ Restore a tenant's database), before anyone logs in at
the portal: a login before the restore mints a new `sub`, which the next deploy's reconcile refuses as a mismatch.

## Documentation

Paths under `instance/` are in your own instance's repository, not here.

| Need | Read |
|---|---|
| Add, tag or revoke a device; CI pre-auth keys | [`docs/runbooks/tailnet-devices.md`](docs/runbooks/tailnet-devices.md) |
| Rotate the deSEC ACME token; let it issue for a new public hostname | [`docs/runbooks/acme-token.md`](docs/runbooks/acme-token.md) |
| Restore headscale or an app's database (happybabytracker, Authelia, lldap, commsgun); break glass; stack down after reboot | [`docs/runbooks/recovery.md`](docs/runbooks/recovery.md) |
| Set up alerts (email + phone) | [`docs/runbooks/alerts.md`](docs/runbooks/alerts.md) |
| Backup host, Proxmox, app VM, DB host | homelab-proxmox: [`home-side.md`](../../../homelab-proxmox/blob/main/docs/runbooks/home-side.md) |
| Build or change the DB host (PostgreSQL, TimescaleDB, PgBouncer, pgBackRest) | homelab-proxmox: [`db-host.md`](../../../homelab-proxmox/blob/main/docs/runbooks/db-host.md) |
| Add a workload (tag, grants, shared Postgres, staging route); add, retire or roll back an edge tenant | [`docs/runbooks/onboard-service.md`](docs/runbooks/onboard-service.md) |
| Deploy, configure or operate commsgun (email/SMS hub) | `instance/docs/runbooks/commsgun.md` |
| Deploy, configure or operate happybabytracker (family tracker): admin, parents, rotation, restore | `instance/docs/runbooks/happybabytracker.md` |
| SSO (Authelia, lldap): people, groups, linking app accounts, edge operations (all apps on SSO except xstockstrat prod, deferred) | `instance/docs/runbooks/sso.md` |
| Deploy a Compose app to the homelab | homelab-proxmox: [`deploy-compose-app.md`](../../../homelab-proxmox/blob/main/docs/runbooks/deploy-compose-app.md) |
| A workflow fails to push to `main` (GH013); the commit-back token | [`docs/runbooks/github-push-token.md`](docs/runbooks/github-push-token.md) |
| The daily image scan: a finding, the accepted-findings file, the gate | [`docs/runbooks/image-scan.md`](docs/runbooks/image-scan.md) |
| Grants and tags (test with `scripts/check-instance.sh instance`) | `instance/policy/policy.hujson` |
| Public routes and limits (test with `scripts/caddy-routing-test.sh` on the example; `scripts/check-instance.sh instance` validates the owner's) | [`roles/stack/templates/Caddyfile.j2`](roles/stack/templates/Caddyfile.j2); a tenant's: its `instance/tenants/<name>/manifest.yml` and `instance/tenants/registry.yml` |
| What each secret file holds | `instance/secrets/README.md` |
| Set up, operate or upgrade a Proxmox node | homelab-proxmox: [`proxmox-nodes.md`](../../../homelab-proxmox/blob/main/docs/runbooks/proxmox-nodes.md) |
| Every pinned version and why | [`docs/versions.md`](docs/versions.md) |
| Design decisions and traps already hit | [`docs/decisions.md`](docs/decisions.md) |
| Working rules for AI agents in this repo | [`CLAUDE.md`](CLAUDE.md) |

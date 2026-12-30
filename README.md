# homelab-platform

One small public server, with three open ports, stands in front of a home network that has no public address. It runs six
applications behind a single sign-on, and the private network that joins the machines at home: databases, application servers,
local AI models, and an AI agent kept apart from the rest. All of it is code. The server can be
[rebuilt from an empty cloud account](#rebuild-from-scratch), and each backup of its state is restored before it counts as one.

## What it has to solve

| The problem | The answer |
|---|---|
| Home can't be reached from the internet, and must not be | Machines at home dial out to a WireGuard network whose control plane and relay run here. Inside it nothing may connect until [a rule allows it](examples/instance/policy/policy.hujson), and the rules have tests |
| Six apps share one small server, and none may harm another | An app describes itself in [a manifest](schemas/tenant-manifest.schema.json), and the platform derives its routes, network, sign-in, backups and monitoring. It gets no Linux capabilities and a read-only disk, and if it fails to start, the others keep running |
| People sign in, and so do AI assistants | One identity provider serves both: single sign-on for the dashboards, OAuth for the assistants that call an app's tools |
| The code is public, and the owner's network isn't | Public repositories hold the code and [an example with invented values](examples/instance/README.md), which the tests run on. A private one holds the real values and the encrypted secrets, and pins the exact commit or image of everything it runs |
| A deploy has to be what was reviewed, and has to have worked | Merging deploys nothing. A deploy asks for the server's name, and a change to the virtual machines asks for the hash of the plan that was reviewed. [Checks](.github/workflows/platform-verify.yml) then run from the internet and from a throwaway device on the private network |
| Either side can be lost | The server's state goes home encrypted twice a day, and each copy is [restored into a scratch container](roles/backup/templates/edge-backup-verify.sh.j2) before the run reports success. The databases at home archive to the server, for recovery to a point in time |
| A dozen repositories depend on each other's versions | Every image is pinned by digest and every tool by version or checksum, [with the reason beside it](docs/versions.md). A release asks the next repository for the pull request that moves its pin |
| It has to grow without being redesigned | An app is a manifest, and a Proxmox host, in this house or another, is a site file. [How far it scales](#how-far-it-scales) says where that holds and where it doesn't |
| One machine at home runs an AI agent that people talk to | It reaches the internet and the private network, and nothing else at home. [Three separate layers](../../../homelab-proxmox/blob/main/docs/runbooks/llm-and-agent.md#a-contained-guest) hold that, and every run checks each one |

Behind those answers are some 40 [design decisions](docs/decisions.md#design-decisions), each recorded with its reason, more
than 80 [known traps](docs/decisions.md#known-traps), and more than 1,400 tests for the two sides, the server and the home. The
kit the apps are built with has its own, and can generate and test all 416 combinations of its options.

## How it is built

One engineer designs and runs all of this, and AI agents write most of the code. What surrounds the agents is engineered as
carefully as the system itself:

- **Context engineering: what an agent knows before it starts.** An agent remembers nothing from its last session.
  [`CLAUDE.md`](CLAUDE.md) gives it the rules, and a table that leads from a task to the few documents it needs. The
  [decisions](docs/decisions.md) say why things are the way they are, so a settled question isn't reopened, and a
  [constitution](docs/context-constitution.md) holds the patterns the code follows without stating them.
- **Harness engineering: what holds whatever the agent does.** This repository is the standard environment every app runs in.
  [`homelab-tenant-kit`](../../../homelab-tenant-kit) gives each app's repository the same guides, and the same checks that fail when
  a guide wasn't followed. A mistake that gets through becomes a new check or a written trap.
- **What stays with the owner:** how the system is divided, what an agent may do alone, and what has to be true before a
  change reaches production.

**[How this is built](docs/how-this-is-built.md)** tells the whole story: what the harness bought, what it cost, and two times
it went wrong.

## The repositories

This one is the edge: a self-hosted [headscale](https://github.com/juanfont/headscale) control plane with its DERP/STUN relay,
and the only public entry point into a homelab behind CGNAT. Everything is Ansible, run from GitHub Actions; secrets are SOPS.

| Repository | What it is |
|---|---|
| `homelab-platform` (this one) | The public entry point, and the tenants that run on it |
| [`homelab-proxmox`](../../../homelab-proxmox) | The home side: Proxmox nodes, the DB host, app VMs |
| [`homelab-platform-config`](../../../homelab-platform-config) | The template to start your own instance from |
| [`homelab-tenant-kit`](../../../homelab-tenant-kit) | The harness the tenants are built with: guides and checks for agents, shared libraries, a generator |
| [`homelab-tenant-template`](../../../homelab-tenant-template) | The template to start a new tenant from; it moves to each kit release by itself |
| [`homelab-guest-hermes`](../../../homelab-guest-hermes) | The code of one home machine, which runs an AI agent; it can't deploy anything itself |

## How it fits together

Every request enters through one server, and the name it asks for decides what it can reach:

```mermaid
flowchart LR
  joining["a device joining<br/>the private network"]
  members["laptops, phones and<br/>home machines, joined"]
  people["browsers and<br/>AI assistants"]

  subgraph edge["the public server: only 80, 443 and 3478/udp are open"]
    subgraph caddy["Caddy: the only reverse proxy"]
      hs["hs"]
      priv["*.private<br/>tailnet only"]
      pub["*.public"]
    end
    headscale["headscale<br/>control plane, relay"]
    watch["Gatus, Beszel, ntfy<br/>health, load, alerts"]
    apps["six apps, a manifest each<br/>commsgun, glpbuddy,<br/>happybabytracker,<br/>printqueue, trackstand,<br/>webhooks-mcp"]
    authelia["Authelia<br/>sign-in, OAuth"]
    lldap["lldap<br/>people, passwords"]
  end
  home["xstockstrat, at home<br/>production, staging"]

  joining --> hs --> headscale
  members --> priv
  people --> pub
  priv --> watch
  priv --> apps
  pub --> apps
  pub --> authelia
  pub --> home
  apps --> authelia
  authelia --> lldap
```

The server and the machines at home reach each other over the private network, only where the policy grants it:

```mermaid
flowchart LR
  subgraph edge["the public server"]
    repo["pgBackRest repository<br/>:8432"]
    caddy["Caddy"]
    job["encrypted backup<br/>twice a day"]
    pq["printqueue"]
  end
  subgraph home["Proxmox at home: every tailnet connection needs a grant"]
    db["database server<br/>PostgreSQL, TimescaleDB"]
    app["xstockstrat<br/>production, staging"]
    backup["backup server"]
    print["print server"]
    ai["AI agent, its memory,<br/>local models<br/>contained: the internet<br/>and the tailnet only"]
  end

  repo <-- "WAL, base backups" --> db
  caddy --> app
  app --> db
  job --> backup
  pq --> print
  print ~~~ ai
```

Left out of the drawings: two of the apps also check passwords against lldap, Authelia sends its email through commsgun, Beszel's
dashboard is a `*.public` name and lldap's admin page a `*.private` one, and the machines at home report their health to Gatus and
their load to Beszel.


Public exposure is exactly **80/tcp, 443/tcp, 3478/udp** (DO Cloud Firewall). SSH is reachable only over the tailnet
(`tag:deploy` runners and admin devices). The apps are `xstockstrat.public.<domain>` and `xstockstrat-staging.public.<domain>` on 443: the whole UI plus the MCP and OAuth routes,
behind per-IP rate limits, one view for every client (no tailnet bypass); other `/agent` paths, the unauthenticated tool catalog among
them, are 404. Their former names `xstockstrat.<domain>` and `xstockstrat-staging.<domain>` are not served. Every 443 hostname is an entry in `edge_sites` or a tenant's route.
Each zone holds one kind of name: `*.ts.<domain>` is machines only (named by headscale; Caddy serves nothing there), `<service>.private.<domain>` is a tailnet-only service
(status, ntfy, commsgun's enqueue API `comms`, the webhooks ingest, printqueue, lldap's admin UI, the Beszel agents' `monitor`) and `<service>.public.<domain>` an internet service (the apps, webhooks-mcp, the SSO portal `auth`, the commsgun dashboard, happybabytracker, trackstand, glpbuddy and its MCP server, the Beszel hub `monitor`), both served by the edge's Caddy wherever the service runs. A new portal under either zone needs no DNS or token registration; see [`docs/runbooks/onboard-service.md`](docs/runbooks/onboard-service.md) § 4.

The edge runs a **core** Compose project (headscale, Caddy, Gatus, ntfy, lldap, Authelia, Beszel; `/opt/edge/compose.yml`) and
one project per **tenant**, a service that runs on the edge (webhooks-mcp, commsgun, happybabytracker, trackstand and others; under
`/opt/edge/tenants/<name>/`). A tenant is a manifest plus an `edge_tenants` registry entry, which `scripts/tenant_model.py`
validates and turns into its project and its share of the core's Caddy, Gatus, Authelia, DNS and backup configuration;
a tenant that fails to start leaves the core and the other tenants running.

## How far it scales

The private network is a mesh with one control plane. headscale decides who may join and who may reach whom; the machines then
talk to each other directly, or through the server's relay where their networks don't allow it. Growing means adding to the mesh:

| To add | What it takes | Where it stands |
|---|---|---|
| An app | A manifest and a registry entry, which give it a hostname, sign-in, health checks and backups | Six run today, all on the one server |
| A machine at home | An entry in its site's file and one in the inventory: Terraform creates it, Ansible configures it | In use |
| Another Proxmox host or cluster, in this house or another | [A site file](../../../homelab-proxmox/blob/main/docs/runbooks/proxmox-nodes.md#a-new-node), with tags, keys, secrets and Terraform state of its own, so a site's automation reaches only that site | One site in use. The cluster path is tested in CI and has not run on hardware |

**Planned, not built: more than one public server.** Today there is one. It is the control plane, the only relay and the only way in
from the internet, so its size bounds the public traffic, and losing it means [rebuilding it](#rebuild-from-scratch), not failing over.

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
| `scripts/` | `check-instance.sh` (validates an instance, the owner's in its own repository's CI, without comparing its values with a literal); offline tests, run on `examples/instance` (`PLATFORM_INSTANCE_DIR=examples/instance`; `policy-test.sh`, `caddy-routing-test.sh`, `authelia-config-test.py`, `sso-sync-test.py`, `sso-stack-test.py`, `tenant-manifest-test.py`, `tenant-stack-test.py`, `check-mode-test.py`, `plan-report-test.py`), `tenant_model.py` (the tenant model), `plan-report.py` (a plan's changed tasks, against `plan-allow.txt`), `image_scan.py` (which images the daily scan reads), `stun-probe.py`, `tls-check.py`, `runner-tailnet.sh`, `init_secrets.py`, `sso_sync.py` (lldap ensure and `sub` reconcile, run by the deploy) |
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

Everything below except steps 1, 4 and the device logins is a button in GitHub Actions. Every workflow touching
the VPS runs in the `production` environment, and only from `main` unless its caller's `allowed_refs` lists
other refs (`docs/decisions.md`). **deploy** also asks for `confirm`: type the edge host's name as
`instance/inventory/hosts.yml` spells it; anything else stops the run before a secret is read.

Your instance is a private repository, and there GitHub [doesn't enforce a required reviewer](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)
on the Free, Pro and Team plans, nor a ruleset on Free. The typed name and the check of the branch hold on every plan.

1. **Keys** (once): five ed25519 keys — `sops_admin`, `backup`, `sops_deploy`, `id_ed25519_admin`, `id_ed25519_deploy`.
   Public halves go into `instance/.sops.yaml` (`sops_admin`, `sops_deploy`), `instance/inventory/group_vars/all/main.yml`
   (`admin_ssh_public_keys`, `deploy_ssh_public_key`, `backup_age_recipients`). Private halves: see `instance/secrets/README.md`.
2. **GitHub → Settings → Environments → `production`**: required reviewer (you), where your plan enforces it; secrets
   `DIGITALOCEAN_TOKEN` (custom scopes: droplet, firewall, reserved_ip, ssh_key, tag; read regions/sizes/images),
   `DEPLOY_SSH_KEY`, `SOPS_AGE_SSH_PRIVATE_KEY`, and `PUSH_TOKEN`, with which **deploy**, **init-secrets** and **node-admin**
   commit to `main` (they stop at the start without it: [`docs/runbooks/github-push-token.md`](docs/runbooks/github-push-token.md)).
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
| Deploy, configure or operate a tenant: its accounts, secret rotation, restore | `instance/docs/runbooks/<name>.md` |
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

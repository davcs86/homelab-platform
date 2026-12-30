<!-- context-forge:behavioral-contract:start -->
## How to Act

Read this first — it governs *how* you work here; everything below is the *what* you work with.
These four behaviors are the operating defaults; the rest of this file (and the constitution) is
context you load per task.

1. **Don't assume — ask, and surface tradeoffs.** Before acting, always list every assumption you
   are making on your own — scope, interpretation, defaults, a choice between options — each with
   its basis, or say "none". On ambiguity, a missing detail, or a design fork, stop and raise it.
   *Red flag:* "it's obvious" / "too small to ask" — that *is* the assumption; list it.
   *(Enforced by `## Rules` 1 and the cross-repo seams **EDGE-02/EDGE-10/EDGE-11**.)*
2. **Write the minimum that solves the stated problem.** Nothing speculative — no abstraction,
   option, or "while I'm here" scaffolding. *Red flag:* "might need it later", "for flexibility".
   *(Enforced by **EDGE-03/EDGE-04**: one restart shape, `env_file` over new handlers.)*
3. **Touch only what the task requires.** Surgical, auditable diffs; clean up only orphans *you*
   introduced. *Red flag:* "cleaner if I also…" — propose it, don't do it.
   *(Enforced by **EDGE-01**: reformatting a pin line silently breaks CI and the bump guard.)*
4. **Define success up front, then loop until verified.** State the pass condition before you
   start; claim done only with the check's output from this session in hand.
   *Red flag:* "should work", "looks right", "probably passes".
   *(Enforced by `## Rules` 6 — `ci`, `deploy`, `verify` output — and **EDGE-07**'s four-place wiring.)*

No exceptions for small or obvious tasks — honoring the letter while dodging the intent is a violation.

> Litmus test for any future line in this file: *does it shape how the agent thinks (a behavior), or
> restate a fact the agent can read from the code?* If it's a fact already in the repo, leave it out.
<!-- context-forge:behavioral-contract:end -->
# homelab edge — CLAUDE.md

Ansible (run from GitHub Actions) for one DigitalOcean droplet: headscale + embedded DERP/STUN, Caddy as the only
public entry point, Gatus, ntfy, twice-daily age backups, a pgBackRest repo. Human overview: `README.md`.

## Rules

1. **Never assume a value the owner has not stated** — provider setting, hostname, version, schedule, home-side
   detail. Ask first. Open `TODO(provide)` / `TODO(verify)` markers are the known gaps; resolve them with the owner,
   never by guessing.
2. **Public surface is exactly 80/tcp, 443/tcp, 3478/udp.** Never open SSH publicly outside `deploy → bootstrap`,
   which closes it again and proves it; anything else reaches the host over the tailnet.
3. **No secret in the repo, a log, or a commit message.** Secrets enter only through SOPS (`instance/secrets/`) or GitHub
   secrets; any task that handles one sets `no_log: true`.
4. **Pin everything** (image by digest, binary by checksum, package by version) in its pin file, and record why in
   the same change: core pins in `versions.yml` (rows in `docs/versions.md`), the home side's in
   `<github-owner>/homelab-proxmox` `playbooks/group_vars/all/pins.yml`, tenant images in the instance's
   `instance/inventory/group_vars/all/tenant-versions.yml` (rows in `instance/docs/tenant-versions.md`).
5. **Ansible, plus Terraform for Proxmox guests only.** Terraform creates and destroys the Proxmox LXCs and VMs (stage 6);
   Ansible configures every host, guests included, and drives the DO API through `uri`. No third IaC tool.
6. **Success is shown, not claimed.** State the check before changing anything, run it (`ci`, `deploy`, `verify`,
   or the playbook), and report its output. A green lint is not a working edge.
7. **Comments state constraints only, ≤ 2 lines.** How something works or why it got that way goes in the PR
   description or `docs/decisions.md`.
8. **One kind of name per zone.** `*.ts` holds machines only (named by headscale); `*.private` holds tailnet-only
   services and `*.public` internet services, wherever they run (edge or home): the edge's Caddy serves the name and
   proxies to the service. Never add a service under `*.ts` or a machine under `*.private` / `*.public`;
   `scripts/portal-zones-test.py`'s zone rules fail CI on either (on the owner's instance through `scripts/check-instance.sh`).

## Context Guide

Read only the row that matches the task.

| Task | Read |
|---|---|
| Rebuild, first-time setup, GitHub secrets | `README.md` § Rebuild from scratch |
| Add / approve / tag / revoke a device; CI pre-auth keys | `docs/runbooks/tailnet-devices.md` |
| Rotate the deSEC ACME token; let it issue for a new public hostname | `docs/runbooks/acme-token.md` |
| Restore headscale; edge unreachable (break glass); stack down after reboot | `docs/runbooks/recovery.md` |
| Alert setup (healthchecks.io email, ntfy on the phone) | `docs/runbooks/alerts.md` |
| Beszel hub and agents: add a system, owner login, rotate a token or the superuser password, a rebuilt machine, the weekly usage email | `docs/runbooks/monitoring.md`, `docs/decisions.md` (Design decisions: "Beszel logs in only by a pre-linked OIDC subject") |
| Backup host, Proxmox heartbeat, app VM | `<github-owner>/homelab-proxmox`: `docs/runbooks/home-side.md` |
| Build or change the DB host (PostgreSQL, TimescaleDB, PgBouncer, pgBackRest) | `<github-owner>/homelab-proxmox`: `docs/runbooks/db-host.md`, `playbooks/db.yml` |
| Add a workload (tag, grants, shared Postgres, staging route) | `docs/runbooks/onboard-service.md` |
| Add, change, retire or roll back an edge tenant (manifest, registry entry, the model and its tests) | `docs/runbooks/onboard-service.md` § Edge tenants, then `scripts/tenant_model.py` and `schemas/`; validate the instance with `scripts/check-instance.sh instance`; the platform's tests (`scripts/tenant-manifest-test.py`, `scripts/tenant-stack-test.py`) run on `examples/instance` |
| Run the platform's tests; the example instance and its test key; validate an instance | `examples/instance/README.md`, `examples/instance/secrets/TEST-KEY.md`, `scripts/check-instance.sh`; every suite needs `PLATFORM_INSTANCE_DIR=examples/instance`; the home-bound tests run in `<github-owner>/homelab-proxmox`'s CI, on its `examples/instance-home` |
| Release the platform (tag a version the config repos pin) | the platform's `release` workflow only, never a hand-pushed `v*` tag: `docs/decisions.md` § Known traps |
| Bumping or adding a pin, including the tenant image digest bumps the `bump-tenants` workflow opens | `docs/versions.md`; a tenant image's rationale: `instance/docs/tenant-versions.md` |
| Changing a webhooks-mcp port, body cap, `X-Forwarded-For` handling or hostname (cross-repo contracts C1–C9) | `<github-owner>/webhooks-mcp` `docs/contracts.md`, then `instance/tenants/webhooks-mcp/manifest.yml` and its registry entry, then `docs/decisions.md` § Known traps |
| Deploy, configure or operate commsgun (email/SMS hub) | `instance/docs/runbooks/commsgun.md`, `instance/tenants/commsgun/manifest.yml` and its registry entry |
| Deploy, configure or operate happybabytracker (family tracker): admin and parents, secret rotation, restore | `instance/docs/runbooks/happybabytracker.md`, `instance/tenants/happybabytracker/manifest.yml` and its registry entry |
| Deploy, configure or operate trackstand (bicycle ride tracker): riders and roles, share links, the map's privacy cost, rate limits, image updates and rollback, restore | `instance/docs/runbooks/trackstand.md`, `instance/tenants/trackstand/manifest.yml` and its registry entry |
| The weekly usage report: its scheduled task, answering a proposal, when no report comes | `instance/docs/runbooks/usage-report.md`; the email it reads: `docs/runbooks/monitoring.md` § Usage report |
| The daily image scan: reading it, answering a finding (bump or accept), its gate, adding a caller | `docs/runbooks/image-scan.md`, `scripts/image_scan.py`, `scripts/image-scan.sh`; accepted findings: `instance/.trivyignore.yaml` |
| SSO (Authelia, lldap): people, groups, linking app accounts, recovery; the full design | `instance/docs/runbooks/sso.md`, `docs/decisions.md` § SSO, `instance/docs/superpowers/specs/2026-11-23-authelia-sso-respec.md` |
| Why the design is the way it is; traps already hit (ACME, STUN, DNS, Ansible) | `docs/decisions.md` |
| Patterns between the traps an edit can silently break (pin-line quoting, XFF trust, restart/handler shape, `*.private` four-place wiring, secret-read shapes, apt pin recipe, owner-app seams, the manifest as data) — `EDGE-*` — plus the defects/doc-drift log | `docs/context-constitution.md`, `docs/context-constitution-findings.md` |
| Changing grants / tags | `instance/policy/policy.hujson`; test with `scripts/check-instance.sh instance` (runs its `tests` block through `scripts/policy-test.sh`) |
| Deploy a Compose app (xstockstrat or other) to the homelab; build or change an app VM | `<github-owner>/homelab-proxmox`: `docs/runbooks/deploy-compose-app.md`, `templates/app-deploy/`, `playbooks/app.yml` |
| Set up, operate or upgrade a Proxmox node | `<github-owner>/homelab-proxmox`: `docs/runbooks/proxmox-nodes.md` |
| Changing public routes or limits | `roles/stack/templates/Caddyfile.j2`; a tenant's routes and limits: `instance/tenants/<name>/manifest.yml` and `instance/tenants/registry.yml`; test with `scripts/caddy-routing-test.sh` (on the example) and `scripts/check-instance.sh instance` (renders and validates the owner's Caddyfile) |
| What each secret file holds | `instance/secrets/README.md` |
| A workflow fails to push to `main` (GH013); the commit-back token and ruleset bypass | `docs/runbooks/github-push-token.md` |

## Commands

- `scripts/lint.sh` runs every linter of CI's `lint` job, and is that job's only step: run it before pushing. It needs
  `requirements-dev.txt` and the collections installed (`scripts/install-collections.sh`), `shellcheck` on `PATH`, and the network.

## Teardown

If a change alters behaviour a doc above describes, update that doc in the same PR, and re-read every doc you
touched against the code before pushing. A new hard-won trap gets one entry in `docs/decisions.md`.
What an operator must do when taking the release (fill a new secret key, run a step by hand) goes under a
`## Operator actions` heading in the PR body: the release notes and the instance's bump PR repeat it.

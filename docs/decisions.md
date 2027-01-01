# Decisions and known traps

Durable reasoning that the code cannot show. One entry per item; add one when a fix took more than one attempt.

## Design decisions

- **Policy tests run in CI only.** headscale re-runs a policy's `tests` on every reload and would reject updates
  while tagged nodes are missing (fresh tailnet, rebuilt node). Mechanism: `roles/stack/tasks/main.yml` ("Render policy
  without its tests block"), `scripts/policy-test.sh`.
- **The edge reaches its own control plane on 127.0.0.1** (`/etc/hosts`), so nothing depends on hairpinning through
  the reserved IP. Direct WireGuard to the edge uses hole punching (no inbound UDP besides 3478); DERP is the fallback.
- **Caddy uses host networking** so rate limits and the tailnet split see real client IPs. Upstreams resolve via
  MagicDNS (`100.100.100.100`); the edge itself runs with `--accept-dns=false`.
- **Login hardening is upstream's gap.** xstockstrat login has no lockout or MFA; the Caddy limits (5/min, 30/h per
  IP, one counter over `POST /api/auth/login` and the Link SSO confirmation `POST /accounts/api/sso/confirm`) are the
  only brute-force control until the app adds them.
- **Access logs** of the `*.public` and `*.private` sites drop every query, `Referer` and `Location` (Known traps); `hs`'s
  drops the OAuth `code`, `state`, `txn`, `agent_cb` and `code_verifier` values. Caddy redacts credential headers.
- **Monitoring is Gatus**: public probes reach the edge's Caddy on 127.0.0.1 (`extra_hosts`; Known traps), and the `verify`
  workflow tests the same names from the internet every day; home probes go through MagicDNS; four dead-man heartbeats (Proxmox every 60 s, DB host every 5 min, the twice-daily edge backup + drill, pgBackRest backup) alert when silent.
  healthchecks.io is the dead-man for the edge itself, independent of ntfy and the tailnet.
- **Beszel logs in only by a pre-linked OIDC subject** (2026-12-21; spec `docs/superpowers/specs/2026-12-21-beszel-monitoring-design.md` in the
  owner's repository). The hub (core service `beszel`, `monitor.public`) has one user, the owner, and `edge-beszel-setup`
  (`scripts/beszel_setup.py`) keeps exactly one `_externalAuths` record: the owner's Authelia `sub`, read by
  `sso_sync.py sub`. No email is ever matched: the owner's address is `<beszel_owner>@monitor.invalid`, which no IdP
  asserts. `USER_CREATION` is never set (Beszel would reset the users collection's `createRule`, so any unlinked login
  would get an account) and `/api/beszel/create-user` is 404 at Caddy. The provider's `userInfoURL` is mandatory: without it
  PocketBase reads the `id_token` unverified. With no `sub` yet (the owner never signed in to an SSO app) the deploy links
  nothing and says so; it still succeeds.
  - **The superuser is the `USER_EMAIL` account**; there is no separate superuser secret. `USER_PASSWORD` applies only at
    the hub's first start; rotating it is `superuser upsert` (`docs/runbooks/monitoring.md`). PocketBase's admin UI and API
    stay off the public name: it resolves a collection by name or by id, so Caddy hides `_superusers` and its fixed id
    `pbc_3142635823` (`scripts/beszel-oidc-test.py` pins the id on the pinned image).
  - **PocketBase `trustedProxy` is `X-Forwarded-For`, rightmost entry**, so its auth rate limits are per client behind Caddy
    instead of one bucket for `127.0.0.1`. Caddy overwrites the header (EDGE-02), so a client cannot choose its entry.
  - **A push agent's fingerprint is pinned from SOPS** (`beszel_fingerprint_<name>`, written to its `DATA_DIR`), so a rebuilt
    machine needs no reset on the hub. The cost: it is no hardware binding; whoever holds a system's token and fingerprint
    can send false metrics for that system. Pull systems hold neither (the hub dials them with its key).
  - **The hub deletes every system `config.yml` does not list, with its history.** A headscale read failure therefore leaves
    `config.yml` as it is (headscale is read after the stack starts, so a first deploy writes it); a push system whose token
    no loaded SOPS file holds is listed without `token:`, with a message naming it: the hub keeps an existing system's
    token and history, and a new one stays pending with a random token (`SyncSystems`, verified on the pinned hub). Hub
    history is not backed up.
- **The edge keeps its own week of usage samples for the weekly email.** Beszel keeps 1-minute rows for one hour, and its
  longer rows hold no container peak, so a week's container p99 and max cannot be read back from the hub. `roles/usage_report`
  copies the 1-minute rows into SQLite every 30 minutes (eight days kept, not backed up).
- **Daily verify runs unattended.** Its external job has no `production` gate; its only secret is the
  `firewall:read` repo secret `DIGITALOCEAN_READ_TOKEN`. The tailnet job stays gated and manual-only.
- **The tenant bump PRs (webhooks-mcp, commsgun, happybabytracker) are opened with the workflow token, not `PUSH_TOKEN`.** `PUSH_TOKEN` stays production-gated and
  Contents-only, so the daily schedule could not run unattended with it. PRs opened by `GITHUB_TOKEN` do not start `pull_request`
  workflows, so `bump-tenants` dispatches `ci` on each tenant's branch instead. Merging still deploys nothing. The repo setting that allows this also lets a workflow with
  `pull-requests: write` approve PRs, and the dispatched `ci` run tests the branch head, not the merge with `main`.
  The webhooks-mcp, commsgun and happybabytracker pins sit on adjacent lines, so merging one bump PR leaves the others unmergeable; the next run rebuilds
  them (mechanism: `scripts/bump-tenant.sh`).
- **TODO(verify): MCP source-range allowlist**, once Anthropic publishes stable connector egress ranges. Sketch for
  the `xstockstrat` site in the Caddyfile:
  ```
  @not_anthropic {
      path /agent /agent/ /agent/oauth/token /agent/oauth/register
      not remote_ip <ranges>
  }
  respond @not_anthropic 403
  ```
- **SSO is Authelia, not a custom identity provider (decided 2026-11-15, re-specced 2026-11-23; program closed 2026-12-01, xstockstrat prod deferred).** Admin reference:
  `instance/docs/runbooks/sso.md`; full design, findings and open items: `instance/docs/superpowers/specs/2026-11-23-authelia-sso-respec.md`.
  - Why not custom: xstockstrat's own OAuth server (agent facade + identity) covers MCP OAuth only (no ID tokens, JWKS, key rotation
    or logout), and its MFA and lockout never got built (see "Login hardening is upstream's gap"). Why not Authentik, Keycloak or
    Zitadel: each needs 0.5–1.5 GB or its own Postgres on a 2 GB droplet. Pocket ID has no `forward_auth`. Authelia is one Go
    binary with OIDC, `forward_auth`, WebAuthn/TOTP and brute-force regulation, storing its state in SQLite (a handful of users).
  - Scope, homelab only: xstockstrat and xstockstrat-staging (web + MCP), webhooks-mcp, the commsgun dashboard and happybabytracker
    (both made public). DigitalOcean deployments stay on local auth. headscale never uses SSO, so Authelia can be down or lost
    without touching the tailnet or break-glass.
  - `auth.public.<domain>` (Rule 8), under the existing `*.public` wildcard. No second name: v4.39 derives the issuer and discovery
    URLs from the request host, so a second name is a second issuer. VMs reach it over the home WAN; edge containers through
    `host-gateway` to Caddy (the edge never hairpins through its reserved IP). The issuer hostname is permanent: it is every
    identity link's issuer and the passkeys' RP ID.
  - Every app is a provider-neutral OIDC client with `AUTH_MODE` `local` (default) | `oidc` | `both` (webhooks-mcp: `static` |
    `static+oauth` | `oauth`), so the OSS repos run without an identity provider. The homelab runs `oidc`; `both` is switched on
    only to link accounts or for break-glass. Local logins, when on, are public behind Caddy's login limits: public names have
    no split-horizon, so a tailnet client arrives from its WAN IP and a tailnet-only rule would lock everyone out. No
    `forward_auth` for our own apps; allowed only for third-party software without OIDC. Immediate MCP revocation through Authelia's bearer check was
    rejected after spike S27 (it accepts only opaque tokens): webhooks-mcp tokens live 5 min instead (SSO spec § 4.11).
  - Apps own users and roles; Authelia proves identity and gates which app a person opens (one group per app, `default_policy:
    deny`, `two_factor`). Linking is explicit ("Link SSO" from a signed-in local account, or an invite redeemed by SSO), keyed on
    `(issuer, subject)`; unlinked logins and MCP tokens are refused; no email matching, no group-to-role mapping, no just-in-time
    provisioning (no app implements it; amended 2026-11-24). The exception, by design, is a tenant whose manifest lists `roles`
    (the tenant kit): lldap groups `<tenant>-<role>` are its role assignments, its app creates the account at the first login
    of a person holding one, and its clients may ask for the `groups` claim (owner, tenant kit spec § 6.6 and § 10, 2026-12-02);
    the tenant's own group still gates the portal. webhooks-mcp has no accounts: it authorizes by issuer,
    audience and the `webhooks-mcp` scope, which only that group's client gets (no Claude Code or client-credentials
    clients: the access logs show none in use, 2026-11-27). xstockstrat keeps a local password for every user (no SSO-only accounts), which keeps
    DigitalOcean supported. Env-seeded admins become a "create if empty" CLI bootstrap plus a one-time import.
  - Rate limits are path-scoped, not exempted by address (the home WAN IP is dynamic). Regulation `modes: [user]`, 5 min ban.
  - lldap owns people and passwords (owner, 2026-11-23): rootless image, LDAP on the compose network only, admin UI tailnet-only
    at `lldap.private.<domain>`, where admins add, change and offboard people; SOPS holds no people. Being the passwords' only
    writer is what makes self-service reset possible (Authelia's file backend would rewrite a file rendered from SOPS). The
    cost, accepted: no git audit trail for people, and no rebuild of people without a backup. The repo declares only the group
    names Authelia's rules use, the role groups manifests list, and an `sso-sub` attribute; a deploy ensures they exist
    and never touches people or memberships, except Authelia's bind account, which it creates and owns (owner, 2026-11-27), and the LDAP tenants' read-only accounts (Task 9). Login requires lldap
    group `sso_people`, and offboarding removes it, since lldap cannot disable a user; the filter also keeps lldap's `admin`
    and Authelia's bind account off the portal. lldap's `key_seed` never rotates.
  - Reset links last 1 h, to absorb Resend's rate limiting. Emails come from `auth@<domain>` (commsgun app `authelia`, 5 a
    minute and 30 a day) through an SMTP listener inside commsgun-api: STARTTLS with an edge-local CA (Authelia does not
    support plaintext SMTP), on a network shared only with Authelia, so neither reaches the other's remaining ports.
    `require_second_factor` makes another device need an existing one; recovery after losing every device is an
    admin-present re-enrolment.
  - Each person's `sub` lives in two places that restore each other: Authelia's storage and the `sso-sub` attribute on their
    lldap user. Before Authelia serves, a deploy copies a first-login `sub` into lldap, re-applies lldap's after an Authelia
    database loss, and fails on a mismatch, so once copied, losing either database never breaks links; usernames are never reused.
  - Sessions are in memory (no Redis): an Authelia restart signs everyone out of the portal; app sessions and OIDC refresh tokens
    (30 days for MCP clients, rotating) survive. Client-secret hashes are generated once in SOPS so the rendered config is
    stable. Config reaches it through a mounted directory with an unconditional hash-compare restart task, never a handler
    (option A, SSO spec § 4.8; Known traps, "SSO P1").
  - Authelia's, lldap's and commsgun's databases are in the twice-daily edge backup; the storage encryption key is in SOPS. A
    deploy runs the backup before an Authelia or lldap digest change, because both migrate their storage on start.
- **Tenants sign in through the directory over verified LDAPS** (Task 9, 2026-12-02; owner decisions). A manifest's
  `ldap: true` gives the tenant's service `api` the tenant kit's five values (`LDAP_URL=ldaps://lldap:6360`,
  `LDAP_BASE_DN`, `LDAP_BIND_DN` of `svc-<tenant>`, `LDAP_BIND_PASSWORD`, `LDAP_CA_FILE`) and a network to lldap, an
  `edge_links` entry with `core_service: lldap` that only lldap and that `api` join. Verified LDAPS for tenants; Authelia
  stays on plain LDAP on its own network. The account is in `lldap_strict_readonly` only and can read every person and
  group (accepted); sessions of a person removed from the directory last until their next sign-in attempt (accepted).
  A user is the deploy's account only when it has the derived name and is in `lldap_strict_readonly` and no other
  group: lldap lets any user change their own email, so an email cannot mark ownership (a person could have made the
  deploy delete them, or block it); the email `svc-<tenant>@ldap.invalid` is set on every run, never trusted. Any other
  holder of the name (a person, a leftover in no group) is refused, never adopted, and never deleted; a marker email
  held by someone else is a refusal naming them, unless the holder is itself an own account (a `svc-` name in
  `lldap_strict_readonly` alone): its own email is put back first, and if no tenant asks for it, it is then deleted in
  the same run. An account no tenant asks for is otherwise deleted only when it still holds its marker email, so an
  administrator's own read-only `svc-` account (lldap's service-account pattern) is never deleted; names starting with
  `svc-` are the deploy's, and a hand-made one with exactly a tenant's derived name in `lldap_strict_readonly` alone is
  taken over. LDAPS is on only while a
  tenant asks, so an edge without one renders what it did before. The certificate is a `tls_set` of its own (a
  dedicated CA: no other CA's certificate is trusted for the directory), for the name `lldap`, the Compose service name
  Docker resolves on every network lldap joins.
  - **ACCEPTED by the owner (2026-12-02): an LDAP tenant's link also reaches lldap's ports 3890 and 17170; no
    filtering.** lldap binds LDAP and LDAPS to one address and Docker networks have no per-port rule, so keeping them off
    would need host packet filtering or a TLS-passthrough proxy (a new image). What was accepted, as verified on the
    pinned image: with its bind password the account can change its own email, display name and password (on 17170, and
    its password also by an LDAP password change over 6360 or 3890); it cannot change another user, add or remove any
    group membership (its own included), create or delete a user (itself included), or change attributes over LDAP. Its
    reads over 17170 equal its LDAP reads (every person and group, no password); with other people's passwords it can sign
    in as them on any of the three ports, LDAPS included; plain 3890 carries cleartext only between lldap and that one
    API. Every deploy puts the account's email and password back. So a compromised tenant can break its own directory
    sign-in until the next deploy, and hold an email address meanwhile (lldap keeps emails unique); taking another
    tenant's marker email does not stop a deploy, even after its own tenant is removed (that holder's email is put back
    first, and an account no tenant asks for is then deleted). After its tenant is removed, an account whose email
    it changed is left, not deleted, still able to read the directory with the password it knew, until the owner deletes
    it (it is listed in the ensure summary). The owner recovers by deploying, and rotates `lldap_bind_password_<tenant>`
    if the API is suspect. `sso-stack-test.py` pins the reachability and the self-service rights.
    Runbook: `instance/docs/runbooks/sso.md` § 9.10.
- **A tenant that leaves the registry is stopped and its directory removed; its volumes are kept** (2026-12-02). Before
  the core starts, a deploy brings down every project under `/opt/edge/tenants/` whose directory name is not a registered
  tenant (`docker compose -p <directory name> down`, never `-v`), then removes the directory, whose
  env files hold secrets. Without it a reverted migration fails: the departed project still holds its loopback ports when
  the core starts the same service. Data stays in the volume, which the next owner adopts. Mechanism:
  `roles/tenant/tasks/retire.yml`, called from `playbooks/site.yml`'s pre_tasks.
- **Each edge service is a tenant with its own Compose project; a network it shares with the core belongs to the core**
  (2026-12-02, stage 1). A tenant is one manifest plus one registry entry, and `docker compose up` for it touches only its
  project, so a tenant that cannot start leaves the core and the other tenants converging: its failure is recorded, the
  later roles (monitoring, backup) still run, and the play fails at its end. Rejected: one project rendered from the core
  plus every manifest (one bad tenant fails `up` for the whole edge) and a compose file shipped by the tenant (arbitrary
  Compose is far harder to validate than a narrow manifest, and routes, probes, secrets and OIDC still need one). Caddy,
  Gatus, Authelia, the split-horizon names and the backup stay single files the core renders from the model. A link
  (`edge_links`) is a network in the core project, named `edge_<link>`, which the tenant declares `external`: the core
  starts first and never waits for a tenant, and `edge_authelia-smtp` kept the Docker name it had, so commsgun's move did
  not recreate it. Service names are `<tenant>-<service key>`, so env files and the app contracts (EDGE-11) kept their
  names, and existing volumes were adopted by name, so no data moved and the backup paths held. Spec:
  `instance/docs/superpowers/specs/2026-11-30-tenant-manifest-design.md`; mechanism: `scripts/tenant_model.py`, `roles/tenant/`.
- **The owner's files live in one instance directory, resolved in one place** (stage 3, task 1): `PLATFORM_INSTANCE_DIR`,
  default `instance`, read by `scripts/instance.py`, its shell twin `scripts/instance.sh` (which also exports
  `ANSIBLE_INVENTORY`; `.github/actions/instance` passes both to later steps, and the setup action repeats its lines,
  because a local action nested in another resolves in the calling repository) and `playbooks/group_vars/all/instance.yml`.
  `scripts/instance-paths-test.py` holds the three equal and fails on a path into the instance spelled anywhere else.
  The core pins reach the plays through `playbooks/group_vars/all/versions.yml`, a link to the root `versions.yml`:
  playbook `group_vars/all` ranks below the inventory's `group_vars/apps`, so the app VMs' `docker_packages` override
  still wins, which play `vars_files` would not. Two consequences: an instance overrides a core pin only from a child
  group's or a host's vars (its `group_vars/all` ranks below the playbooks'), and ad-hoc `ansible` or
  `ansible-inventory` see the core pins only with `--playbook-dir playbooks`. The registry left `group_vars`;
  `site.yml` and `diag-boot.yml` load it with an `include_vars` pre-task (a play `vars_files` templated with a group
  variable warns on every run), and the model resolves the registry's `manifest` paths against the instance directory,
  so the registry and manifests moved unchanged. Every playbook imports `instance-check.yml` first, which fails unless
  the inventory in use is the instance's (`PLATFORM_INSTANCE_DIR` set without sourcing `scripts/instance.sh`); it targets
  `all:localhost` with a `run_once` assert delegated to localhost (no host's connection settings are evaluated) and the
  tag `always`, so `--limit` and `--tags` still run it, and `any_errors_fatal` stops the whole run. What skips it:
  `--skip-tags always`, a `--start-at-task` past it, and answering no to it under `--step`.
  Spec: `instance/docs/superpowers/specs/2026-12-02-bump-matrix-and-config-boundary-design.md` § 5.
- **The workflows are reusable; an instance's repository holds callers only** (stage 4, task 1). `platform-deploy`,
  `platform-verify`, `platform-backup-drill`, `platform-init-secrets`, `platform-node-admin`, `platform-bump-tenants` and `platform-check-instance` hold every step and
  take `workflow_call` only; the workflows of the old names are callers: triggers, the dispatch form, `concurrency`,
  `run-name`, `permissions` and one `uses:` per job (`scripts/callers-test.py`); only `deploy` has two such jobs (below). Each called job checks out two trees, the
  caller's at the workspace root and the platform at `platform/` at the commit of the workflow file itself (`job.workflow_repository`,
  `job.workflow_sha`), starts every run step in `platform/`, and reads the instance through `PLATFORM_INSTANCE_DIR=../<instance_path>`; composite actions are loaded as
  `./platform/.github/actions/…`, because a local `uses:` resolves from the workspace root, which is the caller's tree.
  State is committed with `git -C "$PLATFORM_INSTANCE_DIR"`, and a last step fails the run if anything was written into the
  platform's tree. There is no `platform_ref` input: a ref that a dispatcher or caller can choose is what CodeQL's cache-poisoning queries flag
  when it feeds a checkout whose code is then run. The platform is checked out at the commit the caller's `uses:` names, read
  from the `job` context (an empty value makes the checkout fail, never fall back to a branch), and `scripts/check-instance.sh`
  fails an instance whose callers name more than one commit, a branch or a tag, or still pass `platform_ref`. `scripts/workflow-equivalence-test.py` holds each called job equal to the old job at `2a34c39` plus a
  list of differences, each with its reason; it reads the old files from git, so CI's `lint` job fetches full history,
  and in a clone without that commit it fails naming it. Decided with it:
  - **The state token is the `production` environment secret `PUSH_TOKEN`, read by a fixed name.** The caller passes
    `state_token_required: true` and `secrets: inherit`; with it false the workflow token pushes. A required token that is
    empty fails in a pre-flight step, before anything changes. Not chosen: a lookup by a name held in an input
    (`secrets[inputs.x]`; CodeQL flags it, because GitHub then sends every secret to the runner), and an explicit
    `secrets:` map in the callers (a caller job has no environment, so the `production` secrets would arrive empty,
    or have to become repository secrets and lose the reviewer gate).
  - **`deploy` asks for the edge host's name** (`confirm`), checked in a first job that has no environment and reads no
    secret; every other job needs it. The name comes from the instance's inventory, never from the workflow.
  - **`node-admin` asks for the device twice before `force-reauth` or `remove-device`** (`confirm` equal to `device`), in a
    first job with no environment and no secret that also refuses an unknown action, so neither costs an approval or a
    tailnet join. Nothing without a secret can list headscale's devices, so the check is the typed text, not a lookup.
    The input is optional: a caller that does not pass it keeps every other action. `scripts/callers-test.py` holds both.
  - **The called workflow refuses a ref its caller did not allow** (2026-12-26). Every called workflow that reads a
    secret (all but `platform-check-instance`, which runs on pull-request refs) takes `allowed_refs`: shell patterns as
    `case` reads them, separated by spaces, default `refs/heads/main`. `scripts/allowed-ref.sh` matches the caller's
    `github.ref` against them and refuses an empty ref or an empty list. It is a step of the first job, which has no
    environment and reads no secret: of `confirm` in `platform-deploy` and `platform-node-admin`, of a job `ref`
    elsewhere. Every other job needs that job directly, and verify's tailnet job, which runs after a failed external
    check, also asks for its success. GitHub Free does not enforce an environment's branch rule for a private
    repository, so this check is the only one such an instance has; it stops a mistaken dispatch, not a branch that
    edits its caller. An instance's callers need no guard job of their own, and one that must run elsewhere
    passes a wider list (`refs/heads/main refs/heads/prepare/?*`). The two bump workflows keep `github.ref ==
    'refs/heads/main'` on their jobs, so there a wider list only turns a refusal into a skipped run.
  - **A `tailnet` deploy is verified by the caller, in a second job** (2026-12-22). `deploy.yml` in the instance calls
    `platform-verify` after `platform-deploy`, at the same commit, so a deploy that leaves a route, the firewall or the
    tailnet broken ends red:

    ```yaml
    verify:
      needs: deploy
      if: inputs.mode == 'tailnet'
      permissions:
        contents: read
      uses: <owner>/homelab-platform/.github/workflows/platform-verify.yml@<the commit deploy's uses: names>
      with:
        environment: production
      secrets: inherit
    ```

    Not inside `platform-deploy`: every job there needs only `confirm` and none runs after a failure, which is what lets
    `confirm` stop a run before a secret is read. Verify's tailnet job names the environment, so the run asks for a
    second approval. For that to be safe on every deploy and on the daily schedule, verify leaves nothing behind: the
    backup, push and restore drill it used to end with is `platform-backup-drill`, with a caller of its own
    (`backup-drill.yml`: `workflow_dispatch`, the `deploy-edge` group, `environment: production`, `secrets: inherit`).
    Its tailnet job still mints a ten-minute `tag:ci` key and starts a test node, and removes both; `callers-test.py`
    holds the workflow and its two plays to that. There is no automatic rollback: `docs/runbooks/recovery.md` § Roll
    back a platform release.
  - **Mode `plan` is its own job, not a flag on the deploy job** (stage 4, task 2). It runs `site.yml --check --diff`
    and nothing else, references only the SSH key and the SOPS key, has `contents: read` and no step that commits; the
    deploy job is skipped in that mode. A flag on the deploy job would have left the DigitalOcean token, the state token
    and the staging steps one condition away from a plan (`docs/runbooks/recovery.md` § Plan a deploy).
  - **Assumed from GitHub's documentation, provable only by a run on GitHub:** A1, a secret can be looked up by a name
    held in an input (`secrets[inputs.x]`), is no longer assumed: the fixed name `PUSH_TOKEN` replaced it. A2, the `production` environment's
    branch rule and required reviewer apply to a called job that names the environment through an input. A3, an empty
    `environment` input means no environment. A4, the runner's system `python3` has PyYAML, which the `confirm` job uses
    before any setup step. A5, `job.workflow_sha` holds the commit of the called workflow file in a reusable workflow; GitHub's contexts page
    names it for this use, and an empty value fails the checkout, so a wrong value cannot run silently.
  - **CI calls `platform-check-instance` itself** (`ci.yml`'s `check-instance` job), by a local `uses:`, on
    `examples/instance` with the inputs the config template passes (`start_images: false`, `require_rules: false`: fake
    image digests, no home peers). The other called workflows deploy, commit or read secrets and are not run here. A
    break in that workflow, in the two checkouts or in the `setup` action as a called job loads it then fails a pull
    request here, not an instance after a release. For a local call A5 means the commit under test: the job's second
    checkout (`path: platform`) fails if `job.workflow_sha` is empty, and its log names the commit, which must be the
    first checkout's. The workflow builds Caddy itself, a second build beside the `caddy-image` job's (about 75 s of
    a job of about 3 min, beside the longer jobs): an instance's caller has no such job to load an image from.
- **The remote backup and the pgBackRest repository are switches** (stage 3, task 4, part a). `backup_remote_enabled`
  false keeps `edge-backup` local: it takes, encrypts, keeps and drills the archive, pushes nothing, and leaves out the
  backup host's SSH key, its pinned host key and its name in `/etc/hosts`; `backup_age_recipients` is still required and the
  `nightly-backup` heartbeat is still pushed. `pgbackrest_repo_enabled` false installs none of that role and renders no
  `pgbackrest-backup` Gatus heartbeat, which would otherwise alarm forever. Templates test the value's truthiness, so
  both are real booleans in the inventory (`scripts/gatus-config-test.py` checks). The owner's instance sets both true and
  renders the same scripts, units and Gatus config as before (diffed); the example sets both false.
- **The app and machine probes are inventory data** (stage 3, task 4b). `edge_monitors` lists the 11 polled probes the core
  does not own (the app's public and VM checks and `proxmox-host`): `name`, `group`, `url`, `interval`, optional `method`,
  `client` (`public` or `tailnet`, the template's anchors) and `conditions`. Empty renders none. The template emits them
  after the core probes, so the file's order changes and its content does not: the owner's config is the same sorted by
  name (diffed). The model reserves each name as a core Gatus endpoint, so a tenant cannot take one, and `site.yml`
  passes `edge_monitors` to it. `examples/instance-home` holds the full list for tests.
- **The home heartbeats are `edge_monitors` entries too** (stage 3, task 4c). `kind: heartbeat` with `name`, `group`, `interval`,
  `key` (its SOPS key) and `env` (the variable Gatus reads the token from); the two names and both env names are unchanged
  (EDGE-10), so the Proxmox and DB pushers keep working. The Gatus env file is written from the list, so its lines come in a
  new order and the next deploy restarts Gatus once. `secret_keys.used_keys` finds the keys through the registry-loop form;
  `init_secrets` generates a heartbeat token for each entry that names one, and `gatus_heartbeat_pgbackrest_token` only while
  `pgbackrest_repo_enabled`; `used_keys` drops that one key while the switch is off. The pgBackRest PKI is not gated here:
  `roles/db_host` reads it too, so it follows the database switch.
- **The pgBackRest PKI and the DB host's pgBackRest side follow `pgbackrest_repo_enabled`** (stage 3, task 4d). Off: `roles/db_host`
  skips `pgbackrest.yml`, the `pgbackrest-server` unit, the stanza check and archiving (`db_archive_effective` is false), and
  `init_secrets` creates no `pgbackrest_*` certificate or key; `used_keys` drops them. The `pgbackrest` package stays installed
  on the DB host (its pin is not a switch). With the PKI present and the DB keys absent, fill-missing creates only the DB keys;
  a partial set is refused. `EDGE_EXTRA_VARS` (a path from the repo root, read only by `instance.extra_vars_file`) layers a
  vars file over the inventory for tests and CI, never for a deploy. `edge_sites` is already data: no switch was added.
- **External verify reads its targets from the instance** (stage 3 leftover, 2026-12-08). `scripts/verify-external.py` checks each
  public `kind: app` site of `edge_sites` for what Caddy promises (POST `/agent` routed, the rest of `/agent` 404, the login limit
  answers 429), each tenant's public probes as its manifest states them, one request shape per exact-path rate-limit zone, and a
  404 for an unknown public name. These hold with an app offline, so app health stays Gatus's (`edge_monitors`). The SSO-migration
  checks of the retired `commsgun`/`happybaby` private names went with it (owner, 2026-12-08).
- **The owner's database, OIDC and gate key names come from the inventory** (stage 3 leftover, 2026-12-08).
  `scripts/core_secret_keys.py#inventory_keys` reads each `db_workloads[].password_key` (generated), each core client's `key`
  (the pair's plain half is the key less `_pbkdf2`, which every key must end in) and each `gate_sops_key` in `hosts.yml` (set
  by hand). `init_secrets.py` treats them as before and the tenant model reserves them, naming the inventory variable;
  `site.yml` passes `db_workloads` defaulted to `[]`, since an edge without a database host has none.
- **The example has no home peers; `examples/instance-home` has them** (stage 3, task 4e). Tests whose subject is a home feature
  carry `tenant_test_vars.home_only` and are skipped on `examples/instance` with their reason; the `platform-home-on` job runs
  them on `examples/instance-home`, where the switches are on. `HOME` is read from `pgbackrest_repo_enabled`, not from a path,
  so a scratch copy of either example behaves like it. The test key and its private half exist once, in `examples/instance`;
  the home example is encrypted to it. Three secret guards name both directories: `history-scan.sh` (and its test), and the
  recipient check in `ci.yml`. `tenant-stack-test.py`'s `Core` runs site.yml's secrets and model pre_tasks and the stack role
  as root on the CI runner, skipping the `public_names` tasks, then holds all six core services healthy without restarts.
  In CI the `caddy-image` job builds Caddy once and the `caddy` and `tenant-stack` jobs load it, so `Core` also skips the
  role's `caddy_build` task (`TENANT_STACK_TEST_CADDY_LOADED=1`) and asserts instead that the compose file the role wrote
  asks for that job's build: the same Dockerfile, build arguments and image name. Without the flag the role builds.
- **One CI run per change: a push whose tree already passed runs nothing** (`scripts/ci-verdict.sh`, `ci.yml`'s `verdict`
  job). `verdict` gives two answers and every other job but `CI Gate` reads one of them. `run` is false only for a push to
  `main` whose tree (`git rev-parse 'HEAD^{tree}'`, the workflows and scripts included) was recorded by a run the script
  believes: `ci.yml`'s, in this repository, a `pull_request` run, green, and of the head of the pull request GitHub lists
  as merged into the pushed commit. Then nothing else runs: a merge with `main` unmoved runs once, on the pull request; a
  merge with `main` moved has another tree and runs again. `full` is false then, and also for a change to `docs/`,
  `README.md`, `CLAUDE.md` and `AGENTS.md` only: a pull request's, or a push's onto a commit whose own push ran green.
  `lint` and `unit` read `run`, so a documentation-only change still runs them: their suites read the documentation
  (`requirements-rows-test.py` and `authelia-config-test.py` read `docs/versions.md`, `instance-paths-test.py` the
  commands in every Markdown file). Every other job reads `full`. A dispatched run (the bump workflow's) always runs
  everything and is never believed. Any doubt (GitHub not answering, no pull request listed) runs everything. `CI Gate`
  takes a skipped job as passed only when `verdict` said not to run its group (`lint` and `unit` by `run`, the rest by
  `full`), and fails when `verdict` failed or was cancelled, so `release.yml`'s guard, which reads only the `CI Gate`
  check on `main`'s head, needs no change. A run records its tree (artifact `ci-green-<tree>`, 30 days) only when both
  answers were true and every job passed: the record means "every suite passed this tree", so a documentation-only run
  writes none, and the push that merges a documentation-only pull request runs `lint` and `unit` once more. The
  documentation set and the repository are the caller's (arguments and `GITHUB_REPOSITORY`), so another repository can
  run the script from a checkout of this one. Not closed: a pull request run of the same head commit against another
  base is not told apart from the merged one, which takes write access here.
- **Owner strings are searched for, not remembered** (stage 3, task 3). `scripts/owner-strings-test.py` reads
  `<instance>/owner-strings.txt` and fails on a tracked file outside `instance/`, the home side and `scripts/owner-instance-test.py`
  that matches, Markdown included (task 6: the specs, plans, handoffs, the commsgun, happybabytracker and SSO runbooks and
  the scrubber's findings moved to `instance/docs/`; the platform's docs say `alice`, `<github-owner>` and `edge-01`). The patterns cover the domain, the e-mail address, the host and
  GitHub owner names and the ntfy administrator, not tenant or app names (the owner kept those as fixtures for now). The
  edge host's name comes from the inventory (`groups['edge'] | first`, the first host of `edge` in `hosts.yml` for the
  host-key pin), the ntfy administrator from `ntfy_admin_user`, and `node-admin`'s user is a free text checked against
  `headscale_users`. The ntfy password is `NTFY_ADMIN_PASSWORD` / `ntfy_admin_password_bcrypt` (the SOPS split renamed the old per-person key).
- **The core's secrets are one SOPS file an owner** (stage 3, task 5). `init_secrets.py` places each key by `OWNER_OF`
  (`db_role_*`, `db_tls_*`, `app_gate_*` and the pve and db heartbeat tokens: `home.sops.yaml`; the rest: `platform.sops.yaml`),
  and `roles/secrets_load` merges the two into `edge_secrets`; a missing `platform.sops.yaml` stops the play. Since stage 6 a
  heartbeat with a `site` keeps its token in `nodes/<site>/heartbeat.sops.yaml` (`--fill-missing` moves it out of
  `home.sops.yaml` unchanged), which `site.yml` merges into `edge_secrets` too. The one-time
  `split` mode that divided the old single `edge.sops.yaml` (part 1) and the fallback to the old ntfy key name went in part 3,
  once every instance had run it: an instance still on the old file splits with platform v0.2.1 first.
- **A tenant's own secrets live in `secrets/tenants/<name>.sops.yaml`** (stage 3, task 5, part 2). The file holds the keys of the
  manifest's `secrets` section (`tenant_model.owned_keys`) without the `<tenant>_` prefix; the model keeps the flat names, and
  `flat_secrets` merges the file over `edge_secrets`, so a key absent from the file still reads from the platform file. Keys of the core's own links (`oidc.web`, `ldap.bind_password`) stay in the platform file.
  `roles/secrets_load` sets `tenant_secrets` by tenant name; `init_secrets.py` places and fills them like the core files.
  The core reads a tenant's key only from that file (`sso_smtp`: `tenant_secrets.<tenant>.<name>`), since `edge_secrets`
  holds the core files alone; the first deploy after the split failed on `sso_smtp` still reading them flat. Rejected:
  merging every tenant's keys back into `edge_secrets`, which undoes the ownership the split made.
  `secret_keys.misplaced_reads` (in `check-instance.sh`) refuses a read from the file that does not hold the key.
- **The platform export is scanned before it leaves** (stage 4, task 3, part 1). `scripts/export-platform.sh` copies the
  tracked files without `instance/` and the home side, then `scripts/history-scan.sh` fails on an owner pattern (the
  instance's `owner-strings.txt`, one extended regular expression a line), an SSH public key, an age recipient or SOPS
  ciphertext, outside `examples/instance/secrets/`; throwaway public keys under `examples/instance/` are exempt, owner
  patterns and ciphertext are not. `instance/docs` (specs, plans, handoffs, the owner's runbooks) stays behind with the instance: it names the owner's setup.
  The scan also runs gitleaks (pinned in `versions.yml`, installed and checksum-verified by
  `scripts/install-gitleaks.sh`, rules `scripts/gitleaks.toml`: its defaults, minus the example's test key and the
  public `*_sha256` pin lines). It is required, not optional: a scan without it on PATH exits 2. `git-secret` was not
  chosen because it encrypts files and scans nothing. The export is not pushed anywhere until stage 3 task 3 (owner literals out of code) and task 4 (home switches) are merged.
  The committed `instance/owner-strings.txt` was derived from the instance's own domain, email and keys; the owner extends it.
- **The home side runs as reusable workflows over three trees** (stage 4, task 6). `home-db-host` and `home-app-host` check
  out the caller's tree at the root, the home repository at `home/` at the commit the caller's `uses:` names (`job.workflow_sha`),
  and the platform at `platform/` at `platform_repository`@`platform_ref`; steps start in `platform/`, and
  `ANSIBLE_ROLES_PATH=roles:../home/roles` puts the platform's roles first, so `tailnet_host`, `docker` and `secrets_load` come
  from the pinned platform even while this repository still carries copies (it stays the platform's source until stage 6
  archives it; the stage 4 strip was not done, owner, 2026-12-08). The platform pin is an input because it names another
  repository; a step refuses anything but owner/name and a full SHA before the checkout, and `check-instance` fails a home
  caller whose platform differs from the one its platform callers pin, so one platform version runs on both sides. Mode
  `check` runs the play with `--check` and never `--diff`, which would print rendered secrets. Check mode skips every command, so
  the probes later tasks read (`tailscale ip`, `pgbackrest info`, the `psql` reads, `docker compose version`) set
  `check_mode: false`; first run, 2026-12-08, failed on an empty `pgbackrest info` and rendered a blank tailnet address.
  `scripts/home-callers-test.py` allows `check_mode` only on that reviewed list, each probe's command pinned word for word. `instance-check.yml` and `playbooks/group_vars` still come from the home tree: stage 6 moves them.
- **A platform release reaches an instance through `bump-platform`, not Dependabot** (stage 4, task 8). Dependabot rewrites
  `uses: …@<sha>` but not the home callers' `platform_ref` input, and `check-instance` fails callers on two platform commits,
  so its PRs could never pass; the config repositories' Dependabot ignores the platform. `scripts/bump_platform.py` rewrites
  every line in memory and writes only if `check_instance.caller_pins` then finds one commit. The token can push workflow
  files, so it sits in the `platform-bump` environment, which only `main` may use; schedule, 14-day cooldown and token are
  the owner's choices (2026-12-08).
- **The owner's own releases wait out no cooldown, and a release asks the instance to pin it** (owner, 2026-12-22). The 14 days
  guard against a third party's bad release and stay for Dependabot's actions and packages and for tenant images;
  `bump_platform.COOLDOWN_DAYS` is 0, kept as a name because `homelab-proxmox`'s `bump_proxmox.py` reads it. After publishing,
  `release.yml`'s `pin` job runs `scripts/release-dispatch.sh`, which dispatches the instance's `bump-platform.yml` on `main` with the
  new tag. The instance's name and the token are the secrets `INSTANCE_REPOSITORY` and `INSTANCE_DISPATCH_TOKEN` of the
  `release` environment (only `main` may use it): this repository is public, so are its logs, and a secret is masked in
  them where a variable is not. The token is fine-grained, for that one repository, Actions read and write. With
  neither secret the job says so and passes; a dispatch that fails leaves the release published and the run red.
- **Release notes open with what an operator must do** (2026-12-22). `scripts/release-notes.sh` takes GitHub's generated notes and
  puts above them the `## Operator actions` section of each pull request they link (up to the next `#` or `##` heading; empty
  or `None` is left out). A section, not a label: the text has to be written somewhere, a label would only mark the pull request,
  and labels are repository state a fork or the template would not have. A commit pushed without a pull request is not in the
  generated notes, so it can carry none. `bump-platform.sh` puts the notes of every release above the callers' tag comment, up
  to the one it pins, in the bump PR's body (`bump_platform.py notes`), newest first; past 50,000 characters the older ones are links.
- **The cutover froze this repository by removal and left the strip to stage 6** (stage 4, task 7). #241 removed the
  platform callers instead of disabling the workflows, so nothing here can deploy the edge; its `workflow_call`
  workflows stay as the platform's source. Step 8 (strip) waits for stage 6 (owner, 2026-12-08). The record is the private repo's `docs/cutover-2026.md`.
- **The export holds what the platform's tests can run on alone** (stage 4, task 3, part 2). It also leaves behind the suites bound
  to the owner's repo (`workflow-equivalence-test.py`, `owner-instance-test.py`), `examples/instance-home` and the
  example's `home.sops.yaml`. A test that needs the owner's `instance/`, `roles/db_host` or the home example skips or narrows when
  it is absent; the owner's repo still runs it in full. The export carries its own `ci.yml` and `release.yml` from `scripts/export/`
  (the export tool itself stays behind); `scripts/platform-ci-test.py` keeps that
  CI to the owner's `ci.yml` less the home side, so the two cannot drift. `release.yml` tags a version once CI Gate is green on `main`.
  Stage 6 froze `homelab-edge`: `callers-test.py` and `caddy-routing-test.sh` now live and run here, and the app-site assertions of
  the routing test run only on the home example, which `homelab-proxmox`'s CI passes (stage 6, tasks 4 and 5).
- **An instance's required values are a schema** (stage 4, task 4, step 1). Roles define no defaults for the values an instance
  sets in `inventory/group_vars/all/main.yml`, so `schemas/instance.schema.json` requires all of them (the example's) with their
  types; `scripts/instance_schema.py` runs from `check-instance.sh` and names a missing or mistyped key, never a value. It imports
  nothing that builds the model, which would stop with a traceback holding the value.
- **The platform's tests run on an example instance; the owner's is validated, never asserted** (stage 3, task 2).
  `examples/instance/` is complete on `example.com` with fake secrets under a committed test key; every suite refuses any
  other instance, so a test cannot pass by reading the owner's values. The one stated exception, pending the owner's
  answer to keep, retire or generalise it, is one file, `scripts/owner-instance-test.py`, run on the owner's instance in
  the `sso` job; it refuses any instance without both tenants. It holds two tests' worth of owner-bound behaviour: SSO P5
  (Authelia's mail delivered through the real commsgun listener, on `sso-stack-test.py`'s stack), and happybabytracker's
  first start (its administrator made with the app's CLI, then health in each auth mode). `--start-images` cannot run
  that CLI step, so CI's `instance` job passes `--start-skip happybabytracker=<reason>`, the only place platform CI names
  the tenant; both leave with the instance in stage 4. Starting on an empty volume is not something the platform
  guarantees a tenant: a `--start-skip` tenant is reported as SKIP with its reason, never PASS, and no `--require-*`
  turns that SKIP into a failure. `scripts/check-instance.sh` runs only checks that
  compare an instance with itself or the code (schemas, model, secret keys, the SMTP link's address and port, the backup
  host key, Gatus's probed ports against the policy, zone rules, policy tests, renders validated by
  the pinned Caddy and Authelia, `--start-images`), so the owner's edge is checked in CI without a test naming it. The
  trap: a test that renders "the instance" silently follows `PLATFORM_INSTANCE_DIR`, and a child process started with
  `child_env` does not inherit it: pass `tenant_test_vars.instance_env()` to any child that resolves the instance.
  Production code a suite calls in-process (`init_secrets.run`) starts its children without `env=`, and must keep doing
  so on the runner: each suite calls `child_env.isolate()` instead, and `instance-paths-test.py` fails a suite that
  does not, or that reads `os.environ` or starts a process in a way it cannot resolve to the allow-list.
- **The model refuses names and values that could reach another tenant or the core** (2026-12-02, the stage 1 review's
  fix wave). Today's manifests are reviewed here; tenant repositories will author them next, so a manifest is treated
  as hostile: a URL path is an allow-list (`'` and `,` had put a foreign redirect URI and a second audience into
  Authelia's flow lists, which its template now also writes as JSON), a name written bare into YAML must read back as
  itself, and each name the core owns (read from its compose, Caddy and Gatus templates and `scripts/core_secret_keys.py`)
  or another tenant derives (client id, Gatus endpoint, Caddy matcher, container, volume, link) is refused when claimed
  twice, as it is used (`-` and `_` folded where Caddy or Gatus fold them). A declared pattern runs in a child process
  killed after `MATCH_SECONDS` (1 s), within 5 s in all per build, pre-flight call or render (`PATTERN_SECONDS_TOTAL`),
  and a timeout, a dead child or an answer out of turn is a refusal: that is the guarantee. Shape checks
  could not converge (each re-review found a new exponential form: `(aa?)+`, Python's `{,n}`, `(?x)` comments, and
  `a*a*a*a*$` at n^k), and neither a signal nor a thread interrupts a backtracking `re` call in Ansible's worker. The
  shape check stays as an early, readable refusal of the common forms. `mem_limit` stays unbounded: its ceiling is the
  droplet's, an owner decision the registry review makes.

- **A tenant's manifest is the tenant repository's, vendored by the bump.** The registry's `manifest` is a path or a
  record `{path, source, commit}` (both read, so an instance migrates when its first bump lands). The bump copies
  `platform-tenant.yml` from the images' labelled commit, so the contract and the image that implements it move in one pull
  request; a tenant without the file at that commit is not bumped, and an unlabelled image keeps its manifest, because
  the commit is the only thing tying the two together.

- **Terraform creates Proxmox guests; Ansible configures them** (owner, 2026-12-06). Which LXCs and VMs exist, with what
  CPU, memory, disks and network, is declarative state that Terraform diffs and Ansible would re-derive on every run; it
  replaces `tools/pve-setup.py`'s `vm-template`, `vm-create` and `lxc-create` in stage 6. Everything else stays Ansible:
  the droplet (DO API through `uri`), the PVE host's own setup, and every guest once it exists. Terraform state holds
  secrets, so it never enters a repository: Terraform runs on the PVE host and keeps the state on its local disk, where
  the local backend's file lock holds (not over SSHFS, where it does not reach the server).

- **Images are scanned with Trivy, not dep-scan** (owner, 2026-12-30; measured that day on the pinned images). dep-scan
  7.0.0 inventories the Go standard library of a binary without a package identifier, so it matches no advisory against
  it, and it reported none of the open advisories for `golang.org/x/net` 0.60.0; on the Caddy runtime, headscale and Gatus
  images it had no critical or high finding that Trivy 0.77.0 lacked. Go standard library and `x/net` findings are what
  raised Caddy, Gatus and ntfy on 2026-11-22 and why `caddy_go_toolchain` exists. dep-scan also needs a 4 GB image and
  a 26 GB database on disk for an image target (its per-type shards are ignored there, the two-year flavor is 20 GB)
  against a runner's 14 GB; Trivy's are 0.3 GB and 1.9 GB. dep-scan's strength, reachability, does not apply to an image.
  The scan runs daily from the instance, not here: the instance pins the tenants, and it scans the release it runs.

## Known traps

- **sops finds `.sops.yaml` by walking up from its working directory, not from the file.** With `.sops.yaml` in
  `instance/`, creating a SOPS file or running `updatekeys` from the repo root finds no creation rule. `community.sops`
  runs sops in the file's directory and `scripts/init_secrets.py` does the same; by hand, run those from `instance/`.
  Decrypting and editing an existing file (`sops set`, `sops unset`) use the file's own recipients.

- **webhooks-mcp is the first custom-code service on the edge; its ingest side is unauthenticated by design.** Ingestion (container port 9101, host
  route `ingest` of `instance/tenants/webhooks-mcp/manifest.yml`, `webhooks.private.<domain>`) has no auth and must stay
  tailnet-only. Minted URLs carry that name (`INGEST_BASE_URLS`). It is one URL on 443 for every environment:
  with `staging_vm: allow`, its handle in the `*.private` site sits after `import tailnet_only` and before `import deny_staging_vm`, so the
  staging VM reaches the ingest and nothing else there. The former `webhooks.ts.<domain>` name and its second listener on 8443 are gone: both ports
  proxied to the same listener and store, so the second port bought no separation. `scripts/caddy-routing-test.sh` pins the order.
  - Only `/mcp` and its RFC 9728 metadata (`/.well-known/oauth-protected-resource/mcp`) of the public host are proxied, to 9100
    (route `mcp`, `webhooks-mcp.public.<domain>`; the former `webhooks-mcp.<domain>` is no longer served, the MCP
    clients having been re-pointed on 2026-11-20). Authelia tokens protect it (`AUTH_MODE=oauth`, contract C1/C4; the static key
    `webhooks_mcp_auth_key` was retired 2026-11-30). The env file has no `MCP_AUTH_KEY` line at all: the app refuses even an empty
    one, and no image older than its OAuth modes (webhooks-mcp #17) can start without a key. Tailnet clients are rate-limited there too (zone `webhooks-mcp_mcp`): as on the xstockstrat sites, there is no tailnet bypass.
  - Caddy's ingest body cap (the `ingest` route's `body_limit`, 262144 bytes) must equal the listener's own cap (`MAX_BODY_BYTES` in its repo).
    The listener answers 503 once 32 ingest requests are in flight; publishers must retry.
  - The MCP route's rate limit is the shared `ratelimit.mcp` (`like: mcp`, 120 a minute per address, the limit webhooks-mcp
    had before it became a tenant), in its own zone `webhooks-mcp_mcp`. Changing `ratelimit.mcp` therefore changes every MCP route that uses it.
  - The container is `read_only` and runs as uid 10001, so `/data` must be the named volume `edge_webhooks-data` (adopted by the tenant). A bind mount would be root-owned and the
    container would exit at start.
  - The store bounds itself (1 GiB budget, 7-day TTL) and is not in the edge backup, by decision: the data is transient.
- **Portals live under two wildcard zones, `*.public.<domain>` and `*.private.<domain>`.** One certificate per zone over the
  existing DNS-01 chain (labels `public`, `private`), so a new portal needs no Cloudflare or deSEC change.
  Rejected: per-host certificates with API-driven registration (needs a Cloudflare DNS token and a deSEC token that can manage
  policies), and on-demand TLS (a second issuance path that does not fit tailnet-only names). `*.private` resolves through headscale
  extra records plus a DNS route for the zone (`dns.nameservers.split`, upstream `1.1.1.1`); rejected: a public wildcard record
  pointing at the edge's tailnet address (publishes it, sends looked-up service names to public resolvers, fails behind
  DNS-rebinding filters, goes stale on a rebuild). `hs` stays outside the zones. Spec: `instance/docs/superpowers/specs/2026-11-18-wildcard-portal-zones-design.md`.
- **Each zone holds one kind of name.** `*.ts` machines, `*.private` tailnet-only services, `*.public` internet services. A
  service's name is served by the edge's Caddy whether it runs on the edge or on a home node (as xstockstrat does), so a
  home-to-home call by service name travels through the edge. The machine zone keeps the name `ts` (renaming it would change every node's name at once: pgBackRest certificates,
  `known_hosts`, the apps' deploy and database addresses). Caddy serves nothing under `*.ts` since the last
  services moved (`scripts/portal-zones-test.py` keeps it so). Sequence: `instance/docs/superpowers/specs/2026-11-19-zone-split-design.md`.
- **ntfy is `ntfy.private.<domain>`, and that is its `base-url`.** Publishing, polling and auth answer identically under any
  hostname (checked against v2.28.0). The name matters for iOS
  only: the ntfy.sh wake-up carries a hash of `base-url` + topic, so an iOS subscription must be made under the `base-url` name.
  ntfy accepts credentials in `?auth=`; the `*.private` site's logger drops queries.
- **The status page is `status.private.<domain>`, and the heartbeat pushers call that name.** Gatus answers its page,
  API and `external` pushes identically under any hostname (checked against v5.37.0). The pushers on Proxmox and the DB host are
  installed by hand and pin the edge's address; a pusher installed with the former `status.ts.<domain>` goes silent until re-installed.
- **The apps are `xstockstrat.public.<domain>` and `xstockstrat-staging.public.<domain>`, one view for every client.** Production
  mimics staging (owner, 2026-11-19): the whole UI is internet-facing behind the per-IP rate limits, with login protected by those
  limits alone. No tailnet bypass, no exemption for the staging VM
  and no split-horizon record: a `zone: public` app entry never gets them. The bypass existed so the UI's server could read the agent's
  unauthenticated tool catalog through its public name, but that call resolves publicly inside the container and arrives as an
  internet client (measured 2026-11-19), so it never used it; the fix is in xstockstrat. The former names
  `xstockstrat.<domain>` and `xstockstrat-staging.<domain>` are not served at all (owner, 2026-11-20): no redirect, no certificate,
  no DNS record. A redirect helped browsers only; MCP clients do not follow one and are re-pointed by hand.
- **commsgun (email/SMS hub) takes authenticated writes from the tailnet only; its dashboard is public behind SSO (P5).** The enqueue route (the tenant's route `enqueue`,
  `comms.private.<domain>`, container port 9200; `instance/tenants/commsgun/manifest.yml` and its registry entry) checks a per-app bearer key, but it sits in the `*.private` site behind `import tailnet_only`
  and `deny_staging_vm`, and `scripts/caddy-routing-test.sh` pins that; a new route there must keep both. Runbook: `instance/docs/runbooks/commsgun.md`.
  - Admin port 9201 is never published. The two containers sit on their tenant network (`commsgun`, 172.16.200.0/28), so no other
    container can reach 9201 or send the dashboard forged `X-Forwarded-*` headers; the admin API is also guarded by `commsgun_admin_api_token`.
  - Since SSO P5 the hub also sits on `authelia-smtp`, a network shared only with Authelia, for its SMTP submission listener (9203, never
    published; STARTTLS with the edge-local CA and the `authelia` app key are its controls). Since stage 1 it is a link the core project owns
    (`edge_links`; Docker name `edge_authelia-smtp`, which the tenant declares external), so the core never names commsgun. Both networks have
    fixed subnets and the hub fixed addresses (the manifest's `addresses`, 172.16.200.10; the link's `address`, 172.16.200.26, which
    `sso_smtp.address` repeats), and each listener binds to one address, so 9200/9201 never answer on
    `authelia-smtp` and 9203 never answers on `commsgun`. The `commsgun` attachment carries `gw_priority: 1`: without it the
    `127.0.0.1:9200` publish lands on the `authelia-smtp` endpoint and resets (shown in CI, `sso-stack-test.py`). The admin CLI runs as the
    `commsgun-admin` service (the manifest's profile service `admin`) with `network_mode: none`, since a `compose run` of `commsgun-api` would ask for the same fixed addresses.
  - The container is `read_only` and runs as uid 10001, so `/data` must be a named volume (`edge_commsgun-data`, adopted by the tenant). A bind mount would be root-owned and
    the container would exit at start. The store (SQLite, `/data/commsgun.db`) is in the twice-daily edge backup (SSO spec decision 17); queued
    messages still expire within 24 hours.
  - The two image pins (`commsgun_api_image`, `commsgun_ui_image`) move together: `bump-tenants` proposes a pair only when both
    images carry the same revision label and refuses a mismatched or unlabelled pair. Caddy's body cap (the route `enqueue`'s `body_limit`,
    262144 bytes) must equal the API's own cap.
  - `resend_api_key` must be a full-access Resend key: bounce tracking reads email status, and a sending-only key makes every status poll fail.
  - Compose treats `\'` as an escape inside the single-quoted env files, so the deploy refuses a commsgun secret that reaches an env line
    as is and contains a quote, backslash or line break (the tenant role's "Secret problems", also run before the core changes
    for a tenant new to the edge). In the tenant, app keys and senders reach only `COMMSGUN_CONFIG`, whose JSON escapes them;
    but `commsgun_app_key_authelia` is also Authelia's `EDGE_SMTP_PASSWORD` env line and `commsgun_senders.authelia.default_sender`
    its single-quoted `sender`, both checked by the stack role ("Authelia's SMTP password fits…", "Authelia's sender fits…").
  - **The dashboard's filters live in the URL query, and recipient addresses are in them.** Caddy's default JSON access log
    would carry them, so the `*.private` and `*.public` sites log to their own access logs (`private.access.log`, `public.access.log`) that
    drop the query, `Referer` and `Location`. The trap that remained: Caddy's `http.handlers.reverse_proxy` logger (not per host) and the `http.log.error.*` loggers
    print the full URI and `Referer` on an upstream error, bypassing the per-host filter. The default logger therefore excludes them and a
    second logger, `redacted_requests`, takes them with the query and `Referer` stripped. `caddy-routing-test.sh` checks the canary address does not appear.
  - The dashboard builds its origin and its login rate-limit key from Caddy's default `X-Forwarded-Proto`, `-Host` and `-For` and answers 400
    unless the derived origin equals its `ORIGIN` (the route `ui`'s origin, since SSO P5); never strip or override those headers on that handle.
  - Staging: app `xstockstrat-staging` is registered (own key, lower limits) but has no route: `deny_staging_vm` aborts the staging VM
    on every `*.private` name except the webhooks ingest, so it cannot reach `comms.private.<domain>`.
  - The dashboard (route `ui`, `commsgun.public.<domain>`) is under `*.public` since SSO P5, behind `deny_staging_vm`, Caddy's `commsgun_general`
    zone and two login zones on `POST /login` and `POST /account` (5 a minute, 30 an hour per address); in `local` and `both` its password
    login is internet-facing, so the login zones are the brute-force control (commsgun spec § 13, accepted by the owner 2026-11-27).
  - "Tailnet-only" means every tailnet identity with a grant on `tag:edge:443` (`instance/policy/policy.hujson`: `group:admins`,
    `group:members`, `tag:xstockstrat`, `tag:db`, `tag:pve`) reaches the enqueue route; it is authenticated (per-app key). `tag:xstockstrat-staging` holds that grant too and is denied only once the
    staging VM is registered with headscale and a deploy has rendered its addresses into `deny_staging_vm` (empty until then).
- **happybabytracker (family tracker) is an internet name behind SSO since P6, and its database is in the edge archive.** The route is
  the tenant's route `ui` (`happybaby.public.<domain>`, host port 9212; `instance/tenants/happybabytracker/manifest.yml` and its registry entry); the
  API (9210) is never published and shares its tenant network only with the UI. Runbook: `instance/docs/runbooks/happybabytracker.md`.
  - Reach (SSO P6; threat model in the app's spec § 18, accepted by the owner 2026-11-27): anyone on the internet reaches the login page;
    the IdP's group `happybabytracker` or, in `local`/`both`, a password gets past it. The handle is generated from that route in the `*.public` site,
    before the `edge_sites` loop, with its own `happybabytracker_general` zone and two login zones over the six password POSTs
    (`/login`, `/invite/*`, `/reset/*`, `/account`, `/account/link-sso`, `/admin/account/link-sso`), which are the brute-force control with the
    app's in-memory limiter. It imports `deny_staging_vm`, strips `authelia_session`, and sets no `header_up X-Forwarded-*` or
    `trusted_proxies` (EDGE-02): the UI builds its origin and login limiter key from Caddy's `X-Forwarded-*` and answers 400 unless the
    origin equals its `ORIGIN`. `happybaby.private.<domain>` is retired from its four EDGE-07 places.
  - The database is in the archive: it holds the family's records. The timer runs at
    00:00 and 12:00 UTC; the Gatus heartbeat keeps its name `nightly-backup` (EDGE-10: pushers call that URL) with a 14 h interval. `edge-backup` fails the whole
    run, headscale included, when `happybabytracker.db` (or any other archived database: "SSO P1" below) is missing from its volume; the app creates it at its first start.
    Timers in UTC (PST/PDT): the edge backup runs at 00:00 and 12:00 (plus 0 to 10 min of jitter), pgBackRest full and differential at 03:00 Los Angeles (11:00/10:00), and the reboot window at 02:00 Los Angeles (10:00/09:00). The old 04:00 Los Angeles reboot was 12:00 UTC in winter and met the second backup, and 03:00 would have met pgBackRest, so the owner chose 02:00.
  - **The snapshot runs as the app's uid 10001, through a private bind mount.** Least privilege: the read
    needs only the uid that owns the database. File ownership is not the reason: root's `sqlite3` gives the `-wal` and `-shm` it creates to the database's owner (measured on 3.45.1 and 3.55.0).
    Docker's data root is `0710 root:root` and `volumes/<name>` is `0701` by default (this repo changes neither), so no uid, gid and group list can
    reach `_data`: once a process is in the directory's group the kernel applies the group bits and never consults "other" (`--clear-groups` and `--groups=0` both
    failed in `scripts/edge-backup-test.py`, which reproduces those modes with a live writer). So root makes a private mount namespace, bind-mounts
    `_data` at a `0755` directory under `/run`, and only then drops to 10001 with no capabilities. Rejected: `CAP_DAC_READ_SEARCH` on the
    `sqlite3` process (it could read any host file) and a helper container (another image pin, declined by the owner). The cost: the backup
    service needs mount rights (it is root with default capabilities and sets no `ProtectSystem` or `PrivateMounts`); a sandboxed unit would break it.
  - The manifest's secret `min_length` and `pattern` mirror what the app checks at start (internal token and seal key 32 characters; the env admin was
    retired once imported, and the CLI owns the admin), and the deploy refuses a secret that misses them before it writes an env file. The check runs
    under `no_log: true`, which censors a failing task completely (on ansible-core 2.21.4 a failing assert showed its name, never the key), so a second
    task without `no_log` prints the problems, which hold key names only (the tenant role's "Secret problems" and "Secrets are usable").
  - Web Push is on: `happybabytracker_vapid_private_key` is rendered into `happybabytracker-api.env` with `VAPID_SUBJECT` set to the UI's `https:` origin,
    always as a pair, once the key passes the manifest's `pattern` for the app's start check (43 unpadded base64url characters). The subject is the public name since P6; whether Apple's push
    service accepts it is `TODO(verify)` on a real iPhone. Rendering was added ahead of the image that reads it (plan 6): an older
    image ignores both variables. A changed key invalidates every push subscription, so `fill_missing` never replaces it. `HBT_ALLOW_FAKE_PUSH` is never rendered.
  - Invite and reset tokens travel in the URL path. Since P6 the `*.public` file logger and the stderr `redacted_requests` logger rewrite
    `/invite/<token>` and `/reset/<token>` to `/invite/` and `/reset/` with one `regexp` filter, `^(/(?:invite|reset)/)[^?]*|\?.*` → `${1}`,
    which also drops the query (a log field takes one filter; `caddy-routing-test.sh` proves the `${1}` expansion on the pinned Caddy). The
    pattern covers every host in the zone, since per-host loggers match exact names only. Before P6, `private.access.log` and the Docker log kept the
    path; the owner accepted that, and those lines age out (720 h). No log shipper exists on the edge; any future one must scrub `/invite/*` and
    `/reset/*`, since the app's rule is that those tokens never reach OTEL.
  - The two image pins move together: `bump-tenants` proposes a pair only when both images carry the same revision label.
- **Python 3.13's default TLS context refuses the edge's `tls_set` CAs.** `init_secrets.tls_set_pki` makes the CA with
  `openssl req -x509`, which adds no keyUsage, and `ssl.create_default_context` sets `VERIFY_X509_STRICT` since 3.13
  ("CA cert does not include key usage extension"). OpenSSL's `verify` and Go's `crypto/x509` (Authelia, the tenant
  kit) accept them, so the deploy is unaffected; a Python client clears that flag (`scripts/sso-stack-test.py`, Task 9).
  Adding keyUsage to the generator would change only sets created after it.
- **SSO P1 (Authelia, lldap) runs hardened on the edge; these are the traps its shape hit.** Runbook: `instance/docs/runbooks/sso.md` § 9.
  - Authelia expands its `{{ env "…" }}` templates only when its env file sets `X_AUTHELIA_CONFIG_FILTERS='template'`: 4.39.28
    reads no other name, and without it every template stays literal and `validate-config` fails. So `configuration.yml` holds
    no secret, and the Jinja template escapes Authelia's braces.
  - The image's `healthcheck.sh` passes before Authelia listens under `read_only` (it cannot write `/app/.healthcheck.env`), so
    the config sets `server.disable_healthcheck: true` and compose probes `/api/health` with `wget`. No `tmpfs` was needed: both
    images run `read_only` and write only under `/data`.
  - A fresh named volume's `_data` is root-owned, and both run as uid 10001: the deploy runs `compose create --no-recreate lldap
    authelia`, then sets each `_data` to `10001:10001` `0700`, before either starts.
  - Authelia exits at start until its LDAP bind account exists, so the order "Start lldap first" → ensure → reconcile → "Start
    the stack" is load-bearing; it also keeps Authelia from serving a fresh or restored database before each `sub` is back.
  - Authelia's bind-mounted config deliberately has no handler. After "Start the stack" an unconditional task compares its
    sha256 with `{{ edge_root }}/authelia/config.applied.sha256`, restarts Authelia on a difference and only then records the
    new hash, so a failed play cannot strand a change (option A, SSO spec § 4.8: Compose 5.5.1 kept a running container on the
    old `configs.content`). A departure from EDGE-04 on purpose: never "fix" it with a handler.
  - The sync gets the lldap secrets as JSON on `stdin:`, not `environment:`: Ansible prepends `environment:` to the remote
    command line for both `script` and `command` (seen on ansible-core 2.22.0 with `-vvv`), and under `become` that is sudo's
    argv, which the journal logs. So the script is copied to `/usr/local/sbin/edge-sso-sync` and run with `command`. Each sync
    task has `no_log: true` and `failed_when: false`, then a `debug` prints its summary (usernames and counts) and a `fail` stops
    on `rc != 0`, since `no_log` censors a failing task completely (happybabytracker entry above). `lldap_set_password` gets
    no password in its argv: Docker's `exec_create`/`exec_start` events record an exec's full argv (and `/proc/*/cmdline` is
    world-readable), so the bind password goes through `compose exec -e LLDAP_USER_PASSWORD`, which the events do not carry,
    and the admin login is the script's own session token (`--token=`), revoked by `/auth/logout` once the tool has run
    (seen: a `docker events` canary showed `--password=`, `--admin-password=` and `--token=` values, never the env value).
  - `ensure` refuses an `sso-sub` attribute that is not a single, hidden, not user-editable `STRING`: an editable one would let a
    person set someone else's `sub` and inherit their links at the next restore. A non-v4 UUID in lldap, or one `sub` for two
    usernames (Authelia keeps identifiers unique), fails the reconcile with nothing written (4.39.28 accepts only v4).
    4.39.28 has no identifier delete, so offboarding leaves the identifier (owner, 2026-11-27).
  - Pinned-CLI facts `sso_sync.py` relies on: the export's sector key is `sector_id`; `storage migrate up` exits 1 with "schema
    already up to date"; an empty store's export exits 1 with "no data to export". MCP clients keep `response_types: [code]`:
    without it, `offline_access` is deprecated in 4.39.28.
  - Authelia's five `openid_connect_*` limiters are raised to 600/1m, the `authelia_backchannel` zone: their pinned default
    (30/1m and up) would refuse two VMs behind one home WAN IP before Caddy does. The others keep the pinned defaults.
  - `consent_mode: explicit` on every client (owner, 2026-11-27): every authorization shows the consent page.
  - The whole `*.public` site logs to one `public_zone` logger that drops the query, `Referer` and `Location`, and its error
    logger joins `redacted_requests`: per-host loggers match the exact lowercase name, so a mixed-case `Host` on the portal would
    put a reset token in a plain log (owner, 2026-11-27). Cost, accepted: xstockstrat's and webhooks-mcp's access logs lose their
    query strings (before, only OAuth values were dropped).
  - `authelia-data`, `lldap-data` and `commsgun-data` join the backup in happybabytracker's uid-10001 shape, and `edge-backup`
    fails the whole run when any of the four databases is missing. A deploy runs the backup, then stops Authelia, before an
    Authelia or lldap digest change: both migrate their storage on start, and rollback is a restore.
- **deSEC token subnet lock uses egress addresses, not the reserved IP.** DO sends outbound traffic from the
  droplet's own public IPv4 *and* IPv6 (desec.io has AAAA). Inbound to the reserved IP lands on the anchor address
  (10.48.0.x). A new droplet means a new token.
- **A new public hostname needs its own policy on the deSEC token, before the deploy.** The token may write only
  the labels it has a policy for, and Caddy reads it from `desec_token` in the SOPS file, not from the GitHub secret:
  a freshly created token is not on the edge at all. Two deploys failed at the certificate check for
  `webhooks-mcp` this way. Add the policy to the existing token (`docs/runbooks/acme-token.md` § Add a name).
- **The deploy's certificate-failure evidence printed no Caddy lines** through a filtered `grep`, with and without
  `2>&1`; the rescue block now prints Caddy's state, its loaded TLS names and its last log lines unfiltered.
- **The first deploy of a new certificate name can fail at the certificate check; re-run it.** Seen 2026-11-19 with `*.public` and
  `*.private`: the deploy starts Caddy three times within ~25 s (stack start, Caddyfile restart, "restart issuance"), Let's Encrypt
  then answered `Incorrect TXT record … (and 1 more)` and Caddy's own retries kept failing for two hours. The challenge records
  were empty by then, and a second deploy (one restart, a fresh attempt) issued both. Cause not established: the diagnostics'
  `tail -n 40` was filled by unrelated 502 lines.
- **DNS-01 needs `propagation_delay`.** deSEC's anycast nodes converge after Caddy's own check passes; Let's
  Encrypt's multi-perspective lookup then sees NXDOMAIN and caches it for the zone's negative TTL (300 s), so every
  retry fails. The fix lives in the `(acme)` snippet of `roles/stack/templates/Caddyfile.j2`.
- **`caddy reload` keeps ACME jobs already in backoff** on the old settings; only a restart drops them. The deploy
  restarts Caddy only while some site lacks a certificate, and probes every managed SNI (hs, every `edge_sites` hostname, `*.private`).
- **Tailscale's STUN server ignores generic STUN probes.** A request needs SOFTWARE `tailnode` and a FINGERPRINT
  attribute; XOR-MAPPED-ADDRESS may come back as IPv4-mapped IPv6. `scripts/stun-probe.py` builds the right one.
- **The verify test node must run userspace (`TS_USERSPACE=true`).** Kernel mode in a container fails on iptables,
  and tailscaled then skips applying its DNS config, so MagicDNS appears broken. Assert with
  `tailscale dns query`, which asks the node's own resolver.
- **headscale's container is distroless** — no shell, no `cat`; read its files from the host side.
- **headscale JSON omits false fields** (`online` is absent when offline) — test with `defined`, not equality.
- **Ansible 2.21 rejects `{{ }}` inside `when:` / `that:`.** Build the value in `vars`/`loop` and test it bare.
- **`-e key=value` splits on spaces.** Workflows pass user input as a JSON vars file (`-e @vars.json`).
- **The dead-man must check "running", not only "unhealthy".** After the 2026-10-16 unattended reboot, STUN and
  `tailscale up` failed for 4.5 days (headscale not serving) with no alert: `docker ps --filter health=unhealthy`
  does not list exited containers. `edge-deadman` now compares `compose config --services` with
  `compose ps --status running`. Why headscale did not restart: run node-admin → `diagnose-boot`.
- **Docker can leave a `restart: unless-stopped` service down after a reboot.** On 2026-12-25 headscale stayed
  `Exited (255)` after the 10:00 UTC update reboot; Docker logged no reason, at shutdown or at boot. Cause unknown
  (`live-restore` not ruled out). `edge-boot-up` starts what is missing after each boot and records its state first.
- **`Automatic-Reboot-Time` follows the host clock (UTC)**, so the Pacific window is `edge-reboot.timer` (`roles/base/tasks/main.yml`).
- **Bootstrap must be re-runnable.** Root's keys are removed partway; the play probes the deploy user first and
  connects as root only if that fails.
- **Staging shares the DB server; isolation is in Postgres and PgBouncer, not the tailnet.** Grants name `tag:db`
  ports, not databases. Per-workload role, `REVOKE CONNECT`, `pg_hba` and PgBouncer entries are in `onboard-service.md`;
  nothing in this repo verifies them.
- **Staging is a public name on 443, and Caddy isolates it, not the tailnet.** Claude's connector check reached prod on 443 (it got the 502) but
  answered "Couldn't reach this address" for staging on 8443, though the edge answered the internet correctly (verify run 40, phone on mobile
  data, the MCP and OAuth documents). Port, hostname and certificate all differed, so the port is the likely cause, not a proven one. Staging is now
  `xstockstrat-staging.<domain>`, an `edge_sites` entry like prod, with its own certificate. Tailnet grants are per `tag:edge:port`, so
  `tag:xstockstrat-staging → tag:edge:443` alone would let the VM reach prod's `@tailnet` handler, the webhooks MCP and the unauthenticated
  ingest. `deny_staging_vm` aborts the VM's tailnet addresses (read from headscale on each deploy, as the DB host's is) on every site except
  its own; `caddy-routing-test.sh` pins that. If the VM is not registered yet the rule is empty and the deploy says so (fail-open on a fresh
  build); a re-registered VM keeps its old address in the rule until the next deploy. Public surface: back to 80, 443 and 3478.
  The 8443 listener and `tag:edge:8443` are gone: staging's webhooks ingest is the shared `webhooks.private.<domain>` on 443.
  Costs: the whole staging UI is internet-facing behind app auth alone, and `/agent/*` outside the MCP/OAuth set is 404 publicly because the
  agent's `GET /api/tools` catalog is unauthenticated (the UI's server asks for it through its public name and, arriving from the
  internet, gets that 404: see "Staging is `xstockstrat-staging.public.<domain>`" above). `general` is 3000 requests/min per IP.
- **A firewall port from a variable needs `| string`.** `ports: "{{ staging_edge_port }}"` (a rule since removed) rendered as an int, and the
  rule-comparison `json_query` `join()` accepts only strings, so the deploy died in `do_infra` before changing anything (run 20).
  Lint and `--syntax-check` do not render it; only a deploy does.
- **Caddy mounts the Caddyfile's directory, not the file.** Ansible replaces files by rename, so a single-file bind mount keeps the
  old inode: `caddy reload` exited 0 and Caddy kept the old config (staging's 8443 stayed tailnet-gated after deploy 21, and `unsafe_writes`
  does not help, it renames first). The stack role now also compares the container's hash of the file with the host's and restarts Caddy on a mismatch.
- **Rate-limit zone names are global across sites.** Two `rate_limit` blocks with a zone called `login` share one counter per client IP, so six prod
  login attempts left staging answering 429 to its first (verify run 40). Every zone is prefixed with the site's or tenant's `name` (`xstockstrat_`, `xstockstrat-staging_`, `webhooks-mcp_`).
- **Workflows commit to `main` with the owner's fine-grained PAT, which bypasses the pull-request rule.** The rule blocked `init-secrets`,
  and `GITHUB_TOKEN` cannot be a bypass actor. The owner chose a PAT over a GitHub App and over branch-and-PR. What it costs: the token
  acts as the owner and expires; whoever can approve a `production` run and get workflow code onto `main` can change any file on `main`,
  secrets files included. Mitigations, checked by `scripts/workflow-push-test.py` or required by `docs/runbooks/github-push-token.md`: the
  token is a secret of the `production` environment restricted to `main`, scoped to this repository with Contents write only, used only
  when a run has something to commit, and the default `GITHUB_TOKEN` is read-only and no longer kept by the checkout. Not chosen: an App
  (short-lived per-run tokens, not tied to a person, but more to set up) and a branch plus a hand-opened PR (no standing credential).
- **A new generated secret is added by `init-secrets` `fill_missing`, never by hand or by regenerating the file.** Regenerating rotates every
  credential, including the pgBackRest PKI the DB host holds. The mode adds only absent plain credentials, decrypts in memory with the deploy
  key, and refuses when an operator value or a PKI key is missing. Without it, a release that reads a new key fails the deploy mid-play.
- **A failed play loses the handlers it had queued.** Ansible skips them, and the re-run finds the files already correct so it never
  queues them again; a policy file written by the failed run is then never loaded. After a failed deploy, a successful re-run must be
  followed by the reloads in `docs/runbooks/recovery.md` (headscale policy HUP, and Gatus if its files changed).
- **Gatus probes aimed straight at a machine are named after the workload tag plus `-vm`, staging included.** `xstockstrat-ui-vm`,
  `xstockstrat-staging-agent-vm`, … and `proxmox-host`, in group `machines`: they are the only probes whose URL shows a `*.ts` name, and
  the group and suffix say so on the status page and in alerts (owner, 2026-11-20). The pushed heartbeats stay in `home` (EDGE-10). The tag part matches the hostname rule below; the earlier `app-ui`/`app-agent` outlived the move from `tag:app`. Staging probes are always on and
  alert like prod, so the staging VM must be registered before the deploy that adds them.
- **Linux nodes ignore extra records outside a DNS route.** systemd-resolved only sends routed zones to the tailnet resolver.
  Measured 2026-11-18 on the staging VM: `xstockstrat.<domain>` returned the reserved
  IPv4, while a name under `private.<domain>` returned the edge's tailnet address once the zone had a route. `tailscale dns query`
  bypasses the OS resolver and hides this; test with `getent hosts`.
- **A per-host Caddy logger matches the exact lowercase name only.** The host matcher is case-insensitive, so `Commsgun.…` is
  proxied but logged by the site's logger. The `*.private` and `*.public` sites therefore redact as a whole (loggers `private_zone`, `public_zone`).
  Port 80 redirects still have this gap: they log the full URI on stderr.
- **An app with a single origin serves one name at a time.** The commsgun dashboard answers 400 on every path except `/healthz`
  when the host is not `ORIGIN`; xstockstrat binds its OAuth resource to `APP_URL`. A second route proves routing and health only.
- **A route name cannot equal a node's MagicDNS name.** `xstockstrat-staging.ts.<domain>` resolves to the staging VM;
  an extra record for it would contend with the node record. The edge-facing name is `xstockstrat-staging-ui`.
- **Hostnames follow tags, and duplicates register as `name-1`.** `app_tailnet_host` and `staging_tailnet_host` are the
  Caddy and Gatus upstreams, so the node must carry that hostname before the deploy.
- **App deploys use hosted runners over the tailnet, not a self-hosted runner.** No standing runner or deploy rights on the
  VM, nothing to patch, and the key is ephemeral. The cost is that a dead edge blocks deploys (admins deploy by hand,
  `recovery.md`). The transport is one script (`app-deploy.sh`), so switching later is a `runs-on` change.
- **The app deploy key is a forced command, not a shell.** Docker-group access is root-equivalent, so the key can only
  `put`, `deploy`, `rollback` and `status` one app directory, and the script is installed by hand on the VM.
- **The gate's rollback restores images, not schema.** A one-shot migrator that others depend on with
  `service_completed_successfully` counts toward `up --wait` (compose `getDependencyCondition`), so a failed migration
  rolls the release back; a migration that succeeded stays applied, so migrations must work with the previous release.
  xstockstrat's migrator skips a schema that is clean and ahead of its own migrations (the rolled-back image), and refuses
  one that is dirty and ahead, so such a rollback fails closed instead of migrating down.
- **App VMs reuse the database host's base and Docker at the edge's releases.** `roles/tailnet_host` (users, sshd, pinned Tailscale,
  bootstrap join) serves both; Docker on the app VMs is the same five releases as the edge, as Debian 13 builds. The gate user is
  `app`, not `deploy`: `deploy` is Ansible's sudo user on every host here, and one account cannot be both forced and unrestricted.
  The cost matches the database host's: `tag:ci` reaches the app VMs' sshd, and only this repo's deploy key logs in there.
- **The gate never prints a failed `compose config`.** compose-go quotes the offending `.env` line in a dotenv parse error, and
  that output reached the job log; the gate prints only `required variable … is missing a value` lines and a fixed message.
- **The edge cannot count on its own reserved IP.** Since 2026-12-24 `verify`'s STUN capture shows the edge's request to it
  arrive and be answered, and the answer not come back from DigitalOcean's network. It began twice with a cloud-firewall
  update, and a reboot cleared it once; why is unknown. The internet is not affected. All 16 public probes were red on
  2026-12-26, so Gatus gets those names from `extra_hosts`; Docker then drops the host's `/etc/hosts` from the container.
  Beszel's login failed the same way from 2026-12-29 (`Failed to fetch OAuth2 token`, after 30 s: its token request to Authelia's
  public name timed out), so the hub gets that name from `extra_hosts` too.
- **Gatus follows redirects unless `ignore-redirect: true`.** A UI probe behind an auth redirect reported the login page's 200;
  every tailnet probe sets it; the xstockstrat UI probes hit `/trader/api/health` and also check `[BODY].status == ok`.
- **The UI health path is the one UI route public on prod.** Gatus probes `xstockstrat[-staging].<domain>/trader/api/health` through Caddy so a
  Caddy or certificate fault shows up that the VM-direct (`*.ts.`) probes cannot see. Prod's `public_routes` therefore routes exactly
  `GET|HEAD /trader/api/health` to the UI; every other `/trader` path stays 404 there (`scripts/caddy-routing-test.sh`).
- **The Proxmox toolkit only touches what it marked.** Guests carry the `pve-setup` tag, backup jobs the `pve-setup-` id
  prefix, users the comment `created by pve-setup`; status shows them and undo removes only them, behind a typed
  confirmation. Config restore applies only the files the toolkit itself wrote: cluster config, network and fstab
  are verified and planned but never applied (a wrong `/etc/pve` or `interfaces` file takes effect at once).
- **The Proxmox host joins as `pve` with Tailscale DNS off.** The edge probes `pve.ts.<domain>:8006` and names its heartbeat for
  `pve`; MagicDNS would rewrite `/etc/resolv.conf`, which apt and the guests depend on. With DNS off the heartbeat cannot resolve
  `status.private.<domain>`, so its curl config pins the edge's tailnet IP.
- **The SSH hardening is judged by `sshd -T`, not by the file it wrote.** sshd takes the first value it sees and includes
  `sshd_config.d/*.conf` in name order, so an earlier-sorted drop-in can silently win. `sshd -T` prints `without-password`
  for `prohibit-password`, so both spellings count. A failed `sshd -t` removes the drop-in again, because the next start
  would otherwise fail.
- **`authorized_keys` is appended to in place.** On Proxmox it is a symlink into `/etc/pve`; the toolkit's file writer
  replaces files, which would turn the symlink into a regular file and leave the cluster copy stale.
- **Password SSH is disabled behind a typed proof and an automatic revert.** A lockout on a remote-only host costs a trip to
  the box, so `ssh-harden` arms a transient `systemd-run` timer (no `at` dependency) that removes the drop-in after
  10 minutes unless `ssh-harden-keep` stops it.
- **Two SSH keys, agent forwarding off.** The owner keeps keys in the 1Password SSH agent, which is desktop-only and can be locked or
  unavailable, so a remote-only host needs a second key that does not depend on it (the gate checks for two). The drop-in forbids agent
  forwarding so a mistaken `ssh -A` cannot expose the 1Password keys to root on the host. A client that offers every agent key hits
  `MaxAuthTries` (6), so the proof commands use `IdentitiesOnly` with the public key file.
- **App-deploy secrets come from 1Password first and fall back to GitHub secrets.** One service account per app and environment
  vault (its vaults are fixed at creation), its token the only secret in the GitHub environment. The edge's own workflows keep
  GitHub secrets and SOPS, so rule 3 is unchanged. Workload Identity (v5, public preview) was not used: it still needs a GitHub
  secret and loads every variable of a 1Password Environment, with no per-item references or `ssh-format`.
- **The firewall's automatic revert restores the previous `cluster.fw`, it does not stop the firewall.** A timer that only runs
  `pve-firewall stop` would leave the host unfiltered and with no record of what was there; the toolkit saves the rules from before
  its first change (a later run keeps that first copy, and a hand edit since counts as a new original) and a transient `systemd-run`
  timer writes them back. `/etc/pve` is pmxcfs: files there are rewritten in place (no rename, no chmod, no symlink), and
  `pve-firewall compile` runs before the restart so a rule file that does not parse never reaches the running firewall.
- **`config.db` goes into a config backup only encrypted, and a restore never applies it.** It holds the whole cluster config
  including secrets, so the archive that carries it is `age`-encrypted to recipients the owner supplies, and the unattended timer
  refuses to run without them. It is copied with SQLite's online backup API so a running `pve-cluster` cannot tear it. A copy never
  equals the live file byte for byte, so the restore plan marks it "rebuild only" instead of reporting a permanent difference.
- **The Proxmox heartbeat reports health, not liveness.** It pushes `success=false&error=…` when `zpool status -x`, the NVMe SMART
  status or pool capacity (≥ 85%) fail, and an unreadable pool counts as a failure, so a check that stops working cannot look
  healthy. The token is in a 0600 curl `-K` file because argv is world-readable in `/proc`.
- **The DB heartbeat is installed into the container with `pct`, and reports health, not just liveness.** The host that must be
  watched is a guest, so the Proxmox toolkit pushes the script, units and a 0600 token file in with `pct push`: `pct exec` arguments
  are visible in the host's process list, a file is not. The token is staged on tmpfs and removed even when the plan fails. The checks
  are `pg_isready` on PostgreSQL and PgBouncer, the pgBackRest TLS port and the data disk; an unreadable disk is a failure so a broken
  check cannot look healthy. The address the checks use is asked, not assumed, because the services may listen only on the tailnet address.
- **The DB host is configured by Ansible over the tailnet from `tag:ci`, in two stages.** The container has no tailnet or deploy user
  when it is born, so a root bootstrap over the LAN (users, sshd, pinned Tailscale, join with a `tag:db` key from the environment)
  precedes the `db-host` workflow. The cost: `tag:ci`, which xstockstrat's deploys also use, can SSH to the DB host as a user with
  passwordless sudo. `tag:deploy` would narrow it. The owner's own login (`admin_user`, key only, passwordless sudo because the container has no
  console password) is created too, so manual work does not depend on the CI key. PostgreSQL's passwords are set only when a login with the SOPS value fails, and
  PgBouncer's user list is built from PostgreSQL's own SCRAM verifiers, so no cleartext reaches PgBouncer or the repo.
- **Archiving follows the stanza.** `archive_command` against a missing stanza fails forever and WAL fills the data disk, and `stanza-create`
  needs PostgreSQL running, so the first `db-host` run cannot archive. Mechanism: `roles/db_host/tasks/archive.yml`; the edge's backup
  timers are skipped, not failed, until the stanza exists.
- **The database TLS CA is not the pgBackRest CA.** A client cert from the pgBackRest CA must never open a SQL connection and a database
  server cert must never authenticate to the backup channel. The pull direction's extra certs (DB server, edge client) do come from the
  pgBackRest CA. `init_secrets.py --fill-missing` creates each set whole and refuses a partial one.
- **Two administrative roles: `admin` is read-only, `superadmin` is a superuser.** Routine inspection and automation should not be able to drop
  production data, but manual repairs and restores need a superuser. `superadmin` is reachable only by `hostssl` from named devices, has no
  PgBouncer entry and 3 connections; it is a network-reachable superuser guarded by a password and a source address, which the owner chose
  over `ssh` + `sudo -u postgres psql` alone. Leave `db_superadmin_tailnet_hosts` empty to keep it local-only.
- **The edge pushes a heartbeat after each pgBackRest backup.** `OnFailure` only fires when the unit runs and fails; a timer that never fires
  (disabled, edge down, stanza missing) is silent. A Gatus external endpoint (`edge_pgbackrest-backup`, 26 h) turns that silence into an
  alert, as `nightly-backup` does for headscale. The token is passed to curl on stdin (argv is world-readable) by a root-run `ExecStartPost=+`.
  A Gatus outage right after a good backup marks the unit failed and notifies; that is the same trade as `edge-backup.service`.
- **Owner roles get `idle_in_transaction_session_timeout = 10min` and no `statement_timeout`.** A leaked transaction holds locks and pins
  vacuum, and 90 connections is not many to lose; a statement timeout would also apply to the migrator (same role) and to long bar scans.
- **PgBouncer entries do not force `user=`.** With SCRAM verifiers in `userlist.txt`, a forced user makes the server login fail (`wrong password type`); passing
  the client's SCRAM keys through works. Isolation is the role's `CONNECT` grant and its `pg_hba` line, tested with both roles against both databases.
- **Connection sizing follows the 3 GiB, 2-core container.** Worst case per environment: the 8 direct pool connections (ledger 2, identity 2,
  config 2, notify 1, ui 1) doubled by a rolling deploy, 2 for the migrator, and 1 PgBouncer pool of 20 = 38, so each role is limited to 40.
  Both environments deploy together (the daily promotion): 2 x 40 + admin 3 + superadmin 3 + 3 reserved slots = 89, so `max_connections` is 90 (the
  playbook asserts it). The build guide's 100 would not fit in memory with swap off: roughly 10 MB per backend plus two `work_mem` nodes is 26 MB, so
  70 x 26 MB + 768 MB of `shared_buffers` was about 2.5 GiB of 3 (an estimate, not measured). On 2026-11-16 the owner raised `max_connections` to 90
  with the pool at 20 and role limits at 40, accepting a worst-case estimate of about 3.04 GiB (over the 3 GiB container, no swap) because the container
  is measured at about 10% of memory with sustained low load; after deploying, check `free -m` and the PVE host's OOM journal, and lower these if memory grows. Three autovacuum workers
  at the 256 MB `maintenance_work_mem` could add 768 MB, so `autovacuum_work_mem` is 64 MB. The pool was doubled from 5 to 10 by the
  owner on 2026-11-15 with the container measured at about 10% of memory and CPU: the six pooled xstockstrat services share one pool, so
  marketdata's bars fetches (`max_concurrent_bars_fetches`, bounded to [1, 5]) and concurrent ingest backfill jobs contended for 5. Raise nothing further before measuring.
- **Traps:** a Debian LXC without a UTF-8 locale creates a `SQL_ASCII` cluster, so `createcluster.d` forces `--encoding=UTF8`;
  PostgreSQL and PgBouncer bind the tailnet address, which tailscaled brings up after boot, so their units wait for it
  (`wait-tailnet-ip`); a `postgres` login with `ALTER ROLE … PASSWORD` can log the statement on error, so it sets
  `log_min_error_statement = panic` first.
- **Kernel pin changes are followed by `proxmox-boot-tool refresh`.** The Proxmox Host Bootloader page says the ESPs must be
  synchronised after setting or clearing a pin on systems that use proxmox-boot-tool; the runbook's 5.4 steps leave it out, so
  the toolkit's `update` note includes it.
- **The `op` CLI is preinstalled and pinned.** `load-secrets-action` downloads "latest" from `cache.agilebits.com` with no checksum
  when no `op` is on the runner. The template installs a checksum-pinned `op` first (version and signature recorded in
  `docs/versions.md`), which also makes the action skip its own download. Loaded values stay step outputs (`export-env: false`).
- **A tailnet deploy re-applies the users role.** `bootstrap-users.yml` probes the `deploy` user and falls back to root only when
  it cannot log in, so it is safe on a configured edge. Without it in the tailnet run, a rotated `admin_console_password_hash`
  never reached the host and the admin user could not `sudo` (the first rotation, #34, had no effect).
- **PgBouncer is restarted before the verification step.** apt starts it on the package default (loopback only); the restart that
  applies `listen_addr` was a handler, which runs at the end of the play, after `verify.yml` had already failed on
  `<tailnet IP>:6432`. A failed run drops its notified handlers and the next run sees an unchanged file, so a plain re-run failed
  the same way. `pgbouncer.yml` now checks the tailnet listener itself (a closed port notifies the restart, so a host already in that state heals on the next run) and ends with `flush_handlers`.
- **The edge resolves the database and backup hosts through `/etc/hosts`.** The edge runs `--accept-dns=false`, so `pg1-host` (the name on the
  database host's pgBackRest certificate) did not resolve and `stanza-create` aborted. The pgbackrest_repo role reads `db`'s tailnet
  IPv4 from headscale on every deploy and writes it to the edge's `/etc/hosts`. If the address ever changes, backups fail until the next deploy.
  The backup role does the same for `backup`: the nightly `rsync` over ssh died with "Could not resolve hostname backup.ts…" (verify run 39),
  and it fails the same way while `backup` is not a registered tailnet node (the deploy then says so).
- **cloud-init rewrites `/etc/hosts` on every boot of a guest with `manage_etc_hosts`.** The 2026-12-22 reboot dropped the hub's line on
  `backup` (`--accept-dns=false`), and its Beszel agent logged "no such host" until the next converge. The beszel_agent role writes the line to
  `/etc/cloud/templates/hosts.debian.tmpl` as well.
- **The backup host is a Proxmox VM on a quota-bound stopgap dataset, and it prunes itself.** No SATA disk was free (only an M.2 slot and
  OCuLink), so the archive disk is a 16G vdisk on `rpool/data/backup-stopgap` (quota 20G; a 20G image inside a 20G quota would fail when full).
  That shares the Proxmox pool's failure domain; it still leaves the droplet (7 days in `/var/backups/edge`) as the independent copy, and `qm disk move`
  onto a dedicated disk changes nothing else. The edge's key is forced to `rrsync -wo`, so it cannot delete: retention lives on the VM
  (`edge-backup-prune`, 14 days) with a floor of the newest 14 archives (7 days at two backups a day), because an age-only rule would empty the directory after 14 days
  of silence from the edge. The host key is pinned (`StrictHostKeyChecking=yes`), so a rebuilt VM needs its new key in `backup_host_known_hosts`. The
  pgBackRest repository is not copied to this host; it lives only on the edge.
- **`pve-setup.py vm-create` cannot make a disk smaller than its template.** The Disk size prompt runs `qm resize`, which only grows; the
  template `tpl-debian13` is 32G, so answering 8G failed after the clone, the config and the tags had already succeeded. Keep the clone
  and skip the resize (the plan's offered undo destroys a good VM), or answer at least the template's size (the default is 40G).
- **App VMs run CPU type `host`.** `qm create` without `--cpu` gives `kvm64` ("Common KVM processor"), which has no SSE4.2,
  POPCNT or SSSE3. NumPy 2.4 needs x86-64-v2 and raises `RuntimeError: NumPy was built with baseline optimizations`, so the
  xstockstrat `indicators`, `analysis` and `ingest` containers crash-looped and the compose `--wait` rolled the release back.
  `pve-setup.py vm-template` now sets `--cpu host`; `host` blocks live migration between different CPUs, which a single node does not need.
- **The app-deploy gate prunes images, not just release directories.** Docker on the app VMs uses the containerd image store and every
  deploy pulled ~13 new image digests that nothing removed; `/var/lib/containerd` reached 37 GB (468 images, 13 in use), the 40G root
  filled, and every deploy failed with the misleading `install: cannot change permissions of '/opt/<app>/releases/<rel>'`. After a healthy
  `up`, `prune_images` removes digest-pinned local images of repositories that a kept release names, unless the newest `image_keep` (2)
  releases, `current` or the previous release name that digest; a rollback reaches only those, older releases re-pull from GHCR. An empty keep set removes nothing; in-use images survive because `docker image rm` refuses them.
- **The Caddy builder image's Go does not follow Caddy's patch releases.** `caddy:<ver>-builder` bundles whatever Go its tag was cut with
  (1.26.5 even in 2.11.9), and `xcaddy` compiles that Go's stdlib into the binary, so bumping `caddy_builder_image` alone left six HIGH
  stdlib findings in the shipped Caddy. The build now sets `GOTOOLCHAIN` to `caddy_go_toolchain`; Go downloads and checksum-verifies that
  toolchain at build time, so the build needs the Go module proxy. The `edge-caddy` tag is `caddy_version-<ratelimit commit>`, so a change to
  `caddy_go_toolchain` alone does not change the tag: bump `caddy_version` or build with `--no-cache` for the new toolchain to take effect.
- **ntfy upgrades are one-way without a manual step.** v2.31.1 moved the message database schema from 16 to 17 and v2.32.0 records the
  oldest schema each version still reads; going back to an older ntfy needs `UPDATE schema_version SET version = <n>` first (the v2.31.1
  release notes give the statement). Daily usage counters also restart at the v2.38.0 upgrade, which only matters with visitor limits.
- **Check mode skips a `command`, `shell` or `script` task and still registers a result with empty output** (ansible-core
  2.22): a later `stdout_lines[1]` or `from_json` then fails, and a tenant fails into its rescue, so a plan reads as a broken
  edge. A plan is supported for `site.yml` only. `scripts/check-mode-test.py` walks `site.yml`, the playbooks it imports
  from `playbooks/` (`instance-check.yml` first), their `vars_files`, `playbooks/group_vars/`, the instance's inventory
  with its `group_vars`/`host_vars` and its tenant registry (resolved by `scripts/instance.py`), and every role they reach (`roles:`, `include_role`/`import_role`, `meta/main.yml`
  or `meta/main.yaml` dependencies) with its `tasks/`, `handlers/`, `defaults/`, `vars/` and `templates/` files and the task
  files included by path, and fails closed on:
  - `ansible.cfg` with any section, key or value other than the ones listed in the test;
  - a directory under `playbooks/`, a directory named `roles` outside `roles/`, or a file Ansible may load that is not
    `.yml`/`.yaml`, or that is templated, missing, or outside the repository (a playbook: outside `playbooks/`);
  - a file in a reached role outside `tasks/`, `handlers/`, `defaults/`, `vars/`, `meta/`, `templates/` and `files/`, or
    under `filter_plugins/`, that is not on the reviewed code list (only `*.pyc` is skipped); and, in each reviewed file
    and every repo-local module it imports, an import outside that file's allow-list or a write, `os`, `subprocess`,
    `socket`, `shutil`, `importlib`, `eval`/`exec`/`__import__` outside the functions the list names (checked on the AST).
    That rule is a deny-list: it catches accidental and plain additions, not deliberately obfuscated code, which review
    must catch;
  - a `lookup`, `query`, `q` or `with_<plugin>` whose plugin is not on the read-only list or not a literal: in every YAML
    string the walk reads (task values and conditions, play keywords, `vars_files` and role `defaults`/`vars` files) it is
    found lexically, as the word followed by `(`, however Ansible evaluates the string; in role templates, by Jinja's parser;
  - a role dependency carrying more than its name; a templated module name, key, `register` or loop variable; a condition
    that is not one expression;
  - `check_mode` false in any spelling and not on the reviewed read-only list, templated, or set on a play, role entry or
    block or nested in a keyword; `ansible_check_mode` set as a variable, by `register`, `loop_control`, `vars_prompt`,
    `include_vars` or `key=value`; a duplicate task name beside a reviewed or `check_mode` task;
  - a command-type task (a module name ending in `command`, `shell`, `raw` or `script`, also through
    `action`/`local_action`) neither on the list nor guarded by `not ansible_check_mode` as a top-level `and` operand,
    except its two listed `creates:` tasks; a `Would run: <task>` debug not gated the same way on `ansible_check_mode`.

  In the playbooks' `group_vars` and the instance's inventory and registry, a lookup, `ansible_check_mode` or `check_mode`
  fails by the same rules, and so does a file there that is not `.yml`/`.yaml`. A symlinked directory under the playbooks'
  `group_vars` or the instance's inventory, tenants or policy fails by name (the walk does not follow it, Ansible does), and
  a symlinked file is read only when it resolves inside the instance or the repository. Those files load with `!vault` and
  `!unsafe` scalars kept opaque, as neither is templated (ciphertext, and a value Ansible never evaluates); any other tag,
  a second YAML document or an inventory `plugin:` fails. Outside the walk, and so trusted: the
  operator's shell and the workflow's `ANSIBLE_*` variables, `-e` extra vars, the values in SOPS files, the tenant
  manifests (read by the model in Python, not templated by Ansible), and the pinned collections (runbook: `recovery.md`
  § Plan a deploy).

- **A platform tag without its GitHub release leaves `releases/latest` behind.** The config template's weekly `refresh` job
  copies `examples/instance` from the platform's `releases/latest`, not from the newest tag. A tag pushed by hand and
  released later let a refresh copy the previous version's example into the template, and its `check-instance` failed
  against the callers' newer pins. Release only through the platform's `release` workflow, which creates the tag and the
  release in one call once CI Gate is green on `main`; never push a `v*` tag by hand.

- **A GitHub runner may hold `127.0.0.2:443`.** Some `ubuntu-24.04` runners run `outbound-proxy` there, and Linux then
  refuses a wildcard `:443` bind, so a host-network Caddy never starts. Every test that starts one
  (`caddy-routing-test`, `tenant-stack-test`'s Core) passes `caddy_test_bind=127.0.0.1`, which renders `default_bind`;
  production never sets it and still listens on every address.
- **The cache actions' glob refuses a path with `..` in it.** `actions/cache` and `setup-python`'s `cache-dependency-path`
  fail on `Relative pathing '.' and '..' is not allowed`, and a relative path is read from the workspace, where the
  platform is at the root in its own CI and in `platform/` for a caller. The `setup` action therefore resolves its
  repository's root in a first shell step (`cd "$GITHUB_ACTION_PATH/../../.."`, then `$PWD`) and hands that to both;
  the collections' key is `requirements.yml`'s hash from the same step. A warm cache skips Galaxy entirely.
- **Galaxy can be down for a day, and a job without a warm collections cache cannot run.** `galaxy.ansible.com` answered
  503 from 2026-12-26 16:25 UTC into the next day (maintenance, no estimate). `scripts/install-collections.sh` therefore
  falls back, after its three Galaxy attempts, to `requirements-git.yml`: the same versions at their release commits in
  the collections' GitHub repositories, installed with `--no-deps` because dependency resolution asks Galaxy.
  `scripts/collections-installed.py` then fails the install unless `collections/` holds every `requirements.yml` pin at
  that version. A collection bump changes both files (`callers-test.py` fails until they agree), and a new
  dependency of a collection must be added to `requirements-git.yml` by hand. A git build is not Galaxy's tarball byte
  for byte, and the cache keeps whichever was installed under the one key.
- **`no_log` does not keep a templating error out of the log.** A value that fails to resolve inside a `no_log` task (a secret
  key the SOPS file does not hold) censors the result, but Ansible's `[ERROR]` trace still quotes the inventory lines
  around the expression, so a recipient written beside a key lands in the public deploy log. `roles/usage_report` first
  asserts each value it writes `is defined`, which fails naming only the key, and reads no other key;
  `scripts/edge-usage-test.py` reproduces both.
- **Trivy exits 1 both for a finding (`--exit-code 1`) and for a scan that could not run.** A gate on its exit code
  cannot tell "vulnerable" from "not scanned", and a clean report of an image in which it found no package looks like a
  pass. `scripts/image-scan.sh` never passes `--exit-code`; `scripts/image_scan.py` decides from the JSON reports, and an
  image without a report that names at least one package set fails the run whatever the gate says.

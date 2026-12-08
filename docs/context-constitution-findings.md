# homelab-edge — Constitution Findings

Defects and drift surfaced by `/context-constitution` (context-forge) on 2026-11-15; last refreshed 2026-12-02 from branch
`ccr-0ad176f2-oqusnc` at commit `77aefe1` while deriving the constitution. These are for triage,
not governance: a defect is not a rule. This log is maintained (**CF-N12**): `/context-constitution refresh` re-verifies
every open row and retires the rows that no longer reproduce to `## Resolved`.

## Documentation that lies (docs claim behavior the code lacks)

- `docs/decisions.md` § Known traps — "**The UI health path is the one UI route public on prod** … every other `/trader` path stays 404 there" (found 2026-12-02): both sites have `ui_public: true` (`inventories/prod/group_vars/all/main.yml#edge_sites`) and `roles/stack/templates/Caddyfile.j2` serves the whole UI in that branch; the host is `.public.<domain>`, not `xstockstrat[-staging].<domain>`. Action: correct the trap.
- `docs/decisions.md` — "**Rate-limit zone names are global across sites** … (`xstockstrat_`, `xstockstrat-staging_`, `webhooks-mcp_`)" (found 2026-12-02; regression of a row resolved 2026-11-15): the real prefixes are `xstockstrat-portal_` and `xstockstrat-staging-portal_` (`main.yml#edge_sites` `name`, passed into `Caddyfile.j2`'s `public_routes`); `webhooks-mcp_` is correct. Action: correct the examples.
- `docs/decisions.md` — "**Staging is a public name on 443…**" (found 2026-12-02): "Staging is now `xstockstrat-staging.<domain>`" should be `.public.<domain>` (`main.yml#staging_public_hostname`), and "prod's `@tailnet` handler" no longer exists (`scripts/portal-zones-test.py` asserts `@tailnet remote_ip` is absent). Its cross-reference "see 'Staging is `xstockstrat-staging.public.<domain>`' above" names an entry title that no longer exists. Action: correct the trap.
- `docs/decisions.md` — "**A route name cannot equal a node's MagicDNS name** … The edge-facing name is `xstockstrat-staging-ui`" (found 2026-12-02): no such route or name exists (only the Gatus probe labels `xstockstrat-staging-ui-vm` / `-ui-public`); the edge-facing name is `xstockstrat-staging.public.<domain>`. EDGE-14 cites this trap. Action: correct the trap.

## Latent bugs (looks broken, not merely non-obvious)

_None open._

## Dead / orphaned code

- `edge_sites[].kind` (`instance/inventory/group_vars/all/main.yml`): since webhooks-mcp became a tenant and the `bearer_mcp` kind went
  with it, every entry is `kind: app` and no role or template reads the field; only `scripts/portal-zones-test.py` and the twin site
  in `scripts/caddy-routing-test.sh` do. Drop it, or keep it as the discriminator for a later kind? Kept by stage 1's
  clean-up: dropping it edits the owner's inventory, and stage 3 reshapes `edge_sites`. Status: **open** (owner).
- `roles/stack/templates/Caddyfile.j2` — the `{% else %}` branch of the app body ("Internet: MCP endpoint + Claude.ai OAuth login only") is unreachable with the current inventory, since both sites are `ui_public: true` (found 2026-12-02). Whether `scripts/caddy-routing-test.sh` renders a non-`ui_public` twin was not confirmed.
- `scripts/tenant_model.py#bump_matrix`, the `bump-matrix` CLI and the registry fields `source` / `images.*.repository` have no production consumer (found 2026-12-02; scar `1253425`): no workflow calls it, the three hand-written `bump-*.yml` workflows still hard-code the same data, and `scripts/tenant-manifest-test.py#test_the_bump_matrix_is_what_the_three_bump_workflows_hard_code` compares the matrix to a literal in the test, not to the workflow files. The runbook is honest about it; the drift risk is workflow ↔ registry.

## Open questions (unresolved *why* — needs a maintainer)

- `roles/stack/templates/Caddyfile.j2#log default` excludes logger `http.log.error.private_zone`, tied by name to the
  `*.private` site's `log private_zone`. Should a rename be guarded beyond the canary in `caddy-routing-test.sh`? Status: **open**. **Narrowed 2026-12-02:** the coupling is wider: `log default` (`exclude`) and `log redacted_requests` (`include`) each carry the same three names — `http.log.error.private_zone`, `http.log.error.public_zone`, `http.handlers.reverse_proxy` — tied to the site loggers `log public_zone` / `log private_zone`; editing one list and not the other leaks or drops unredacted lines.
- Open markers: `TODO(verify)` ×2 (Anthropic egress allowlist: `roles/stack/templates/Caddyfile.j2`,
  `docs/decisions.md`). Status: **open** (owner-only, per `CLAUDE.md`). The `TODO(provide)` on
  `inventories/prod/group_vars/all/main.yml#backup_host_known_hosts` is resolved: the backup VM's host key is pinned. **Narrowed 2026-12-02:** now five sites / four distinct markers and zero `TODO(provide)`: (1) Anthropic egress allowlist — `roles/stack/templates/Caddyfile.j2` and `docs/decisions.md`; (2) verify fail-closed — `.github/workflows/platform-verify.yml` (**resolved 2026-12-08**: the check went to Gatus, `docs/decisions.md`); (3) `docs/decisions.md` (VAPID subject on a real iPhone); (4) `instance/docs/runbooks/sso.md` (JWKS `kid` refetch at each app's cutover).
- `.github/workflows/platform-verify.yml` ("Targets") hard-codes the tenant labels (`commsgun`, `happybaby`) and core labels, duplicating the registry `label`s and `main.yml` hostname vars — a label change passes CI and fails only the next verify run (found 2026-12-02); should verify read them from the inventory? — status: **resolved 2026-12-08**: `scripts/verify-external.py` reads `edge_sites` and the tenant model
- pgBackRest edge/DB version equality is documented (`docs/runbooks/db-host.md`, the task name in `roles/pgbackrest_repo/tasks/main.yml`) but asserted nowhere; the values currently agree (found 2026-12-02) — add an assert? — status: **open**

## Dismissed (won't fix)

| What the docs say / issue | Evidence (was) | Resolved | How confirmed |
|---|---|---|---|
| `CLAUDE.md#Context Guide`: "cross-repo contracts C1–C8" | webhooks-mcp `docs/contracts.md` ("C9") | 2026-11-15 | Context Guide now says C1–C9 (step-3 refresh); webhooks-mcp `docs/contracts.md` lists C1–C9 |
| The registry-loop form of `scripts/secret_keys.py` (`REGISTRY_LOOP`) has no production user | `scripts/secret_keys.py` (`REGISTRY_LOOP`) | 2026-12-02 | Not dead: `roles/stack/templates/authelia-config.yml.j2` loops `{% for client in authelia_oidc_clients %}` over `edge_secrets[client.key]`, and without the form `used_keys()` loses `authelia_client_secret_xstockstrat_web_pbkdf2` and `authelia_client_secret_xstockstrat_staging_web_pbkdf2`. `secrets-keys-test.py` (`Repository`) now asserts both |

## Resolved

Fixed on branch `claude/fix-constitution-findings`; checks run locally on 2026-11-15.

| What the docs say / issue | Evidence (was) | Resolved | How confirmed |
|---|---|---|---|
| verify asserted `GET /trader/api/health` → 404 on prod; Caddy routes it to the UI (200) | `.github/workflows/verify.yml` (`for p in … /trader/api/health …`) | 2026-11-15 | verify now expects 200 for that path only; `/`, `/anything-else`, `/agent/api/tools`, `/trader`, `/api/health` stay 404. Run 46 (2026-11-14) failed on exactly this step (`GET /trader/api/health -> 502`, app offline); #45 failed earlier on the STUN timeout and #41 on the nmap `apt` install; #38–40 and #42–44 were not inspected. Not re-run live (out of scope) |
| The `bearer_mcp` rate-limit zone was the bare `{{ site.limits }}` | `roles/stack/templates/Caddyfile.j2` (`zone {{ site.limits }}`) | 2026-11-15 | Now `{{ site.name }}_{{ site.limits }}` (renders `webhooks-mcp_webhooks_mcp`). New `caddy-routing-test.sh` check adapts the Caddyfile plus a twin `bearer_mcp` site and fails on a shared zone: FAIL (`webhooks_mcp`) with the old line, PASS (14 zones) with the fix; full run 97 PASS / 0 FAIL |
| Tailnet Gatus probes omitted `[CERTIFICATE_EXPIRATION]`; staging ingest `:8443` had no probe | `roles/stack/templates/gatus-config.yaml.j2` (`x-tailnet`) | 2026-11-15 | `webhooks-ingest` (on the `*.ts` wildcard) asserts `[CERTIFICATE_EXPIRATION] > 336h`; new `webhooks-ingest-staging` probes `https://webhooks.<ts>:8443/healthz`. `gatus-config-test.py` covers both (16 tests OK) |
| Nothing kept `templates/app-deploy/deploy.yml` tailscale pins in step with `versions.yml` | `scripts/app-deploy-template-test.py` | 2026-11-15 | `test_tailscale_matches_the_edge_pins` compares `TAILSCALE_VERSION`/`TAILSCALE_SHA256` with `tailscale_package_version`/`tailscale_tgz_amd64_sha256`; fails on a drifted version (checked with 1.98.9), passes on main's values |
| `versions.yml#headscale_version` was read by nothing | `inventories/prod/group_vars/all/versions.yml` | 2026-11-15 | Removed; `headscale_image` (tag + digest) is the only pin, reason recorded in `docs/versions.md` (headscale row). grep: no consumer before or after; `policy-test.sh` (reads `headscale_image`) passes |
| decisions.md: `public_routes` zone prefixes `prod_`, `staging_` | `docs/decisions.md` (Rate-limit zone names are global) | 2026-11-15 | Doc now names the `site.name` prefixes (`xstockstrat_`, `xstockstrat-staging_`, `webhooks-mcp_`); the `webhooks_mcp` zone mention updated too |
| decisions.md "two dead-man heartbeats"; alerts.md listed 3 | `docs/decisions.md` (Monitoring), `docs/runbooks/alerts.md` | 2026-11-15 | Both list the four `external-endpoints` (Proxmox, DB host, nightly backup, pgBackRest), matching `gatus-config-test.py#test_heartbeats_are_unchanged`; alerts.md also lists `webhooks-ingest-staging` |
| decisions.md: deploy probes "hs, xstockstrat, `*.ts`" | `docs/decisions.md` (`caddy reload` keeps ACME jobs) | 2026-11-15 | Doc now says hs, every `edge_sites` hostname, `*.ts`, matching `_cert_check` in `roles/stack/tasks/main.yml` |
| README repository map incomplete | `README.md#Repository map` | 2026-11-15 | Adds `app-host`, `db-host`, `playbooks/app.yml`, `db.yml`, `diag-boot.yml`, and the Gatus and commsgun templates; checked against `ls playbooks roles/stack/templates .github/workflows` |
| `policy.hujson` said the app VMs reach their own public hostname through split-horizon | `policy/policy.hujson` ("App -> edge") | 2026-11-19 | Comment now says those calls resolve publicly; `getent hosts xstockstrat.<domain>` on the staging VM returned the reserved IPv4 (2026-11-18). Behaviour unchanged; whether to route them over the tailnet is a phase-2 decision |
| `ci.yml` step and `workflow-push-test.py` docstring said "App token" | `.github/workflows/ci.yml`, `scripts/workflow-push-test.py` | 2026-11-15 | Both say the `PUSH_TOKEN` PAT; `workflow-push-test.py` 10 tests OK |
| `docs/versions.md#Dependabot` and `bump_image_pin.py` docstring omitted commsgun | `docs/versions.md`, `scripts/bump_image_pin.py` | 2026-11-15 | Both name `bump-commsgun`; `bump-image-pin-test.py` 76 tests OK |
| `policy.hujson` comment "tailnet-only staging route" | `policy/policy.hujson` | 2026-11-15 | Comment now says the public staging route on 443; `policy-test.sh` passes |
| `versions.yml` header omitted the owner-image exemption | `inventories/prod/group_vars/all/versions.yml` header | 2026-11-15 | Header names the webhooks-mcp and commsgun exemption, as `docs/versions.md` does; no pin line touched (EDGE-01), yamllint OK |
| recovery.md: "the re-run reloads it" (Caddyfile) | `docs/runbooks/recovery.md#After a deploy that failed part-way` | 2026-11-15 | Reasoned from `roles/stack/tasks/main.yml`: on the re-run the template is unchanged (no `Reload caddy` notify), compose does not recreate Caddy for a bind-mounted file, and the hash check passes because the mounted directory already shows the new file, so nothing reloads it. Runbook now gives the `caddy reload` command; play unchanged. Not reproduced on a real failed run |

Fixed on branch `sdd/stage1-docs` (stage 1 clean-up); checks run locally on 2026-12-02.

| What the docs say / issue | Evidence (was) | Resolved | How confirmed |
|---|---|---|---|
| `scripts/tenant-snapshot.py` kept a reader for tenants hand-wired in `roles/stack` (`HAND_WIRED = ()`) | `scripts/tenant-snapshot.py` (`HAND_WIRED`, `capture_env`, `capture_compose`) | 2026-12-02 | Removed with its helpers: every edge tenant is migrated. A capture before and after the removal is byte-identical; `tenant-snapshot-test.py` OK |

- **Resolved 2026-12-02** — `.github/workflows/verify.yml` now emits a non-fatal `::warning … app check is temporarily non-fatal` under a `TODO(verify): restore fail-closed once xstockstrat runs`; the remainder is an open marker (below). *Was:* verify now requires `GET /trader/api/health` = 200, so the daily run also fails while the prod app is offline (run 46 saw 502), whereas `POST /agent` tolerates 502. Is "app down fails verify" intended, or should this path accept "not 404" like `/agent`? Status: **resolved 2026-12-08** (owner): app health is Gatus's; verify checks only what Caddy promises.

- **Resolved 2026-12-02** — fixed on `main` before this refresh merged (`5497d96`): `playbooks/site.yml#_tenant_inputs` now passes `sso_groups`, and the model refuses to build without every `CORE_INPUT_VARS` name. *Was:* `playbooks/site.yml#_tenant_inputs` omits `sso_groups`, so on the edge `scripts/tenant_model.py#build` runs `_check_groups(built, [])` and the core-group collision check never fires at deploy (found 2026-12-02). CI still catches a real collision because offline builds use the full inventory (`scripts/tenant-manifest-test.py#test_a_group_two_sources_would_produce_is_refused_naming_both`).

---
_Surfaced by context-forge. Open items above are defects to
action, not rules to keep — nothing the scan found is discarded (CF-N8); resolved and dismissed items
stay on record rather than being deleted (CF-N12). Re-run `/context-constitution refresh` to catch
newly-resolved rows and pick up new defects._

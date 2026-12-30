# Versions

Pins live in three files, each line read by its shape, not by a YAML parser (EDGE-01): `versions.yml` at the repo root (the core, rows below; shell reads it through `scripts/pin.sh` only), `roles/db_host/versions.yml` (the database host, rows under [Home](#home)) and the instance's `inventory/group_vars/all/tenant-versions.yml` (tenant images, rows in the instance's `docs/tenant-versions.md`). All core pins were at least two weeks old on 2026-10-14 (except the Caddy, Gatus and ntfy pins raised on 2026-11-22 for known CVEs, and headscale raised on 2026-12-08 for Tailscale 1.106 clients); container images are pinned by digest, binaries by checksum.

| Component | Pin | Why this one |
|---|---|---|
| Ubuntu | 26.04 LTS (`ubuntu-26-04-x64`) | your choice; Docker, Tailscale and PGDG all publish `resolute` packages |
| Droplet | `s-1vcpu-2gb-amd`, sfo3 | 2 GB RAM headroom, 50 GB disk (30 GB budget incl. ~15 GB pgBackRest); sfo3 is the closest region |
| headscale | v0.29.8 (`headscale_image`, tag + digest) | raised on 2026-12-08 over the two-week rule (released 2026-11-26), by the owner's decision: before 0.29.8 headscale sent each node its own capability version for every peer, so a Tailscale ≥ 1.106 client picked a WireGuard handshake its 1.98/1.104 peers do not speak and never connected (disco pings still passed) ([#3724](https://github.com/juanfont/headscale/pull/3724)); the owner's Android phone on 1.106.4 hit this. Also brings the 0.29.6/0.29.7 security releases. No DB migration and no CLI change since 0.29.4, so a rollback is the old tag. The image is the only pin: a separate `headscale_version` was read by nothing and could drift from the tag, so it was removed (2026-11-15) |
| tailscale (edge + runners) | 1.98.10 | newest client inside headscale 0.29.8's generated capability table (≤1.98); 0.29.8 rejects < 1.80 |
| Caddy | 2.11.9 (runtime and builder, tag + digest) | raised on 2026-11-22 over the two-week rule: 2.11.6's runtime image carried a critical `brotli-libs` CVE-2026-111497 and Go stdlib / `x/net` HIGH findings (Trivy scan of the pinned digests); 2.11.9 clears the critical and leaves 2 HIGH (`go-jose` v3 has no upstream fix, `x/net` 0.60) |
| Go toolchain for the Caddy build (`caddy_go_toolchain`) | go1.26.11 | the 2.11.9 builder image still bundles Go 1.26.5 (6 HIGH stdlib findings fixed in 1.26.10); `GOTOOLCHAIN` makes `xcaddy` compile with 1.26.11, fetched through the Go module proxy and verified against the checksum database |
| caddy-dns/desec | v1.1.0 | latest release |
| mholt/caddy-ratelimit | commit `5625512f` (2026-06-12) | only tag (v0.1.0) is from 2024; HEAD has been quiet for 4 months |
| Gatus | v5.38.0 | raised on 2026-11-22 over the two-week rule: v5.37.0 had 12 HIGH findings in its Go dependencies (`x/net`, `grpc`, `go-jose`, stdlib); v5.38.0 leaves 5 HIGH (Trivy). Checks, heartbeats and ntfy alerts are declared in the repo |
| ntfy | v2.38.1 | raised on 2026-11-22 over the two-week rule: v2.28.0 had 12 HIGH findings (openssl, musl, zlib, Go stdlib, `x/net`); v2.38.1 has none (Trivy) and is a security release for message templating. No config change needed: the declarative users, ACLs and tokens and the `/v1/health` check are unchanged since 2.28. The database schema moves 16 → 17, so a downgrade needs a manual `schema_version` reset |
| Authelia (`authelia_image`) | 4.39.28, tag + digest `bd97cff4…` | latest release (2026-09-17); the P0 spike validated and ran this digest. It migrates its storage on start, so the deploy backs up first and a rollback is a restore |
| Beszel hub (`beszel_hub_image`) | 0.21.2, tag + index digest `b0be90bd…` | monitoring hub/agent, 2026-12-21 spec. The digest is the multi-arch OCI index `HEAD /v2/henrygd/beszel/manifests/0.21.2` returned on 2026-12-21, the same form as the other image pins (its linux/amd64 child is `d436e1a3…`). The tag's commit is dated 2026-11-12 (release date itself not verified: GitHub API unavailable here), so it is over two weeks old. The hub only runs `CHECK_UPDATES=false`; it is bumped by hand with the agent, one version |
| Beszel agent (`beszel_agent_version`, `beszel_agent_sha256`) | 0.21.2, `beszel-agent_linux_amd64.tar.gz` sha256 `0359a4c3…6909` | monitoring hub/agent, 2026-12-21 spec. The checksum matches the release's `beszel_0.21.2_checksums.txt` (verified 2026-12-21). Same age as the hub. The agent is never self-updated (its `update` subcommand is never run); the backup host's agent is upgraded by hand (homelab-proxmox `docs/runbooks/home-side.md`) |
| lldap (`lldap_image`) | v0.6.3 rootless (`v0.6.3-alpine-rootless`), tag + digest `ba2c5093…` | latest release (2026-04-30); the rootless image (F10), run as uid 10001. Newer tags are dated `main` builds, not releases |
| Docker CE / CLI | 29.8.2 | 29.9.x under two weeks |
| containerd.io / compose / buildx | 2.3.6 / 5.5.1 / 0.37.1 | newest ≥ 2 weeks for 26.04 |
| Docker on the app VMs (Debian 13) | the same five releases, `~debian.13~trixie` builds (`docker_packages_debian13`) | one Docker version across edge and app hosts; all five are in Docker's trixie repository |
| pgBackRest | 2.59.2 (PGDG) | 2.59.3 under two weeks; **must equal the DB host's version** |
| `postgres` image for the app-VM DB probe (`db_probe_image`, the runbook and `scripts/usage-report-hub-test.py`) | 18.6-alpine, digest `10a5c69a…` | the DB host's major and minor (18.6, released 2026-08-13); Docker Hub lists only the current digest, the 2026-10-26 rebuild (base-image refresh), so the release is ≥ two weeks old but this digest is not |
| PGDG apt signing key (`pgdg_apt_key_sha256`) | `ACCC4CF8.asc`, sha256 `01440685…`, fingerprint `B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8` | pinned 2026-12-01 after deploy #88 failed on a TLS handshake timeout to www.postgresql.org: without a checksum `get_url` re-requests the key on every run; with one, a matching `/etc/apt/keyrings/pgdg.asc` returns `ok` with no request (ansible-core 2.22.0, `get_url`). Verified three ways: the file fetched fresh, `sha256sum` of the existing keyring on the edge and the DB host (all identical), and its fingerprint against keyserver.ubuntu.com (the PGDG wiki names the key `ACCC4CF8`). If PGDG re-publishes the file, a host without the key fails the checksum until this is bumped |
| Tailscale apt signing key (`tailscale_apt_key_sha256`) | `<release>.noarmor.gpg`, sha256 `3e03dacf…`, fingerprint `2596 A99E AAB3 3821 893C 0A79 458C A832 957F 5868` | pinned 2026-12-28: without a checksum `get_url` reported `changed` on every check-mode run of every tailnet host. The file is the same for Debian trixie and bookworm and Ubuntu noble and jammy (read from pkgs.tailscale.com that day); with the checksum a matching keyring file returns `ok` with no request |
| ansible-core | 2.22.0 | released 2026-11-02, newest ≥ 2 weeks |
| jsonschema (controller, `requirements.in`) | 4.26.0 | released 2026-01-07, the newest release; validates tenant manifests and the registry against `schemas/*.schema.json` (Draft 2020-12) in `scripts/tenant_model.py`. Its other dependencies (`attrs`, `rpds-py`, `jsonschema-specifications`) are pinned with hashes in the compiled `requirements.txt`, like ansible-core's ([Controller packages](#controller-packages)) |
| referencing (controller, `requirements.in`) | 0.37.0 | released 2025-10-13, the newest release, and what jsonschema 4.26.0 resolves `$ref` with; `scripts/tenant_model.py` imports it to refuse a declared schema whose `$ref` does not resolve |
| ldap3 (tests only, `requirements-dev.in`) | 2.9.1 | released 2021-07-18, the newest release (PyPI, checked 2026-12-02); the LDAP client with which `scripts/sso-stack-test.py` binds to the pinned lldap over verified LDAPS as a tenant's account (Task 9). Its one dependency, `pyasn1`, is pinned with hashes in the compiled `requirements-dev.txt` |
| collections | general 13.4.0, docker 5.3.0, posix 2.2.2, sops 2.4.0, crypto 3.4.0 | newest ≥ 2 weeks |
| sops | 3.13.3 | SSH-key age recipients need ≥ 3.10 |
| age (on edge) | Ubuntu archive 1.2.1 | supports ssh-ed25519 recipients |
| python3-yaml (on edge) | 6.0.3-1build1 (Ubuntu archive, resolute) | the candidate on the droplet (`apt-cache policy`, 2026-11-28); held and in the unattended-upgrades blacklist (EDGE-09); PyYAML for `scripts/sso_sync.py`, which the deploy runs on the edge |
| gitleaks (`scripts/install-gitleaks.sh`, run by `scripts/history-scan.sh`) | 8.30.1, linux_x64 tarball sha256 `551f6fc8…470eb` | tagged 2026-03-12, newest on 2026-12-04; the checksum matches the release's `gitleaks_8.30.1_checksums.txt` and a tarball hashed here. Chosen over git-secrets for its maintained rule set and `dir` scan of an export tree; `git-secret` encrypts files and scans nothing |
| actionlint (`scripts/lint-workflows.sh`) | 1.7.12, linux_amd64 tarball sha256 `8aca8db9…a3d8` | tagged 2026-03-31, the newest tag on 2026-12-22; the checksum is the one in the release's `actionlint_1.7.12_checksums.txt` and matched the tarball downloaded that day. It does not know `job.workflow_sha` and `job.workflow_repository`, which every reusable workflow here reads, so the script ignores exactly that finding; its shellcheck and pyflakes passes are off, because they would run whatever versions the runner ships |
| Trivy (`trivy_image`, `scripts/image-scan.sh`) | 0.77.0, tag + index digest `6c905f47…` | the newest tag on 2026-12-30, its image built on 2026-12-01, so past the two-week rule; the digest is the multi-arch index that `HEAD /v2/aquasecurity/trivy/manifests/0.77.0` returned that day. Chosen over dep-scan for images (`docs/decisions.md`, Design decisions). Its vulnerability database is downloaded on every run and is the one thing here that is not pinned: a scan against an old database misses the CVEs it exists to find |
| actions/checkout, setup-python | v7.0.1, v7.1.0 by commit | newest ≥ 2 weeks |
| actions/cache (`.github/actions/setup`) | v6.1.0 by commit | released 2026-06-26, the release GitHub marks latest on 2026-12-22 (`gh api repos/actions/cache/releases/latest`), its commit read with `gh api repos/actions/cache/commits/v6.1.0`; it keeps `collections/` between runs, keyed by the hash of `requirements.yml` |
| actions/upload-artifact, download-artifact | v7.0.2, v8.0.2 by commit | both released 2026-10-07, the newest releases on 2026-12-22 (`gh api repos/actions/<name>/releases`), each tag's commit read with `gh api repos/actions/<name>/commits/<tag>`; they carry the Caddy image from CI's `caddy-image` job to the jobs that load it, and upload-artifact records the tree a CI run passed (`scripts/ci-verdict.sh`) |

Ubuntu-archive packages (fail2ban, chrony, sqlite3, age, …) are pinned by the release and receive security updates
through unattended-upgrades. Third-party packages (Docker, Tailscale, pgBackRest) are pinned and `apt-mark hold`, and
unattended-upgrades is told not to touch them.

## Home

The home side's pins (the database host, the app-deploy template, Terraform) and the reason for each are in
homelab-proxmox's `playbooks/group_vars/all/pins.yml`.

## Tenant image bumps

`.github/workflows/bump-tenants.yml` runs daily (15:23 UTC) and from **Actions → bump-tenants → Run workflow**; it calls
`platform-bump-tenants.yml`, which holds the jobs. The first
job lists the tenants to bump with `python3 scripts/tenant_model.py bump-matrix`: every registry entry that names a
`source` and its images' `repository`. Then one job per tenant runs `scripts/bump-tenant.sh` on that tenant's branch
`bump/<tenant>`; the jobs run side by side, a tenant whose job fails or proposes nothing does not stop the others, and a
newer run cancels a running bump of the same tenant. A manual run takes two optional inputs:

- `tenant`: bump only this tenant, given by its exact registry name; empty bumps every tenant. Any other value fails
  the run before any bump: a well-formed name that is not in the matrix names the tenants it could bump, and a value
  that is not a tenant name at all (lowercase letters, digits and `-`) is refused as such, without the list.
- `digests`: pin these digests instead of the newest, as `<image>=sha256:<64 hex>` pairs joined by commas, where
  `<image>` is the image's key in the registry entry (`app` for webhooks-mcp, `api` and `ui` for commsgun and
  happybabytracker); an image not named gets its newest digest. It needs `tenant`: without one the run fails before any
  bump, because two tenants can have images with the same key.

The digest lookup supports ghcr.io only: the job of a tenant with an image on another registry fails, naming the tenant
and the image, and that tenant's pins are edited by hand. Each tenant's images must carry the same revision label, or
nothing is proposed for it; titles, branches and the rejected and already-proposed checks are as the instance's
`docs/tenant-versions.md` rows say.

**The manifest travels with the image.** When a bump knows the images' source commit (the
`org.opencontainers.image.revision` label), `scripts/vendor_manifest.py` fetches `platform-tenant.yml` at that commit from
`https://raw.githubusercontent.com/<source>/<commit>/platform-tenant.yml`, validates it against
`schemas/tenant-manifest.schema.json`, writes it to the registry's manifest path and sets the entry's `manifest` to
`{path, source, commit}`; the pull request carries the pins, the manifest and the registry, and says whether the manifest
changed. With no such file at that commit the bump proposes nothing (`<tenant> has no platform-tenant.yml at <commit>;
nothing proposed.`); an invalid one fails the tenant's job. An image with no revision label keeps the manifest in place. A label counts only as a full commit ID: 40 lowercase hex
characters, or 64 for a SHA-256 repository (the registry's `commit` takes either); anything else reads as no label.
A private source needs the optional secret `TENANT_READ_TOKEN` (read access to that repository), which the caller passes
with `secrets: inherit`.

## Controller packages

The runner's Python packages are two sets, each written by hand as exact pins in a `.in` file and compiled by pip-tools
into a `.txt` that pins every dependency with its hashes; both are installed with `pip install --require-hashes`.

- `requirements.in` → `requirements.txt`: what a deploy runs (ansible-core, jmespath, jsonschema, referencing, and bcrypt
  for the secrets bootstrap). The `setup` action installs it unless told otherwise, so a job that holds a deploy's
  secrets has no linter and no test package.
- `requirements-dev.in` → `requirements-dev.txt`: the same set, held to the versions `requirements.txt` compiled
  (`-c requirements.txt`), plus ldap3, ansible-lint and yamllint. The platform's CI installs it (`requirements: dev`).

To compile after editing a `.in`, on Python 3.13 (the runner's), the deploy's set first:

```
pip-compile --generate-hashes --output-file=requirements.txt --strip-extras requirements.in
pip-compile --generate-hashes --output-file=requirements-dev.txt --strip-extras requirements-dev.in
```

pip-compile keeps a version the `.txt` already holds, so only what the `.in` changed moves. The dependencies' versions
were first compiled on 2026-12-22 from the releases PyPI had on 2026-12-08, two weeks before, as for every other pin.

## Dependabot

`.github/dependabot.yml` proposes weekly bumps, each at least 14 days after release (`cooldown`), for the GitHub
Actions pins (`.github/workflows`, `.github/actions/setup`) and the controller packages (it edits a `.in` and runs
pip-compile for its `.txt`, hashes included, or moves a dependency in a `.txt` alone). It does not cover what it cannot
parse: the three pin files above (digests, checksums, apt versions), `requirements.yml` (Galaxy collections) and `requirements-git.yml` (the same pins by commit, read when Galaxy is down), the
Caddy Dockerfile (its images arrive as build args from `versions.yml`) and the Jinja compose templates. Merge a
Dependabot PR only after updating the matching row above in the same PR (`scripts/requirements-rows-test.py` fails it
until a pin and its row agree); the tenant image digests stay with `bump-tenants` (rows in the instance's
`docs/tenant-versions.md`).

## The platform release an instance pins

An instance's callers pin one platform commit, its tag in a trailing comment; the home callers repeat it as `platform_ref`.
The instance's `bump-platform` workflow (calling `platform-bump-platform`, running `scripts/bump-platform.sh`) moves all of
them in one pull request on branch `bump/platform`: weekly to the highest release, or on dispatch to
the tag named (the platform's `release` workflow dispatches it for each release: `docs/decisions.md`). The owner's own
releases wait out no cooldown. It never pins an older release than the callers' and does not propose a release whose PR was closed
unmerged; a run with no release to pin ends green and proposes nothing. The PR's body carries the notes of every release
above the callers' tag up to the one pinned, operator actions first in each. Its token can push workflow files: `docs/runbooks/github-push-token.md` § The platform bump token. The config
repositories' Dependabot ignores the platform, whose `platform_ref` inputs it would leave behind.

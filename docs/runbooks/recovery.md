# Recovery

## Restore headscale from backup

Archives (`edge-<UTC>.tar.age`) are on the backup host and in `/var/backups/edge` (7 days). Decrypt with the
**offline** backup key: `age -d -i backup edge-….tar.age | tar -x` → `headscale/{db.sqlite,noise_private.key,derp_server_private.key,…}`.
On the edge: `docker compose -f /opt/edge/compose.yml stop headscale`, copy `db.sqlite` and both keys into
`/var/lib/docker/volumes/edge_headscale-data/_data/`, start headscale. The noise key is what lets existing clients
reconnect without re-registering. Each backup run (twice a day) already restores its archive into a network-less scratch
headscale and compares nodes and noise key with production, and checks every archived database (Authelia's,
lldap's and each tenant's `backup` entries) with `PRAGMA integrity_check`; a failure alerts via ntfy.

## Restore a tenant's database

A tenant's runbook in the instance (`instance/docs/runbooks/<tenant>.md`, § Restore) gives the values below: the
compose file `C`, the services to stop `S` (UI first), the volume `VOL`, the database file `DB`, and the health URL `H`.
Read them there, not from memory: a tenant's cutover changes its volume. Decrypt the archive with the **offline** key
(`age -d -i backup edge-….tar.age | tar -x`): the database is `<tenant>/<DB>`. On a rebuilt edge, deploy first: it
creates the volume (empty) and starts the tenant on it. Copy the database to the admin user's home on the edge, set the
values, then run there:

```sh
sudo docker compose -f "$C" stop $S
V=/var/lib/docker/volumes/$VOL/_data
for f in "$DB" "$DB-wal" "$DB-shm"; do
  if sudo test -e "$V/$f"; then sudo mv "$V/$f" "$V/$f.pre-restore"; fi
done
sudo cp "./$DB" "$V"/
sudo chown 10001:10001 "$V/$DB"
sudo docker compose -f "$C" start $(printf '%s\n' $S | tac)
curl -fsS "$H"
```

The three old files are moved aside together, not deleted: the `-wal` and `-shm` belong to the database being replaced and,
renamed to `*.pre-restore`, the API no longer sees them beside the restored file. To undo the restore, stop the services,
`mv` any of the three `*.pre-restore` files that exist (the `-wal` and `-shm` copies often do not) back over their names, and
start them again:

```sh
sudo docker compose -f "$C" stop $S
sudo rm -f "$V/$DB-wal" "$V/$DB-shm"
for f in "$DB" "$DB-wal" "$DB-shm"; do
  if sudo test -e "$V/$f.pre-restore"; then sudo mv "$V/$f.pre-restore" "$V/$f"; fi
done
sudo docker compose -f "$C" start $(printf '%s\n' $S | tac)
```

Once the health check passes and you can sign in, remove them (only then; they are the only copy of anything
written since the archive):

```sh
sudo sh -c 'rm -f "${1:?}"/*.pre-restore' sh "$V"
```

Run that cleanup before restoring a second time: otherwise the `mv` overwrites the earlier `*.pre-restore` files, which are the
only copy of anything written since the archive.

The `chown` is needed because the API runs as uid 10001 and cannot open a file that belongs to root. Retry the `curl` after a
few seconds if the API is still starting. The restored copy is as old as the archive: anything written since is lost.

Last, remove the decrypted database from the edge, where you ran the commands above in the admin user's home, and from your
workstation (delete what `tar -x` extracted there, the tenant's directory included): it may hold personal data and credentials.

## Restore Authelia or lldap

The same archive holds `authelia/db.sqlite3` and `lldap/users.db`. Decrypt it with the **offline** key, copy the one file
you restore to the admin user's home on the edge, set the three values from its row, and run the tenant steps' shape:

| Restore | `S` (services to stop) | `VOL` | `DB` |
|---|---|---|---|
| Authelia | `authelia` | `edge_authelia-data` | `db.sqlite3` |
| lldap | `authelia lldap` (Authelia too, so it serves only after the reconcile) | `edge_lldap-data` | `users.db` |

```sh
S='authelia lldap' VOL=edge_lldap-data DB=users.db   # the lldap row, for example
sudo docker compose -f /opt/edge/compose.yml stop $S
V=/var/lib/docker/volumes/$VOL/_data
for f in "$DB" "$DB-wal" "$DB-shm"; do
  if sudo test -e "$V/$f"; then sudo mv "$V/$f" "$V/$f.pre-restore"; fi
done
sudo cp "./$DB" "$V"/
sudo chown 10001:10001 "$V/$DB"
```

Do not `start` them; run **deploy** (`tailnet`). It starts lldap, runs the ensure and the `sub` reconcile (an identifier
the restored Authelia copy lacks comes back from lldap; a `sub` the restored lldap copy lacks comes back from Authelia),
and only then "Start the stack" starts Authelia, so it never serves before the reconcile. A mismatch stops the deploy:
`instance/docs/runbooks/sso.md` § 9.5.

The restored copy is as old as the archive: Authelia loses second factors enrolled and refresh tokens issued since then,
lldap loses people and password changes. Undo and clean up the `*.pre-restore` files as in § Restore a tenant's database
(deploy instead of `start`), and delete the decrypted file from the edge and your workstation: it holds credentials.

## Beszel

Hub history (the volume `edge_beszel-data`) is not in the backup archive. After a lost volume or a rebuilt edge, run
**deploy** (`tailnet`) once: it writes the hub key, starts the stack, then writes `config.yml` (the systems; headscale is
read after it is up, so one run suffices) and restarts the hub on it, sets the OIDC provider and re-links the owner (first
start creates the owner from `USER_EMAIL`/`USER_PASSWORD` in SOPS). The agents reconnect by themselves; the history is
gone. A push system whose token that deploy could not load comes back pending (`monitoring.md` § Add a system, step 4). If the owner has no SSO subject yet, see `monitoring.md` § Who may log in.

## Stack missing after a reboot

**node-admin → `diagnose-boot`** (read-only) writes to the run's Summary: reboots, expected vs running services, each
container's state/exit code/restart count, the Docker journal of the last three boots, OOM kills, unattended-upgrades
and dead-man history, and headscale's start/error lines. If the runner cannot join the tailnet, use break glass below.

After every boot `edge-boot-up.service` starts whatever Docker left down, records each such container's state in
its journal and publishes the service names to ntfy. It never recreates an existing container. A service stopped by
hand therefore starts again at the next reboot. **diagnose-boot** includes its journal.

Security updates that need a reboot apply at 02:00 America/Los_Angeles (`edge-reboot.timer`, `reboot_schedule`),
only when `/var/run/reboot-required` exists.

## After a deploy that failed part-way

Handlers queued by the failed run (reload headscale policy, restart Gatus/Caddy/ntfy) are skipped, and the re-run does not queue them again
because the files already match. Fix the cause, re-run `deploy` (mode `tailnet`), then apply what the failed run wrote but never loaded. Read
the failed run's log: every task marked `changed` before the failure names the file.

| Changed task before the failure | Apply after the successful re-run |
|---|---|
| Headscale policy | `ssh <admin_user>@edge 'sudo docker compose -f /opt/edge/compose.yml kill -s HUP headscale'` |
| Headscale config | `... restart headscale` |
| Gatus config or secrets | the re-run restarts Gatus itself when the env file changes; otherwise `... restart gatus` |
| Caddy secrets | nothing: Caddy reads `caddy.env` through `env_file`, so the re-run's "Start the stack" recreates it with the new values (EDGE-04) |
| Caddyfile | `... exec -T caddy caddy reload --config /etc/caddy/Caddyfile` (nothing in the re-run reloads it: the file is unchanged, and the inode check passes because the container already sees it) |
| Authelia configuration | nothing: the re-run compares the file's hash with the last applied one and restarts Authelia itself (no handler) |

A missing secret key is the most common cause: **init-secrets → `fill_missing`** (see `instance/secrets/README.md`). Then run **verify**.

## Roll back a platform release

Nothing rolls back by itself. When the verify job after a deploy fails and the cause is the platform release just
pinned, go back to the previous one by hand:

1. In the instance's repository, revert the merge of the `bump/platform` pull request that moved the callers (a pull
   request like any other; `check-instance` must be green on it). Every caller's `uses:` then names the previous
   release's commit again, and the home callers' `platform_ref` with it. `bump-platform` cannot do this: it never pins
   an older release than the callers'.
2. Run **deploy** (`tailnet`). Its second job runs verify at the release now pinned.
3. Close, unmerged, the bump pull request that `bump-platform` next opens for the bad release: it is not proposed again.

What a re-pin does not undo:

- **Authelia and lldap migrate their storage on start** (`docs/versions.md`), so an older image may not read what the
  newer one wrote. A deploy that changes either digest runs the backup first: if the release you leave changed one,
  restore that archive's copy as in § Restore Authelia or lldap before step 2, and expect to lose what was written since.
- State the newer release committed to the instance (`generated.yml`, `known_hosts`, a rotated deploy key) and secret
  keys `fill_missing` added stay; an older release ignores keys it does not read.
- Handlers the failed deploy never ran: § After a deploy that failed part-way.

## Plan a deploy (check mode)

A plan runs `site.yml` in check mode and lists the tasks that would change something, without changing the edge: run it
right after a normal deploy to prove a refactor changes nothing. Only `site.yml` is supported. For the other playbooks
nothing reviews a `check_mode: false` added to their roles, and their command tasks are not guarded, so later tasks there
read the empty results check mode leaves: their `--check` output proves nothing.

Run **Actions → deploy**, mode `plan`, with the edge host's name in `confirm`; it waits for approval on `production` like a
deploy. The `plan` job of `platform-deploy` joins the tailnet as an ephemeral `tag:deploy` node (as a deploy does), runs
`site.yml --check --diff`, and writes the report to the run's Summary. It reads two secrets, `DEPLOY_SSH_KEY` (SSH to the
edge) and `SOPS_AGE_SSH_PRIVATE_KEY` (the instance's variables and the tailnet key); it holds no DigitalOcean token and
no token that can push, runs no other playbook, and has no step that commits. The callback's output goes through a pipe
to the report and is never logged, stored or uploaded. A last step fails the run if anything was written into either
checkout. The job is green on exit 0 and red otherwise (the exits are listed below). It cannot rotate the deploy key: if
the committed key has expired the join fails, and a normal deploy with `rotate_deploy_key` is the fix.

By hand, from the platform's root on a machine that can deploy (requirements installed, the SOPS age key, SSH to the edge
over the tailnet as the deploy user): source `scripts/instance.sh` first. It resolves `PLATFORM_INSTANCE_DIR` (default
`instance`) and exports `ANSIBLE_INVENTORY`, and `instance-check.yml`, which `site.yml` imports first, stops the plan
when the inventory is not the instance's.

```sh
source scripts/instance.sh
ANSIBLE_STDOUT_CALLBACK=ansible.posix.json ansible-playbook playbooks/site.yml --check --diff > plan.json
python3 scripts/plan-report.py --allow plan-allow.txt plan.json; echo "exit $?"
rm plan.json
```

- `ansible.posix.json` is the `ansible.posix` collection's stdout callback (pinned in `requirements.yml`); it is the only
  setting needed. Keep stderr out of `plan.json`. The file holds the diff of every changed task without `no_log`, so it never
  leaves the machine; the report prints only host, play, task name and task file.
- Exit 0: nothing changed, or only tasks in `plan-allow.txt` (`ALLOWED` lines). Exit 1: a `CHANGED` line. A `STALE` line
  (an allow-list entry that matched nothing) leaves the exit as it is: remove the entry. Exit 2: the plan did not complete (a
  host failed or was unreachable, the output is not callback JSON, or an allow-list line has no reason), so it proves nothing.
- Until the Docker and Tailscale apt keys are pinned by checksum, a plan may list `docker : Docker apt key` and
  `tailscale : Tailscale apt key`: in check mode the download sends only a HEAD and compares an empty body, so it cannot tell
  a new key from the same one. When it does, fetch the key from the task's URL and compare its `sha256sum` with the file on
  the edge (`/etc/apt/keyrings/docker.asc`, `/usr/share/keyrings/tailscale-archive-keyring.gpg`); if they differ, find out
  why before deploying, because the deploy installs it as a key apt trusts.
- Read-only commands still run (`docker inspect`/`ps`, `headscale ... list`, hash compares, health and certificate probes).
  Every command that would change something is skipped and prints `would run: ...` in a task named `Would run: <task>`,
  which reports changed exactly when the deploy would run it (a handler's command is skipped silently: the task that notified
  it is listed); `scripts/check-mode-test.py` keeps every command task classified.
- A plan cannot show: a restart that a not-yet-written file would cause (the file's own task is listed instead); a Caddyfile
  that `caddy validate` would refuse (validation runs only on a write); a tenant not deployed yet (its tasks fail, exit 2).
- A plan needs an edge that is already set up: on a new host it fails (exit 2) at the first task that reads something only a
  deploy creates, such as the stack's project directory ("Start the stack"), the Authelia configuration or the restore-test
  key. While a certificate is missing or untrusted, a plan waits on "Every site presents a publicly trusted certificate" for
  its full retry time (about 13 minutes) and then exits 2.

## Break glass

If headscale is down, SSH over the tailnet is too. Use the DigitalOcean web console (Droplet → Access → Recovery/Droplet
Console), log in as the admin user (`admin_user`) with the console password (SSH stays key-only), and `sudo docker compose -f /opt/edge/compose.yml up -d`.
Last resort: `deploy` → `bootstrap` only works on a fresh droplet (root login is disabled afterwards).

# Monitoring (Beszel)

Host metrics for every machine, in one hub. Names and values are the example instance's; `<domain>` is yours.

| Piece | Where | Reached via |
|---|---|---|
| Hub (core service `beszel`, PocketBase inside) | the edge, `127.0.0.1:<beszel_port>` | `monitor.public.<domain>` (browser, SSO) and `monitor.private.<domain>` (agents; only `/api/beszel/agent-connect`) |
| Push agent (in the example `edge-01`, `pve-1`, `db-1`) | each machine, systemd `beszel-agent` | dials `https://monitor.private.<domain>` with its token |
| Pull agent (in the example `llm-1`) | each machine, systemd `beszel-agent`, listening on its tailnet IPv4 `:45876` | the hub dials it over the tailnet with SSH, key `beszel_hub_key` |

Login is Authelia OIDC only (`docs/decisions.md`, Design decisions: "Beszel logs in only by a pre-linked OIDC subject"). Gatus probes `monitor-public` and `monitor-private`.
Hub history lives in the Docker volume `edge_beszel-data` and is **not backed up** (`recovery.md` § Beszel).

## Who may log in

The owner is `beszel_owner` in the inventory. That lldap person must be in two lldap groups: `sso_people` (only its
members have an SSO subject the deploy can read; for anyone else `sso_sync.py sub` exits 3 and nothing is linked) and
`monitor` (the OIDC client's `group`). Nobody else gets an account: the hub has no signup, and only the owner's `sub` is
linked.

**First login.** The link needs the owner's Authelia `sub`, which exists only after the owner has signed in to any SSO app
once. Before that, deploy succeeds and prints `no SSO subject for the Beszel owner yet: log in to any SSO app once, then
deploy again`. Sign in somewhere, run **deploy** (`tailnet`), then open `https://monitor.public.<domain>`.

## Add a system

1. Instance inventory: a `beszel_systems` entry `{name, mode: push|pull}`. Push: a `site` if its secrets live in a node
   file. Pull: the machine's tailnet IPv4, which its playbook passes to the role as `beszel_agent_listen_address`; a push system's `/etc/hosts` line comes from
   `beszel_agent_hub_address`, passed by its playbook, and goes into cloud-init's
   hosts template too where the machine has one. The name is the machine's inventory name; for a pull system it is also its
   headscale `given_name`.
2. **init-secrets** with `fill_missing`: adds `beszel_token_<name>` and `beszel_fingerprint_<name>` (push) to the file that
   owns them: the platform file for an edge host, `nodes/<site>/heartbeat.sops.yaml` for a system with a `site`,
   `home.sops.yaml` otherwise. Pull systems hold neither.
3. Pull only: a policy grant from `tag:edge` to the machine on `tcp:45876`, then deploy the policy.
4. **deploy** (`tailnet`): the hub's `config.yml` now lists the system. A push system whose token no loaded SOPS file
   holds is listed without a token and the deploy says which one: a system the hub already has keeps its token and
   history; a new one appears **pending** (the hub gives it a random token its agent does not hold) until a deploy loads
   the token. A pull system not yet on the tailnet is left out, which drops it from the hub with its history, and comes
   back on the next deploy that sees it. If headscale cannot be read, `config.yml` stays as it is.
5. Converge the machine: `site.yml` for the edge, the home playbooks (homelab-proxmox) for the rest. A machine no playbook
   converges gets its agent installed and upgraded by hand (homelab-proxmox `docs/runbooks/home-side.md`).

## Hub key

`init-secrets` generates `beszel_hub_key` and prints the public line. Commit it as `beszel_hub_public_key` in the
inventory: deploy fails if the two halves differ, and agents trust only that public key. If you lost the line:
`sops decrypt --extract '["beszel_hub_key"]' instance/secrets/platform.sops.yaml | ssh-keygen -y -f /dev/stdin`.

## Rebuilt machine

Nothing to reset. A push agent reads its fingerprint from SOPS, not from the new host, so the hub accepts it under the
old system. Converge the machine again; its token and fingerprint are already in SOPS. A rebuilt **edge** loses the hub
volume: `recovery.md` § Beszel.

## Rotate a token

1. In the file that owns it (step 2 above), set a new UUID:
   `sops set <file> '["beszel_token_<name>"]' '"<uuid>"'`.
2. **deploy** (`tailnet`): the hub takes the new token.
3. Converge the machine (by hand where its agent is installed by hand).

The system reports nothing between steps 2 and 3. Leave the fingerprint alone: it pins the system's identity.

## Rotate the superuser password

The superuser is the owner's `<beszel_owner>@monitor.invalid` account. `USER_PASSWORD` applies only at the hub's first
start, so changing `beszel_user_password` in SOPS alone does nothing to the running hub, and **deploy** would then fail to
log in. Set the new password in the hub first, on the edge:

```sh
sudo docker compose -f /opt/edge/compose.yml exec beszel /beszel superuser upsert <beszel_owner>@monitor.invalid '<new password>'
```

then `sops set instance/secrets/platform.sops.yaml '["beszel_user_password"]' '"<new password>"'` and **deploy**. The
password is visible in the edge's process list while the command runs. It may not contain `'`, `\` or a line break
(deploy asserts it). The account has no password login on the public name: only the deploy script uses it, on `127.0.0.1`.

## Usage report

A weekly email with each machine's and container's CPU and memory over the last seven days: average, p95, p99 and max,
a machine's total memory, and `days` and `cover` to show how much of the week was sampled; a container is not sampled
while it restarts. A machine's memory includes its swap in use; a container's excludes it, because Beszel has no such
figure. The edge copies the hub's 1-minute rows into `/var/lib/edge-usage` every half hour, and once more before it mails
the table through commsgun on Monday at 08:17 UTC (`usage_report_send_schedule`); a failed send is retried, then alerts
over ntfy.

It is off until the inventory sets `usage_report`: these four keys, all strings, and no other:

| Key | What |
|---|---|
| `url` | commsgun's enqueue API on the edge, e.g. `http://127.0.0.1:9302` |
| `app` | the commsgun app id the mail is sent as |
| `key` | that app's key, read from its SOPS value (`{{ tenant_secrets[...] }}`), never written in the inventory |
| `to` | the recipient |

On the edge, `sudo edge-usage report` prints the table without sending it, and `sudo systemctl start edge-usage-send`
sends it now. The first send of an ISO week saves the mail in `/var/lib/edge-usage/outbox/<week>.json`, and every later
one sends that file again, recipient and date included. Delete it first if you corrected a refused recipient, or if the
failed send is more than 3 days old, because the script that reads the mail refuses an older table. Once commsgun has
accepted the week's mail, it drops a repeat and refuses a changed one (409): a corrected recipient then works from the
next ISO week.

A start of a failing send returns only after the last retry has failed, about 20 minutes later: four tries, 5 minutes
apart, then the fifth is refused and the alert fires. Those tries use up the unit's four starts per hour, so for up to
an hour after the first one systemd refuses a new start, with a message that blames the control process. Run
`sudo systemctl reset-failed edge-usage-send` before starting it again.

To turn it off, remove `usage_report`, then on the edge disable both timers and delete the app key, the recipient and the
samples, which the role does not do:

```sh
sudo systemctl disable --now edge-usage-collect.timer edge-usage-send.timer
sudo rm -r /etc/edge-usage /var/lib/edge-usage
```

Turned on again after a Monday has passed, it sends at once (`Persistent=true`): a mail with two hours of samples at most,
or a failure with "no samples" if the hub cannot be read.

# The example instance

A complete instance on `example.com` that the platform's tests run against (`PLATFORM_INSTANCE_DIR=examples/instance`). Every
name, address, key and secret here is invented: addresses are documentation ranges, the SSH keys are throwaway public halves
whose private halves were never kept, and `secrets/` is encrypted to a committed test key that protects only fake values
(`secrets/TEST-KEY.md`). Its tenants are the platform's fixture tenants: `ok`, `ok-mcp` and `ok-files`.

`PLATFORM_EXTERNAL_EXAMPLE` (absolute, or relative to the repository root) names one more example directory a sibling repo keeps; the
platform's tests accept it as `PLATFORM_INSTANCE_DIR` only when its `README.md` contains `<!-- platform-example -->`.

Validate any instance, this one included, with `scripts/check-instance.sh <instance dir>`.

## This example has no home peers

The home-facing features are switches (stage 3, Task 4), all off here: no `database` or `apps` host group, no
`tag:app`, `tag:app-staging`, `tag:db`, `tag:backup` or `tag:pve`, no app site, OIDC client or SSO group, no `db_*`,
`pgbackrest_*` or backup-host variable, no `edge_monitors`, and none of the secrets only those read. A test of one of
them is skipped here with its reason and runs on [homelab-proxmox's `examples/instance-home`](../../../../../homelab-proxmox/tree/main/examples/instance-home), the same instance with the home
peers and every switch on (`backup_remote_enabled`, `pgbackrest_repo_enabled`, `edge_sites`, `edge_monitors`). homelab-proxmox's
CI runs that one as `platform-home-on`.

Turning a feature on in an instance means adding what the trimmed example lacks: the vars above, and `fill_missing`
creates the feature's secrets. `EDGE_EXTRA_VARS` (a vars file, relative to the repository root) layers values over the
inventory for the platform's tests only.

The test key exists once, here (`secrets/test-age-key.txt`); homelab-proxmox's `examples/instance-home` is encrypted to it and holds no private
key. `scripts/example-secrets.py` regenerates this example's secrets, and `--home` the other's.

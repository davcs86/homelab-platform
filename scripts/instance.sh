# shellcheck shell=bash disable=SC2034
# Sourced. The shell twin of scripts/instance.py: PLATFORM_INSTANCE_DIR (default `instance`, relative to the repo root) made
# absolute and exported with ANSIBLE_INVENTORY; the paths inside the instance as variables. Fails on a missing directory.
_edge_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
_edge_want="${PLATFORM_INSTANCE_DIR:-instance}"
_edge_dir="$(cd "$_edge_root" && cd "$_edge_want" 2>/dev/null && pwd -P)" || {
  echo "instance directory not found: $_edge_want (PLATFORM_INSTANCE_DIR, relative to $_edge_root)" >&2
  unset _edge_root _edge_want _edge_dir
  return 1
}
PLATFORM_INSTANCE_DIR="$_edge_dir"
EDGE_INVENTORY_DIR="$PLATFORM_INSTANCE_DIR/inventory"
ANSIBLE_INVENTORY="$EDGE_INVENTORY_DIR/hosts.yml"
EDGE_VARS_DIR="$EDGE_INVENTORY_DIR/group_vars/all"
EDGE_SECRETS_DIR="$PLATFORM_INSTANCE_DIR/secrets"
EDGE_SOPS_CONFIG="$PLATFORM_INSTANCE_DIR/.sops.yaml"
EDGE_TENANTS_DIR="$PLATFORM_INSTANCE_DIR/tenants"
EDGE_POLICY_FILE="$PLATFORM_INSTANCE_DIR/policy/policy.hujson"
EDGE_CORE_VERSIONS="$_edge_root/versions.yml"
EDGE_TENANT_VERSIONS="$EDGE_VARS_DIR/tenant-versions.yml"
EDGE_TENANT_VERSIONS_DOC="$PLATFORM_INSTANCE_DIR/docs/tenant-versions.md"
EDGE_SCAN_ACCEPTED="$PLATFORM_INSTANCE_DIR/.trivyignore.yaml"
export PLATFORM_INSTANCE_DIR ANSIBLE_INVENTORY
unset _edge_root _edge_want _edge_dir

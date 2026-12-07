#!/usr/bin/env bash
# Usage: check-instance.sh [<dir>] [--key F] [--start-images [--start-skip T=REASON]...] [--caddy-image I] [--require-docker|-key|-rules]
# Compares the instance with itself, the code or the policy's tests, never with a literal. Exit 1 a check failed, 2 usage.
set -uo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/child_env.sh
. "$repo_root/scripts/child_env.sh"
# The instance and the key travel as arguments, never through the caller's environment.
PLATFORM_INSTANCE_DIR="" ANSIBLE_INVENTORY="" child_env_reexec "$0" "$@"; shift
inst="" key="" start_images=0 caddy_image="" require_docker=0 require_key=0 require_rules=0 start_skip=()
while [ $# -gt 0 ]; do
  case "$1" in
    --key) key="${2:?--key needs a file}"; shift 2 ;;
    --start-images) start_images=1; shift ;;
    --start-skip)
      [[ "${2:-}" == ?*=?* ]] || { echo "--start-skip needs <tenant>=<reason>, both non-empty" >&2; exit 2; }
      start_skip+=("$2"); shift 2 ;;
    --caddy-image) caddy_image="${2:?--caddy-image needs an image}"; shift 2 ;;
    --require-docker) require_docker=1; shift ;;
    --require-key) require_key=1; shift ;;
    --require-rules) require_rules=1; shift ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) [ -z "$inst" ] || { echo "one instance directory only" >&2; exit 2; }; inst="$1"; shift ;;
  esac
done
[ -z "$key" ] || key="$(cd "$(dirname "$key")" && pwd)/$(basename "$key")"
cd "$repo_root" || exit 2
export PLATFORM_INSTANCE_DIR="${inst:-instance}"
# shellcheck source=scripts/instance.sh
. "$repo_root/scripts/instance.sh" || exit 2
if [ ${#start_skip[@]} -gt 0 ]; then
  tenants="$(python3 scripts/check_instance.py tenants)" || exit 2
  for s in "${start_skip[@]}"; do
    grep -qxF -- "${s%%=*}" <<<"$tenants" || { echo "--start-skip: no tenant ${s%%=*} in this instance" >&2; exit 2; }
  done
fi
work="$(mktemp -d)"
# shellcheck disable=SC2317,SC2329  # invoked via trap
cleanup() { rm -rf "$work"; }
trap cleanup EXIT

pass=0 fail=0 skip=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }
skipped() { # <check> <reason> <required?>
  if [ "$3" = 1 ]; then bad "$1 (required, but $2)"; else echo "SKIP: $1: $2"; skip=$((skip + 1)); fi
}
run() { # <check> <command...>: PASS or FAIL with the command's output
  local name="$1"; shift
  if "$@" >"$work/out" 2>&1; then ok "$name"; else bad "$name"; sed 's/^/  /' "$work/out" | tail -40; fi
}
docker_ok() { command -v docker >/dev/null && docker info >/dev/null 2>&1; }
rules() { # <check> <suite> <test ids...>: the suite's literal-free checks; any skipped test makes it a SKIP
  local name="$1" rc
  shift
  python3 scripts/check_instance.py rules "$@" >"$work/out" 2>&1; rc=$?
  case "$rc" in
    0) ok "$name" ;;
    3) skipped "$name" "$(tail -1 "$work/out")" "$require_rules" ;;
    *) bad "$name"; sed 's/^/  /' "$work/out" | tail -40 ;;
  esac
}

echo "instance: $PLATFORM_INSTANCE_DIR"
layout() {
  local f
  for f in "$ANSIBLE_INVENTORY" "$EDGE_VARS_DIR" "$EDGE_TENANTS_DIR/registry.yml" "$EDGE_POLICY_FILE" "$EDGE_SOPS_CONFIG" \
    "$EDGE_TENANT_VERSIONS" "$EDGE_TENANT_VERSIONS_DOC"; do
    [ -e "$f" ] || { echo "missing: ${f#"$PLATFORM_INSTANCE_DIR"/}"; return 1; }
  done
  [ -e "$EDGE_SECRETS_DIR/platform.sops.yaml" ] || [ -e "$EDGE_SECRETS_DIR/edge.sops.yaml" ] || { echo "missing: the platform's SOPS file (or the old edge one) in the secrets directory"; return 1; }
  if [ -e "$EDGE_SECRETS_DIR/platform.sops.yaml" ] && [ -e "$EDGE_SECRETS_DIR/edge.sops.yaml" ]; then echo "the secrets directory holds both layouts"; return 1; fi
}
run "layout: inventory, registry, policy, SOPS rule, secrets and tenant pins exist" layout
encrypted() {
  local f n=0
  for f in "$EDGE_SECRETS_DIR"/*.sops.yaml "$EDGE_SECRETS_DIR"/tenants/*.sops.yaml; do
    [ -e "$f" ] || continue
    grep -q '^sops:' "$f" || { echo "not SOPS-encrypted: ${f#"$PLATFORM_INSTANCE_DIR"/}"; return 1; }
    n=$((n + 1))
  done
  echo "$n SOPS files"
}
run "every secrets/*.sops.yaml is SOPS-encrypted" encrypted
rules "registry and manifests: schemas, the tenant model, pin form, the SMTP link and port" tenant-manifest-test.py \
  Model.test_the_manifest_schema_stands_alone \
  CoreNames.test_site_passes_every_core_input_and_the_real_registry_builds_from_them InstanceRules
rules "every secret key the roles and the model read is in the core SOPS files" secrets-keys-test.py \
  Repository.test_every_key_the_roles_read_is_in_the_committed_file
rules "the inventory reads each secret from the SOPS file that holds it" secrets-keys-test.py \
  Repository.test_the_instance_reads_each_key_from_the_file_that_holds_it
rules "init_secrets generates or knows every key the roles read, and every web client's" init-secrets-test.py \
  Registry.test_every_secret_the_roles_use_is_generated_or_known
rules "the core's OIDC client keys are the ones init_secrets makes" authelia-config-test.py Clients.test_the_client_keys_match_init_secrets
rules "zones: machines only under *.ts, services under *.private / *.public" portal-zones-test.py ZoneRules
rules "Gatus endpoint keys are unique; the probed app ports are ones the policy lets the edge reach" gatus-config-test.py \
  Gatus.test_keys_are_unique_across_polled_and_pushed_endpoints Gatus.test_probed_ports_are_ones_the_edge_may_reach_on_both_tags
rules "no owner string outside the instance and the home side" owner-strings-test.py Platform.test_no_owner_string_outside_the_instance_and_the_home_side
rules "the backup host's SSH key is pinned for its tailnet name" edge-backup-test.py Structure.test_known_hosts_is_pinned
rules "plan mode: site.yml and the instance's files are check-safe" check-mode-test.py Classification.test_site_is_check_safe
python3 scripts/check_instance.py callers >"$work/out" 2>&1; callers_rc=$?
case "$callers_rc" in
  0) ok "callers: every workflow that calls the platform names one commit ($(tail -1 "$work/out"))" ;;
  3) skipped "callers" "$(tail -1 "$work/out")" 0 ;;
  *) bad "callers: every workflow that calls the platform names one commit"; sed 's/^/  /' "$work/out" | tail -40 ;;
esac

if docker_ok; then
  run "the policy parses and its tests block passes against a scratch headscale" scripts/policy-test.sh
else
  skipped "policy tests" "no Docker daemon" "$require_docker"
fi

run "the instance sets every value the platform needs, of the right type (schemas/instance.schema.json)" python3 scripts/instance_schema.py
run "fake secrets of a usable shape for every key of the core SOPS files" python3 scripts/check_instance.py fakes "$work/fake-secrets.json"
run "the tenant model as the edge play builds it" python3 scripts/tenant_test_vars.py --out "$work/model.json"
mkdir -p "$work/render"
run "render: Caddyfile, Gatus, Authelia, core and tenant compose files (playbooks/render-instance.yml)" \
  ansible-playbook playbooks/render-instance.yml -e "@$work/model.json" -e "@$work/fake-secrets.json" -e "render_out=$work/render"
parse() {  # authelia-config.yml holds Authelia's env templates: Authelia itself validates it below
  local f n=0
  for f in "$work"/render/*.yml "$work"/render/*.yaml; do
    [ "${f##*/}" = authelia-config.yml ] && continue
    python3 -c 'import sys, yaml; yaml.safe_load(open(sys.argv[1]))' "$f" 2>/dev/null || { echo "does not parse: ${f##*/}"; return 1; }
    n=$((n + 1))
  done
  echo "$n files parse"
}
run "every rendered YAML file parses" parse
if [ -n "$caddy_image" ] && docker_ok; then
  run "Caddy validates the rendered Caddyfile ($caddy_image)" docker run --rm -e DESEC_TOKEN=validate \
    -v "$work/render/Caddyfile:/etc/caddy/Caddyfile:ro" "$caddy_image" caddy validate --config /etc/caddy/Caddyfile
else
  [ -z "$caddy_image" ] || skipped "caddy validate" "no Docker daemon" "$require_docker"
  [ -n "$caddy_image" ] || skipped "caddy validate" "no --caddy-image given" 0
fi
authelia_validate() {
  local image cfg="$work/authelia"
  image="$(awk -F'"' '/^authelia_image:/{print $2}' "$EDGE_CORE_VERSIONS")"
  mkdir -p "$cfg/certs" && cp "$work/render/authelia-config.yml" "$cfg/configuration.yml"
  python3 - "$work/fake-secrets.json" "$cfg" <<'PY' || return 1
import base64, json, re, secrets, sys
from pathlib import Path
d, cfg = json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2])
s = d["edge_secrets"] | {k: v for f in d["tenant_secrets"].values() for k, v in f.items()}  # any fake PEM serves as the CA
names = set(re.findall(r'env "(EDGE_[A-Z0-9_]+)"', (cfg / "configuration.yml").read_text()))
env = {n: secrets.token_urlsafe(48) for n in names}
env["EDGE_OIDC_JWKS_KEY_B64"] = base64.b64encode(s["authelia_oidc_jwks_key"].encode()).decode()
(cfg / "env").write_text("".join(f"{k}={v}\n" for k, v in env.items()) + "X_AUTHELIA_CONFIG_FILTERS=template\n")
for ca in re.findall(r"certs/([\w.-]+\.crt)", Path("roles/stack/tasks/main.yml").read_text()):
    (cfg / "certs" / ca).write_text(next(v for k, v in s.items() if k.endswith("_ca_crt") and "BEGIN" in str(v)))
PY
  chmod -R a+rX "$cfg"
  docker run --rm --env-file "$cfg/env" -v "$cfg:/config:ro" "$image" authelia validate-config --config /config/configuration.yml
}
if docker_ok; then
  run "Authelia validates the rendered configuration (the pinned image)" authelia_validate
else
  skipped "authelia validate-config" "no Docker daemon" "$require_docker"
fi
syntax() {
  local p
  for p in playbooks/*.yml; do ansible-playbook --syntax-check "$p" >/dev/null || { echo "syntax: $p"; return 1; }; done
}
run "ansible-playbook --syntax-check of every playbook with this instance's inventory" syntax

if [ -n "$key" ]; then
  run "secrets: every tenant's values pass its manifest's checks (decrypted in memory)" python3 scripts/check_instance.py secrets "$key"
else
  skipped "secret values" "no decryption key (--key)" "$require_key"
fi
if [ "$start_images" = 1 ]; then
  if docker_ok; then
    cp "$work/fake-secrets.json" "$work/render/"
    skip_args=()
    for s in "${start_skip[@]}"; do skip_args+=(--skip "${s%%=*}"); done
    if python3 scripts/check_instance.py start-images "$work/render" "${skip_args[@]}" >"$work/out" 2>&1; then status=0; else status=1; fi
    grep -E '^(PASS|FAIL|SKIP): ' "$work/out" | sed 's/^/  /'
    # Asked for by the caller, so never made a failure by --require-*; never counted as passed.
    for s in "${start_skip[@]}"; do skipped "start images: ${s%%=*}" "${s#*=} (--start-skip)" 0; done
    n="$(grep -c '^SKIP: ' "$work/out")"
    if [ "$n" -gt 0 ]; then skipped "start images" "$n tenant(s) without usable fake secrets" "$require_docker"; fi
    if [ "$status" != 0 ]; then bad "a tenant's pinned images did not start healthy"; sed 's/^/  /' "$work/out" | grep -vE '^  (PASS|SKIP): ' | tail -40
    elif grep -q '^PASS: ' "$work/out"; then ok "each started tenant's pinned images are healthy"; fi
  else
    skipped "start images" "no Docker daemon" "$require_docker"
  fi
fi

echo "check-instance: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]

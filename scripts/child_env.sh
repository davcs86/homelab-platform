# shellcheck shell=bash
# Sourced by a shell suite that starts Ansible; its first step is `child_env_reexec "$0" "$@"; shift` (see the function).
_child_env_dir="$(dirname "${BASH_SOURCE[0]}")"
# Runs the script again under child_env.py's allow-list (plus PLATFORM_INSTANCE_DIR, PLATFORM_EXTERNAL_EXAMPLE and ANSIBLE_INVENTORY) in a HOME made here,
# removes that HOME and exits with the re-run's status. In the re-run ($2 is --child-env) it returns, and the caller shifts.
child_env_reexec() {
  local script="$1" kv=() n allowed unexpected=""
  shift
  if [ "${1:-}" = --child-env ]; then
    allowed=" $(python3 "$_child_env_dir/child_env.py" --names) PLATFORM_INSTANCE_DIR PLATFORM_EXTERNAL_EXAMPLE ANSIBLE_INVENTORY PWD OLDPWD SHLVL _ "
    for n in $(compgen -e); do case "$allowed" in *" $n "*) ;; *) unexpected+=" $n" ;; esac; done
    [ -z "$unexpected" ] || { echo "--child-env is for the re-run only; unexpected variables:$unexpected" >&2; exit 2; }
    return 0
  fi
  _child_env_home="$(mktemp -d)"
  trap 'rm -rf -- "$_child_env_home"' EXIT
  mapfile -d '' kv < <(python3 "$_child_env_dir/child_env.py" "HOME=$_child_env_home" PLATFORM_INSTANCE_DIR PLATFORM_EXTERNAL_EXAMPLE ANSIBLE_INVENTORY)
  [ "${#kv[@]}" -gt 0 ] || { echo "child_env.py printed no environment" >&2; exit 1; }
  env -i "${kv[@]}" bash "$script" --child-env "$@"
  exit
}

#!/usr/bin/env bash
# lint.sh: every linter of CI's lint job, on the example instance unless PLATFORM_INSTANCE_DIR names another; exits 1 if any fails.
# Needs requirements-dev.txt and the collections installed, shellcheck on PATH, and the network for the pinned actionlint.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
export PLATFORM_INSTANCE_DIR="${PLATFORM_INSTANCE_DIR:-examples/instance}"
# shellcheck source=scripts/instance.sh
. scripts/instance.sh || exit 2
rc=0
run() { echo "== $1"; shift; "$@" || rc=1; }
run yamllint yamllint -s .
run ansible-lint ansible-lint
echo "== syntax check of every playbook"
for p in playbooks/*.yml; do ansible-playbook --syntax-check "$p" || { rc=1; break; }; done
run shellcheck shellcheck scripts/*.sh
run "actionlint (scripts/lint-workflows.sh)" scripts/lint-workflows.sh
exit "$rc"

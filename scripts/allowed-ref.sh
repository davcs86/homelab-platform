#!/usr/bin/env bash
# allowed-ref.sh: passes when REF (the caller's github.ref) matches one of ALLOWED_REFS, space-separated patterns as `case`
# reads them; an empty REF or an empty list is refused. A called workflow runs it before any job that reads a secret.
set -euo pipefail
set -f  # a pattern is matched against REF, never expanded to the files here
IFS=$' \t\n'
ref="${REF-}" allowed="${ALLOWED_REFS-}"
if [ -n "$ref" ]; then
  for pattern in $allowed; do
    # shellcheck disable=SC2254  # the pattern must match as one
    case "$ref" in $pattern) exit 0 ;; esac
  done
fi
echo "::error::this workflow runs only from a ref that allowed_refs lists (${allowed}), not '${ref}'; nothing ran."
exit 1

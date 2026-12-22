#!/usr/bin/env bash
# release-dispatch.sh: asks an instance's bump-platform workflow, on main, to pin v$VERSION. INSTANCE_REPOSITORY and
# GH_TOKEN are the release environment's secrets: with neither it says so and exits 0; it prints neither.
set -euo pipefail

refuse() { echo "::error::$1" >&2; exit 1; }

[[ "${VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || refuse "the version is X.Y.Z"
if [ -z "${INSTANCE_REPOSITORY:-}" ] && [ -z "${GH_TOKEN:-}" ]; then
  echo "::notice::v$VERSION is released; no instance was asked to pin it (the release environment has neither INSTANCE_REPOSITORY nor INSTANCE_DISPATCH_TOKEN)"
  exit 0
fi
[ -n "${GH_TOKEN:-}" ] || refuse "v$VERSION is released, but INSTANCE_DISPATCH_TOKEN is not set beside INSTANCE_REPOSITORY"
[[ "${INSTANCE_REPOSITORY:-}" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$ ]] \
  || refuse "v$VERSION is released, but INSTANCE_REPOSITORY is not <owner>/<name>"
gh api -X POST "repos/$INSTANCE_REPOSITORY/actions/workflows/bump-platform.yml/dispatches" -f ref=main -f "inputs[tag]=v$VERSION" >/dev/null \
  || refuse "v$VERSION is released, but the instance's bump-platform workflow could not be started; run it there with tag v$VERSION"
echo "Asked the instance's bump-platform workflow to pin v$VERSION."

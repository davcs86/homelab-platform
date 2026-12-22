#!/usr/bin/env bash
# release-guard.sh: prints the commit release.yml may tag as v$VERSION, or refuses. The commit is main's head; it
# passes only run from main, with a version above every vX.Y.Z tag, and with the newest CI Gate run on it green.
# A CI Gate still running is waited for (RELEASE_GUARD_WAIT_SECONDS, default 1500), not refused.
# Reads only; needs gh authenticated (GH_TOKEN; contents and checks: read) and GITHUB_REPOSITORY, GITHUB_REF, VERSION.
set -euo pipefail

refuse() { echo "::error::$1" >&2; exit 1; }
repo="${GITHUB_REPOSITORY:?}"
wait_seconds="${RELEASE_GUARD_WAIT_SECONDS:-1500}"
poll_seconds="${RELEASE_GUARD_POLL_SECONDS:-20}"

[ "${GITHUB_REF:-}" = refs/heads/main ] || refuse "a release runs from main, not '${GITHUB_REF:-}'"
[[ "${VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || refuse "the version is X.Y.Z"

tags="$(gh api "repos/$repo/git/matching-refs/tags/v" --jq '.[].ref')" || refuse "could not list the tags of $repo; nothing released"
newest="$(sed -n 's|^refs/tags/v\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$|\1|p' <<<"$tags" | sort -V | tail -n 1)"
! grep -qx "refs/tags/v$VERSION" <<<"$tags" || refuse "v$VERSION already exists"
if [ -n "$newest" ] && [ "$(printf '%s\n%s\n' "$newest" "$VERSION" | sort -V | tail -n 1)" != "$VERSION" ]; then
  refuse "v$VERSION is not above the newest tag, v$newest"
fi

sha="$(gh api "repos/$repo/commits/main" --jq .sha)" || refuse "could not read main's head"
waited=0
while :; do
  # The newest CI Gate run on the commit, as "<status> <conclusion>"; a re-run or a dispatched run adds another.
  gate="$(gh api "repos/$repo/commits/$sha/check-runs?check_name=CI%20Gate&per_page=100" \
    --jq '[.check_runs[] | select(.name == "CI Gate")] | sort_by(.started_at) | last | "\(.status // "missing") \(.conclusion // "none")"')" \
    || refuse "could not read the checks of $sha"
  case "$gate" in
    "completed success") break ;;
    completed\ *) refuse "CI Gate is ${gate#completed } on $sha" ;;
  esac
  [ "$waited" -lt "$wait_seconds" ] || refuse "CI Gate did not finish on $sha within ${wait_seconds}s (${gate%% *})"
  sleep "$poll_seconds"
  waited=$((waited + (poll_seconds > 0 ? poll_seconds : 1)))
done
echo "$sha"

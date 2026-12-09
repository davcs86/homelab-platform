#!/usr/bin/env bash
# Usage: push-rebase.sh <branch>. Fetches <branch>, rebases HEAD onto it and pushes, in the instance's repository; 4 tries.
# GIT_TOKEN authenticates in the URL only; pushers commit disjoint files, so a conflict is a bug and is not retried.
set -euo pipefail

branch="${1:?usage: push-rebase.sh <branch>}"
url="https://x-access-token:${GIT_TOKEN:?}@github.com/${GITHUB_REPOSITORY:?}.git"
git=(git -C "${PLATFORM_INSTANCE_DIR:?}" -c user.name="github-actions[bot]"
     -c user.email="41898282+github-actions[bot]@users.noreply.github.com")

for try in 1 2 3 4; do
  if "${git[@]}" fetch --quiet "$url" "$branch"; then
    if ! "${git[@]}" rebase --quiet --autostash FETCH_HEAD; then
      "${git[@]}" rebase --abort || true
      echo "::error::this run's commit conflicts with what is on $branch now; nothing was pushed"
      exit 1
    fi
    if "${git[@]}" push --quiet "$url" "HEAD:$branch"; then
      exit 0
    fi
  fi
  [ "$try" = 4 ] || sleep "$((5 << (try - 1)))"
done
echo "::error::could not push to $branch after 4 tries"
exit 1

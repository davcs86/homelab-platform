#!/usr/bin/env bash
# Galaxy's server fails now and then; an attempt that fails is retried with the response cache cleared.
set -euo pipefail
for attempt in 1 2 3; do
  if ansible-galaxy collection install -r requirements.yml -p collections --clear-response-cache; then
    exit 0
  fi
  [ "$attempt" = 3 ] || sleep "$((attempt * ${GALAXY_RETRY_SECONDS:-20}))"
done
# Galaxy stayed down: the same pins from the collections' own repositories. Dependencies would be resolved through Galaxy.
echo "::warning::ansible-galaxy could not reach Galaxy in 3 attempts; installing the pinned collections from git (requirements-git.yml)"
if ansible-galaxy collection install -r requirements-git.yml -p collections --no-deps --force \
  && python3 scripts/collections-installed.py; then
  exit 0
fi
echo "::error::the pinned collections could not be installed from Galaxy (3 attempts) or from git" >&2
exit 1

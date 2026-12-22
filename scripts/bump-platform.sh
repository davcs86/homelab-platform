#!/usr/bin/env bash
# Run from the platform's root by the bump-platform workflow: one PR moving every caller to one platform release.
# TAG and PLATFORM_REPOSITORY are data: checked, never evaluated. GH_TOKEN must be allowed to push workflow files.
set -euo pipefail

refuse() {
  echo "::error::$1; nothing proposed."
  exit 1
}

[ -n "${GH_TOKEN:-}" ] || refuse "set the PLATFORM_BUMP_TOKEN secret in the platform-bump environment (docs/runbooks/github-push-token.md)"
[[ "${TAG:-}" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+)?$ ]] || refuse "tag is not vX.Y.Z"
[[ "${PLATFORM_REPOSITORY:-}" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$ ]] || refuse "the platform repository is not <owner>/<name>"

repo_root="$(git -C "$PLATFORM_INSTANCE_DIR" rev-parse --show-toplevel)"
workflows="${repo_root}/.github/workflows"
# Every page: a named release may be past the first hundred.
releases="[]" page=1
while :; do
  batch="$(gh api "repos/${PLATFORM_REPOSITORY}/releases?per_page=100&page=${page}")" || refuse "could not list ${PLATFORM_REPOSITORY}'s releases"
  releases="$(python3 -c 'import json, sys; print(json.dumps(json.loads(sys.argv[1]) + json.loads(sys.argv[2])))' "$releases" "$batch")" \
    || refuse "the releases list is not JSON"
  [ "$(python3 -c 'import json, sys; print(len(json.loads(sys.argv[1])))' "$batch")" -eq 100 ] || break
  page=$((page + 1))
done
tag="$(python3 scripts/bump_platform.py pick --now "$(date +%s)" --tag "${TAG:-}" <<<"$releases")" || refuse "no release to pin"
if [ -z "$tag" ]; then
  echo "The platform has no release yet; nothing to propose." | tee -a "$GITHUB_STEP_SUMMARY"
  exit 0
fi
commit="$(gh api "repos/${PLATFORM_REPOSITORY}/commits/${tag}" --jq .sha)" || refuse "could not resolve ${tag} to a commit"
[[ "$commit" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || refuse "${tag} did not resolve to a full commit SHA"

out="$(python3 scripts/bump_platform.py rewrite --workflows "$workflows" --repository "$PLATFORM_REPOSITORY" \
  --commit "$commit" --tag "$tag")" || refuse "the callers could not be moved to ${tag}"
changed="$(sed -n 's/^changed=//p' <<<"$out")"
previous="$(sed -n 's/^previous=//p' <<<"$out")"
previous_tag="$(sed -n 's/^previous_tag=//p' <<<"$out")"
if [ "$changed" != true ]; then
  echo "The callers already pin ${PLATFORM_REPOSITORY} ${tag} or a newer release." | tee -a "$GITHUB_STEP_SUMMARY"
  exit 0
fi
notes="$(python3 scripts/bump_platform.py notes --tag "$tag" --after "$previous_tag" <<<"$releases")" || refuse "could not collect the release notes"

branch="bump/platform"
title="Bump the platform to ${tag}"
# --head matches fork branches of the same name too; only this repository's PRs count.
prs="$(gh pr list --head "$branch" --state all --limit 200 --json state,number,url,title,isCrossRepository)"
prs="$(jq '[.[] | select(.isCrossRepository == false)]' <<<"$prs")"
open_number="$(jq -r '[.[] | select(.state == "OPEN")][0].number // empty' <<<"$prs")"
open_url="$(jq -r '[.[] | select(.state == "OPEN")][0].url // empty' <<<"$prs")"
open_title="$(jq -r '[.[] | select(.state == "OPEN")][0].title // empty' <<<"$prs")"
rejected="$(jq -r --arg t "$title" '[.[] | select(.state == "CLOSED" and .title == $t)][0].url // empty' <<<"$prs")"
if [ -n "$open_number" ] && [ "$open_title" = "$title" ]; then
  echo "${tag} is already proposed: ${open_url}" | tee -a "$GITHUB_STEP_SUMMARY"
  exit 0
fi
if [ -n "$rejected" ]; then
  echo "::warning::${tag} was rejected (PR closed without merging: ${rejected}); not proposed again."
  echo "${tag} was rejected (PR closed without merging: ${rejected}); not proposed again." >>"$GITHUB_STEP_SUMMARY"
  exit 0
fi

git -C "$repo_root" checkout -B "$branch"
git -C "$repo_root" add -- .github/workflows
git -C "$repo_root" -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
  commit -m "$title"
# One branch, rebuilt from main each time: the force push is what lets an open PR be reused.
git -C "$repo_root" push --force "https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git" "HEAD:refs/heads/${branch}"
{
  echo "Previous: \`${previous}\`"
  echo "New: \`${commit}\` (${tag}): https://github.com/${PLATFORM_REPOSITORY}/releases/tag/${tag}"
  echo
  echo "Every caller moves together, the home callers' \`platform_ref\` included. Merging deploys nothing: run \`deploy\` with"
  echo "\`mode: plan\` afterwards, then \`deploy\` (tailnet)."
  echo "This branch is rebuilt by the bump-platform workflow; commits added to it by hand are lost."
  echo
  echo "The notes of every release this moves past or to, newest first; do each one's operator actions:"
  echo
  printf '%s\n' "$notes"
} >"$RUNNER_TEMP/bump-body.md"
if [ -n "$open_number" ]; then
  gh api -X PATCH "repos/${GITHUB_REPOSITORY}/pulls/${open_number}" -f title="$title" -F body=@"$RUNNER_TEMP/bump-body.md" >/dev/null
  url="$open_url"
  verb="Updated"
else
  url="$(gh pr create --base main --head "$branch" --title "$title" --body-file "$RUNNER_TEMP/bump-body.md")"
  verb="Opened"
fi
echo "${verb} ${url}" | tee -a "$GITHUB_STEP_SUMMARY"

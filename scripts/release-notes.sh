#!/usr/bin/env bash
# release-notes.sh: prints the notes of release v$VERSION at $SHA: GitHub's generated notes, under the "## Operator actions"
# section of each pull request they link. Writes nothing; needs gh (GH_TOKEN), jq, GITHUB_REPOSITORY.
set -euo pipefail

refuse() { echo "::error::$1" >&2; exit 1; }
repo="${GITHUB_REPOSITORY:?}"
[[ "${VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || refuse "the version is X.Y.Z"
[[ "${SHA:-}" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || refuse "the commit is not a full SHA"

notes="$(gh api -X POST "repos/$repo/releases/generate-notes" -f tag_name="v$VERSION" -f target_commitish="$SHA" --jq .body)" \
  || refuse "could not generate the notes of v$VERSION"
numbers="$(grep -o "https://github\.com/$repo/pull/[0-9][0-9]*" <<<"$notes" | sed 's|.*/||' | sort -un)" || true
actions=""
for n in $numbers; do
  pr="$(gh api "repos/$repo/pulls/$n")" || refuse "could not read pull request #$n"
  # The section ends at the next heading of its level or above; a fenced block's lines are never headings.
  section="$(jq -r '.body // ""' <<<"$pr" | tr -d '\r' | awk '
    /^```/ { fence = !fence }
    !fence && /^## Operator actions[ \t]*$/ { on = 1; next }
    !fence && on && /^##? / { on = 0 }
    on' | sed '/[^[:space:]]/,$!d')"
  if [ -n "$section" ] && [[ ! "${section,,}" =~ ^[[:space:]]*(none|n/a)\.?[[:space:]]*$ ]]; then
    actions+="### $(jq -r .title <<<"$pr") (#$n)"$'\n\n'"$section"$'\n\n'
  fi
done
[ -z "$actions" ] || printf '## Operator actions\n\n%s' "$actions"
printf '%s\n' "$notes"

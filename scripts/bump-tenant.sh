#!/usr/bin/env bash
# Run from the platform's root by the bump-tenants workflow, once per `scripts/tenant_model.py bump-matrix` item.
# TENANT_JSON and DIGESTS are data: parsed and checked, never evaluated. The digest lookup supports ghcr.io only.
set -euo pipefail

# shellcheck source=scripts/instance.sh
. "$(dirname "$0")/instance.sh"
versions="$EDGE_TENANT_VERSIONS"
docs="$EDGE_TENANT_VERSIONS_DOC"

tenant_re='^[a-z][a-z0-9]*(-[a-z0-9]+)*$'
source_re='^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$'
dot_repo_re='/\.\.?$'
name_re='^[a-z][a-z0-9_-]*$'
pin_re='^[a-z][a-z0-9_]*$'
repository_re='^[a-z0-9.-]+(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)+$'
revision_re='^([0-9a-f]{40}|[0-9a-f]{64})$'
previous_re='^sha256:[0-9a-f]{64}$'
digest_pair_re='[a-z][a-z0-9_-]*=sha256:[0-9a-f]{64}'
digests_re="^${digest_pair_re}(,${digest_pair_re})*\$"

refuse() {
  echo "::error::$1; nothing proposed."
  exit 1
}

item_shape='length == 1 and (.[0] | type == "object"
  and ([.tenant, .source] | all(type == "string" and length > 0))
  and (.images | type == "array" and length > 0)
  and all(.images[]; type == "object" and ([.name, .pin, .repository] | all(type == "string" and length > 0))))'
jq -es "$item_shape" <<<"${TENANT_JSON:-}" >/dev/null 2>&1 || refuse "TENANT_JSON is not one item of the bump matrix"
fields="$(jq -r '([.tenant, .source], (.images[] | [.name, .pin, .repository])) | @tsv' <<<"$TENANT_JSON")"
names=() pins=() repos=()
{
  IFS=$'\t' read -r tenant source_repo
  while IFS=$'\t' read -r name pin repo; do
    names+=("$name") pins+=("$pin") repos+=("$repo")
  done
} <<<"$fields"

[[ "$tenant" =~ $tenant_re && ${#tenant} -le 32 ]] || refuse "the matrix item's tenant is not a tenant name"
[[ "$source_repo" =~ $source_re && ! "$source_repo" =~ $dot_repo_re ]] || refuse "${tenant}: source is not <owner>/<repo> on GitHub"
for i in "${!names[@]}"; do
  [[ "${names[i]}" =~ $name_re && ${#names[i]} -le 32 ]] || refuse "${tenant}: image $((i + 1))'s name is not an image key"
  [[ "${pins[i]}" =~ $pin_re ]] || refuse "${tenant} image ${names[i]}: pin is not a variable name"
  [[ "${repos[i]}" =~ $repository_re ]] || refuse "${tenant} image ${names[i]}: repository is not <registry host>/<path>"
  [ "${repos[i]%%/*}" = ghcr.io ] \
    || refuse "${tenant} image ${names[i]}: ${repos[i]} is not on ghcr.io, the only registry the digest lookup supports"
  for ((j = 0; j < i; j++)); do
    if [ "${names[j]}" = "${names[i]}" ] || [ "${pins[j]}" = "${pins[i]}" ]; then
      refuse "${tenant}: image ${names[i]} or its pin is listed twice"
    fi
  done
done

given=()
if [ -n "${DIGESTS:-}" ]; then
  [[ "$DIGESTS" =~ $digests_re ]] || refuse "${tenant}: DIGESTS is not <image>=sha256:<64 hex>, comma-separated"
  IFS=, read -ra pairs <<<"$DIGESTS"
  for pair in "${pairs[@]}"; do
    found=""
    for i in "${!names[@]}"; do
      [ "${pair%%=*}" = "${names[i]}" ] || continue
      [ -z "${given[i]:-}" ] || refuse "${tenant}: DIGESTS names image ${names[i]} twice"
      given[i]="${pair#*=}" found=1
    done
    [ -n "$found" ] || refuse "${tenant}: DIGESTS names image ${pair%%=*}, which ${tenant} does not have"
  done
fi

changed=() previous=() revision=()
for i in "${!names[@]}"; do
  out="${RUNNER_TEMP}/bump-${names[i]}.out"
  : >"$out"
  args=(--var "${pins[i]}" --image "${repos[i]}")
  [ -z "${given[i]:-}" ] || args+=(--digest "${given[i]}")
  GITHUB_OUTPUT="$out" python3 scripts/bump_image_pin.py "${args[@]}"
  changed[i]=false previous[i]="" revision[i]=""
  while IFS='=' read -r key value; do
    case "$key" in
      changed) changed[i]="$value" ;;
      previous) previous[i]="$value" ;;
      revision) revision[i]="$value" ;;
      digest | short) ;;
      *) refuse "${tenant} image ${names[i]}: bump_image_pin.py wrote an unexpected output line" ;;
    esac
  done <"$out"
  case "${changed[i]}:${revision[i]}" in
    false: | true:unknown) ;;
    true:*) [[ "${revision[i]}" =~ $revision_re ]] \
      || refuse "${tenant} image ${names[i]}: bump_image_pin.py reported a revision that is not 40 or 64 lowercase hex or unknown" ;;
    *) refuse "${tenant} image ${names[i]}: bump_image_pin.py reported neither a changed pin with its revision nor an unchanged one" ;;
  esac
  case "${changed[i]}:${previous[i]}" in
    false:) ;;
    true:*) [[ "${previous[i]}" =~ $previous_re ]] \
      || refuse "${tenant} image ${names[i]}: bump_image_pin.py reported a previous pin that is not sha256:<64 lowercase hex>" ;;
    *) refuse "${tenant} image ${names[i]}: bump_image_pin.py reported a previous pin for an unchanged image" ;;
  esac
done

any_changed=false
for c in "${changed[@]}"; do
  if [ "$c" = true ]; then any_changed=true; fi
done
if [ "$any_changed" = false ]; then
  if [ "${#names[@]}" = 1 ]; then
    echo "${tenant} pin is up to date." >>"$GITHUB_STEP_SUMMARY"
  else
    echo "${tenant} pins are up to date." >>"$GITHUB_STEP_SUMMARY"
  fi
  exit 0
fi

# More than one docs row for an image is ambiguous: its commit is then unknown.
# shellcheck disable=SC2016
pinned_commit() {
  local found
  found="$(grep -F "\`$1\`" "$docs" | sed -nE 's/.*commit `([0-9a-f]{7}|unknown)`.*/\1/p')"
  case "$found" in *$'\n'*) echo unknown ;; *) echo "$found" ;; esac
}
# A 7-character value is the docs row's: only then is a prefix compared.
same_commit() {
  case "${#1}:${#2}" in
    40:40 | 64:64) [ "$1" = "$2" ] ;;
    7:40 | 40:7 | 7:64 | 64:7) [ "${1:0:7}" = "${2:0:7}" ] ;;
    *) false ;;
  esac
}
pinned_digest() {
  sed -nE "s/^$1: \".*@(sha256:[0-9a-f]{64})\"\$/\\1/p" "$versions"
}

if [ "${#names[@]}" = 1 ]; then
  REVISION="${revision[0]}"
else
  # An unchanged image prints no revision, so its pinned commit is read from the instance's docs/tenant-versions.md.
  full=""
  for i in "${!names[@]}"; do
    revision[i]="${revision[i]:-$(pinned_commit "${pins[i]}")}"
    if [ -z "$full" ] && [[ "${revision[i]}" =~ $revision_re ]]; then full="${revision[i]}"; fi
  done
  agree=true detail="" detail_md=""
  for i in "${!names[@]}"; do
    if [ -z "${revision[i]}" ] || [ "${revision[i]}" = unknown ] || ! same_commit "${revision[i]}" "$full"; then agree=false; fi
    detail+="${detail:+, }${names[i]} ${revision[i]:-?}"
    detail_md+="${detail_md:+, }${names[i]} \`${revision[i]:-?}\`"
  done
  if [ "$agree" = false ]; then
    echo "::warning::${tenant} images are from different commits or unlabelled (${detail}); nothing proposed."
    echo "${tenant} images are from different commits or unlabelled (${detail_md}); nothing proposed." >>"$GITHUB_STEP_SUMMARY"
    exit 0
  fi
  REVISION="$full"
fi

digest=()
for i in "${!names[@]}"; do
  digest[i]="$(pinned_digest "${pins[i]}")"
done
branch="bump/${tenant}"
if [ "${#names[@]}" = 1 ]; then
  title="Bump ${tenant} to sha256:${digest[0]:7:12}…"
  proposed="${digest[0]} is" proposed_md="\`${digest[0]}\` is"
  rejected_one="${digest[0]} was" rejected_md="\`${digest[0]}\` was"
  newer="a newer image is"
else
  title="Bump ${tenant} to" sep=" "
  for i in "${!names[@]}"; do
    title+="${sep}${names[i]} sha256:${digest[i]:7:12}…" sep=" / "
  done
  proposed="these digests are" proposed_md="these digests are"
  rejected_one="this bump was" rejected_md="this bump was"
  newer="newer images are"
fi
remote="https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"
# --head matches fork branches of the same name too; only this repository's PRs count.
prs="$(gh pr list --head "$branch" --state all --limit 200 --json state,number,url,title,headRefOid,isCrossRepository)"
prs="$(jq '[.[] | select(.isCrossRepository == false)]' <<<"$prs")"
open_number="$(jq -r '[.[] | select(.state == "OPEN")][0].number // empty' <<<"$prs")"
open_url="$(jq -r '[.[] | select(.state == "OPEN")][0].url // empty' <<<"$prs")"
open_title="$(jq -r '[.[] | select(.state == "OPEN")][0].title // empty' <<<"$prs")"
open_head="$(jq -r '[.[] | select(.state == "OPEN")][0].headRefOid // empty' <<<"$prs")"
rejected="$(jq -r --arg t "$title" '[.[] | select(.state == "CLOSED" and .title == $t)][0].url // empty' <<<"$prs")"
behind=0
if [ -n "$open_number" ] && [ "$open_title" = "$title" ]; then
  # Bump PRs edit adjacent lines, so one merging leaves the other unmergeable: a head behind main is rebuilt.
  if ! behind="$(gh api "repos/${GITHUB_REPOSITORY}/compare/${GITHUB_SHA}...${open_head}" --jq .behind_by)" \
    || ! [[ "$behind" =~ ^[0-9]+$ ]]; then
    echo "::error::could not tell whether ${open_url} is behind main; it is left as is."
    exit 1
  fi
  [ "$behind" = 0 ] || echo "${open_url} is ${behind} commit(s) behind main; rebuilding its branch."
fi
if [ -n "$open_number" ] && [ "$open_title" = "$title" ] && [ "$behind" = 0 ]; then
  echo "${proposed} already proposed: ${open_url}"
  echo "${proposed_md} already proposed: ${open_url}" >>"$GITHUB_STEP_SUMMARY"
  runs="$(gh run list --workflow ci.yml --branch "$branch" --limit 20 --json headSha)"
  ran="$(jq -r --arg h "$open_head" '[.[] | select(.headSha == $h)] | length' <<<"$runs")"
  if [ "$ran" = 0 ]; then
    echo "No ci run for its head ${open_head}; starting one."
    gh workflow run ci.yml --ref "$branch"
  fi
  exit 0
fi
if [ -n "$rejected" ] && [ "$behind" = 0 ]; then
  echo "::warning::${rejected_one} rejected (PR closed without merging: ${rejected}); not proposed again."
  echo "${rejected_md} rejected (PR closed without merging: ${rejected}); not proposed again." >>"$GITHUB_STEP_SUMMARY"
  exit 0
fi
# The tenant's manifest is vendored from the commit its images were built from; an unlabelled image keeps the one in place.
vendored=()
manifest_line="Manifest: not vendored (the images carry no source commit)."
if [[ "$REVISION" =~ $revision_re ]]; then
  vout="${RUNNER_TEMP}/vendor-manifest.out"
  status=0
  python3 scripts/vendor_manifest.py --tenant "$tenant" --source "$source_repo" --commit "$REVISION" >"$vout" || status=$?
  case "$status" in
    0) ;;
    3)
      echo "::warning::${tenant} has no platform-tenant.yml at ${REVISION}; nothing proposed."
      echo "${tenant} has no platform-tenant.yml at \`${REVISION}\`; nothing proposed." >>"$GITHUB_STEP_SUMMARY"
      exit 0
      ;;
    *) refuse "${tenant}: its platform-tenant.yml at ${REVISION} could not be vendored" ;;
  esac
  manifest_changed=""
  while IFS='=' read -r key value; do
    case "$key" in
      manifest | registry) vendored+=("$value") ;;
      manifest_changed) manifest_changed="$value" ;;
      *) refuse "${tenant}: vendor_manifest.py wrote an unexpected output line" ;;
    esac
  done <"$vout"
  if [ "${#vendored[@]}" != 2 ] || ! [[ "$manifest_changed" =~ ^(true|false)$ ]]; then
    refuse "${tenant}: vendor_manifest.py reported no manifest and registry"
  fi
  manifest_line="Manifest: platform-tenant.yml at \`${REVISION}\`, $([ "$manifest_changed" = true ] && echo changed || echo unchanged)."
fi
# The instance may sit outside the directory this runs in: git works in the repository that holds it.
git -C "$PLATFORM_INSTANCE_DIR" checkout -B "$branch"
git -C "$PLATFORM_INSTANCE_DIR" add "$versions" "$docs" "${vendored[@]}"
git -C "$PLATFORM_INSTANCE_DIR" -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
  commit -m "$title"
# One branch, rebuilt from main each time: the force push is what lets the open PR be reused.
git -C "$PLATFORM_INSTANCE_DIR" push --force "$remote" "HEAD:refs/heads/${branch}"
if [ "$REVISION" = unknown ]; then
  source="Source commit: unknown (this image has no org.opencontainers.image.revision label)."
else
  source="Source commit, as labelled by the image (not verified): https://github.com/${source_repo}/commit/${REVISION}"
fi
{
  if [ "${#names[@]}" = 1 ]; then
    echo "Previous: \`${previous[0]}\`"
    echo "New: \`${digest[0]}\`"
  else
    for i in "${!names[@]}"; do
      echo "${names[i]^^} previous: \`${previous[i]:-${digest[i]}}\`"
      echo "${names[i]^^} new: \`${digest[i]}\`$([ -n "${previous[i]}" ] || echo ' (unchanged)')"
    done
  fi
  echo
  echo "$source"
  echo "$manifest_line"
  echo
  echo "Merging this deploys nothing: run deploy (tailnet) afterwards."
  echo "CI for this PR was started by the bump-tenants workflow (PRs opened with the workflow token do not trigger it)."
  echo "This branch is rebuilt by that workflow when ${newer} published; commits added to it by hand are lost."
} >"$RUNNER_TEMP/bump-body.md"
if [ -n "$open_number" ]; then
  gh api -X PATCH "repos/${GITHUB_REPOSITORY}/pulls/${open_number}" -f title="$title" -F body=@"$RUNNER_TEMP/bump-body.md" >/dev/null
  url="$open_url"
  verb="Updated"
else
  url="$(gh pr create --base main --head "$branch" --title "$title" --body-file "$RUNNER_TEMP/bump-body.md")"
  verb="Opened"
fi
gh workflow run ci.yml --ref "$branch"
echo "${verb} ${url}" | tee -a "$GITHUB_STEP_SUMMARY"

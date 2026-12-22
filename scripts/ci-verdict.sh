#!/usr/bin/env bash
# ci-verdict.sh: what a CI run has to run (ci.yml's verdict and ci-gate jobs). It is run in the checkout it
# judges, of the repository GITHUB_REPOSITORY names, whose CI is .github/workflows/ci.yml with a gate named CI Gate.
#   ci-verdict.sh name <tree>   prints the name of the artifact a run uploads once every job of it passed <tree>
#   ci-verdict.sh find <tree>   prints the URL of a run that passed <tree>, or nothing
#   ci-verdict.sh gate <run> <result>...   fails unless every job passed, or <run> is false (the verdict said not to run
#                                          these jobs), none failed and one, the verdict itself, passed
#   ci-verdict.sh docs-only <base> <path>...   exits 0 when HEAD differs from commit <base> in documentation only, else 1:
#                                              a <path> ending in / is a directory, any other is one file
#   ci-verdict.sh green-push <commit>   prints the URL of a green ci.yml run of <commit>'s push to main, or nothing
# The tree (git rev-parse 'HEAD^{tree}') is every file of the commit, the workflows and these scripts included, so
# two commits with one tree are the same input to every job that reads nothing else: a pull request's merge commit
# and the commit main gets when it merges with main unmoved, most often. find believes an artifact only when it has
# not expired and its run is ci.yml's, in this repository, a pull request's, green, and of the head of the pull request
# GitHub lists as merged into GITHUB_SHA: any branch's run can upload any name, the merged one's workflow is in the
# merged diff. Not closed: a run of that same head commit in a pull request against another base (GitHub keeps no link
# from a run to its pull request once merged), which takes write access to this repository.
# It prints nothing when in doubt, GitHub not answering included, and the caller then runs everything.
# docs-only counts a rename as its two paths, and anything it cannot read as "not only documentation".
# Reads only (docs-only may fetch <base>). find and green-push need gh authenticated (GH_TOKEN, actions: read,
# pull-requests: read) and jq; name, gate and docs-only call no API.
set -euo pipefail
shopt -s inherit_errexit

usage() {
  echo "usage: ci-verdict.sh name <tree> | find <tree> | gate <run> <result>... | docs-only <base> <path>... | green-push <commit>" >&2
  exit 2
}
if [ "${1:-}" = gate ]; then
  [ $# -ge 3 ] || usage
  run="$2"
  shift 2
  ok=1 passed=0
  for r in "$@"; do
    case "$r" in
      success) passed=1 ;;
      skipped) [ "$run" = false ] || ok=0 ;;
      *) ok=0 ;;
    esac
  done
  case "$run" in true | false) ;; *) ok=0 ;; esac
  if [ "$ok" = 1 ] && [ "$passed" = 1 ]; then exit 0; fi
  echo "ci-verdict.sh: run=$run, results: $*" >&2
  exit 1
fi
# shellcheck disable=SC2015 # the last command runs when a test before it is false, as meant
[ $# -ge 2 ] && [[ "$2" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || usage
if [ "$1" = docs-only ]; then [ $# -ge 3 ] || usage; else [ $# -eq 2 ] || usage; fi
name="ci-green-$2"

case "$1" in
  name) echo "$name" ;;
  find)
    repo="${GITHUB_REPOSITORY:?}"
    [[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || exit 0
    if ! runs="$(gh api "repos/${repo}/actions/artifacts?name=${name}&per_page=100" \
      --jq '.artifacts[] | select((.expired | not) and .workflow_run.repository_id == .workflow_run.head_repository_id) | .workflow_run.id')"; then
      echo "ci-verdict.sh: cannot list the artifacts named $name; taking the tree as not passed" >&2
      exit 0
    fi
    [ -n "$runs" ] || exit 0
    # GitHub may list the merged pull request a moment after the push: asked CI_VERDICT_TRIES times.
    heads=""
    for try in $(seq 1 "${CI_VERDICT_TRIES:-3}"); do
      [ "$try" = 1 ] || sleep "${CI_VERDICT_WAIT:-5}"
      heads="$(gh api "repos/${repo}/commits/${GITHUB_SHA}/pulls" \
        --jq ".[] | select(.merged_at != null and .merge_commit_sha == \"${GITHUB_SHA}\" and .head.repo.full_name == \"${repo}\") | .head.sha")" || heads=""
      [ -z "$heads" ] || break
    done
    if [ -z "$heads" ]; then
      echo "ci-verdict.sh: no pull request is listed as merged into $GITHUB_SHA; taking the tree as not passed" >&2
      exit 0
    fi
    for run in $runs; do
      found="$(gh api "repos/${repo}/actions/runs/${run}" \
        --jq 'select(.path == ".github/workflows/ci.yml" and .repository.id == .head_repository.id and .event == "pull_request" and .conclusion == "success") | "\(.head_sha) \(.html_url)"')" || continue
      if [ -n "$found" ] && grep -qxF "${found%% *}" <<<"$heads"; then
        echo "${found#* }"
        exit 0
      fi
    done
    ;;
  docs-only)
    base="$2"
    shift 2
    git cat-file -e "$base^{commit}" 2>/dev/null || git fetch -q --depth=1 origin "$base" 2>/dev/null || true
    if ! paths="$(git diff --no-renames --name-only "$base" HEAD --)"; then
      echo "ci-verdict.sh: cannot compare $base with HEAD; taking the change as not only documentation" >&2
      exit 1
    fi
    [ -n "$paths" ] || exit 1
    # git quotes a path with an unusual character, which then matches nothing here.
    while IFS= read -r path; do
      doc=0
      for d in "$@"; do
        if [[ "$d" == */ && "$path" == "$d"* ]] || [ "$path" = "$d" ]; then doc=1; fi
      done
      [ "$doc" = 1 ] || exit 1
    done <<<"$paths"
    ;;
  green-push)
    repo="${GITHUB_REPOSITORY:?}"
    # On an error gh prints GitHub's answer on stdout, so nothing of a failed call is passed on.
    if url="$(gh api "repos/${repo}/actions/workflows/ci.yml/runs?head_sha=$2&branch=main&event=push&status=success" \
      --jq "[.workflow_runs[] | select(.head_sha == \"$2\" and .head_branch == \"main\" and .event == \"push\" and .conclusion == \"success\")][0].html_url // empty")"; then
      [ -z "$url" ] || echo "$url"
    else
      echo "ci-verdict.sh: cannot list the runs of $2; taking it as not passed" >&2
    fi
    ;;
  *) usage ;;
esac

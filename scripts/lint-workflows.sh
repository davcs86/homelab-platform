#!/usr/bin/env bash
# lint-workflows.sh [dir]: runs the actionlint pinned in versions.yml (sha256 checked) on dir's .github/workflows
# (default: the current directory). Its shellcheck and pyflakes passes are off: they run the runner's own versions.
set -euo pipefail
[ $# -le 1 ] || { echo "usage: lint-workflows.sh [dir]" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"
pin() { sed -n "s/^$1: \"\(.*\)\"\$/\1/p" "$root/versions.yml"; }
version="$(pin actionlint_version)"; sha="$(pin actionlint_linux_amd64_sha256)"
# shellcheck disable=SC2015
[ -n "$version" ] && [ -n "$sha" ] || { echo "lint-workflows: no actionlint pin in versions.yml" >&2; exit 1; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/a.tgz" "https://github.com/rhysd/actionlint/releases/download/v${version}/actionlint_${version}_linux_amd64.tar.gz"
echo "$sha  $tmp/a.tgz" | sha256sum -c --quiet - || { echo "lint-workflows: checksum mismatch for v${version}" >&2; exit 1; }
tar -xzf "$tmp/a.tgz" -C "$tmp" actionlint
cd "${1:-.}"
# actionlint 1.7.12 does not know these two properties of the job context, which each reusable workflow reads.
"$tmp/actionlint" -shellcheck= -pyflakes= -ignore 'property "workflow_(sha|repository)" is not defined in object type'

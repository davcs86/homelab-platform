#!/usr/bin/env bash
# install-gitleaks.sh <dir>: puts the gitleaks pinned in versions.yml into <dir>, after checking the tarball's sha256.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: install-gitleaks.sh <dir>" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"
version="$("$root/scripts/pin.sh" gitleaks_version)"
sha="$("$root/scripts/pin.sh" gitleaks_linux_x64_sha256)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/g.tgz" "https://github.com/gitleaks/gitleaks/releases/download/v${version}/gitleaks_${version}_linux_x64.tar.gz"
echo "$sha  $tmp/g.tgz" | sha256sum -c --quiet - || { echo "install-gitleaks: checksum mismatch for v${version}" >&2; exit 1; }
mkdir -p "$1"; tar -xzf "$tmp/g.tgz" -C "$1" gitleaks

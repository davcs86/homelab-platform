#!/usr/bin/env bash
# image-scan.sh <dir> [<name>=<archive.tar>]...: scans those archives, then each image named on stdin (name<TAB>ref with a
# digest), with the pinned Trivy; leaves <dir>/reports/names and a <name>.json per image scanned, for image_scan.py report.
# The scanner gets no Docker socket and no network while it reads an image. IMAGE_SCAN_ACCEPTED: a .trivyignore.yaml, if it exists.
set -uo pipefail
usage() { echo "usage: image-scan.sh <dir> [<name>=<archive.tar>]...   (name<TAB>ref lines on stdin)" >&2; exit 2; }
refuse() { echo "image-scan: $1" >&2; exit 2; }
[ $# -ge 1 ] || usage
here="$(cd "$(dirname "$0")" && pwd)"
dir="$1"
shift

names=() refs=() archives=()
add() {  # <name> <ref or empty> <archive or empty>
  [[ "$1" =~ ^[a-z0-9_]+$ ]] || refuse "not an image name: $1"
  for seen in ${names[@]+"${names[@]}"}; do [ "$seen" != "$1" ] || refuse "$1 is named twice"; done
  names+=("$1") refs+=("$2") archives+=("$3")
}
for arg in "$@"; do
  [[ "$arg" == ?*=?* ]] || refuse "not <name>=<archive.tar>: $arg"
  add "${arg%%=*}" "" "${arg#*=}"
done
while IFS= read -r line || [ -n "$line" ]; do
  [ -n "$line" ] || continue
  [[ "$line" =~ ^([^[:space:]]+)$'\t'([^[:space:]@]+@sha256:[0-9a-f]{64})$ ]] || refuse "not name<TAB>image@sha256:<64 hex>: $line"
  add "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" ""
done
[ "${#names[@]}" -gt 0 ] || refuse "nothing to scan"

trivy="$("$here/pin.sh" trivy_image)" || exit 1
mkdir -p "$dir/img" "$dir/cache" "$dir/reports" || exit 1
dir="$(cd "$dir" && pwd -P)"
printf '%s\n' "${names[@]}" > "$dir/reports/names"
accepted=()
if [ -n "${IMAGE_SCAN_ACCEPTED:-}" ] && [ -f "$IMAGE_SCAN_ACCEPTED" ]; then
  accepted=("$(cd "$(dirname "$IMAGE_SCAN_ACCEPTED")" && pwd -P)/$(basename "$IMAGE_SCAN_ACCEPTED")")
fi

docker run --rm -v "$dir/cache:/root/.cache" "$trivy" image --download-db-only --quiet || {
  echo "::error::image-scan: the vulnerability database could not be downloaded; nothing was scanned"
  exit 1
}

skip() { echo "::warning::image-scan: $1 was not scanned: $2"; }
for i in "${!names[@]}"; do
  name="${names[$i]}" ref="${refs[$i]}" archive="${archives[$i]}"
  rm -f "$dir/reports/$name.json"
  if [ -n "$ref" ]; then
    archive="$dir/img/$name.tar"
    docker pull -q "$ref" > /dev/null || { skip "$name" "pull failed"; continue; }
    docker save -o "$archive" "$ref" || { skip "$name" "save failed"; continue; }
  fi
  [ -f "$archive" ] || { skip "$name" "no archive at $archive"; continue; }
  archive="$(cd "$(dirname "$archive")" && pwd -P)/$(basename "$archive")"
  docker run --rm --network none -v "$dir/cache:/root/.cache:ro" -v "$archive:/image.tar:ro" -v "$dir/reports:/out" \
    ${accepted[@]+-v "${accepted[0]}:/accepted.yaml:ro"} "$trivy" image --input /image.tar \
    --skip-db-update --skip-java-db-update --skip-version-check --offline-scan --cache-backend memory \
    --scanners vuln --severity CRITICAL,HIGH --format json --output "/out/$name.json" --quiet \
    ${accepted[@]+--ignorefile /accepted.yaml} || { rm -f "$dir/reports/$name.json"; skip "$name" "the scanner failed"; }
done
exit 0

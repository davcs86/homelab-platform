# Image scan

A daily scan of every container image the edge pins, for known vulnerabilities. It answers one question: has a CVE been
published for something already deployed? It reads no secret and changes nothing; its only output is the run's summary.

## What runs

The reusable workflow `platform-scan-images.yml`, called from the instance's repository on a schedule:

```yaml
jobs:
  scan:
    permissions:
      contents: read
    uses: <owner>/homelab-platform/.github/workflows/platform-scan-images.yml@<the commit the other callers name>
    with:
      gate: false   # report only; remove the line once the findings are answered
```

It scans, by digest:

- every `*_image` pin of `versions.yml` (`ubuntu_image`, the droplet's operating system, is no container image);
- every `*_image` pin of the instance's `tenant-versions.yml`;
- Caddy as the edge runs it: built from `roles/stack/files/caddy/Dockerfile` with the six pinned build arguments, in
  place of its two base images.

A pin added to either file is scanned from then on (`scripts/image_scan.py`); one written in another shape stops the run.
The scanner is the pinned Trivy (`trivy_image`). Each image is pulled and saved by Docker, then read by a scanner
container that has no network and no Docker socket. The vulnerability database is downloaded at the start of each run.

The platform's own CI runs the same scripts on the built Caddy image and the core pins, report only (`image-scan` job).

## Reading the summary

One line of totals, then a heading per image: `<name>: <n> finding(s)` with a table (CVE, package, installed version,
fixed version, severity, package URL), or `<name>: not scanned`. Only critical and high findings are listed.

The run fails when:

- an image was **not scanned**: its pull failed, the scanner failed (a malformed `.trivyignore.yaml` does this to every
  image), or the scanner found no package in it. This fails whatever `gate` says: a scan that did not happen is not a pass.
- `gate` is true (the default) and an image has a finding.

## Answering a finding

1. **Bump the pin** when the fix is in a newer release: the row's `Fixed` column names the fixed version of the package,
   and the image's own release notes say which release carries it. Core pins: `versions.yml` and its row in
   `docs/versions.md`. A Go standard library finding in Caddy is fixed by `caddy_go_toolchain`. Tenant images: the
   tenant's repository, then its bump.
2. **Accept it** when there is no fix to take, or the finding does not apply, in `instance/.trivyignore.yaml` (Trivy's
   own format; the file is optional):

   ```yaml
   vulnerabilities:
     - id: CVE-0000-00000
       purls: ["pkg:golang/stdlib@v1.2.3"]
       expired_at: 2027-03-01
       statement: fixed upstream in 1.2.4; waiting for a release of the image built with it
   ```

   Give every entry a `statement` and an `expired_at`: an entry without a date accepts the finding for ever, and nothing
   checks that. Copy the row's package URL, version included, into `purls`: the entry then stops applying by itself when
   a bump changes that version. An entry without `purls` accepts the CVE in every package of every image, and a package
   URL without a version accepts it in every version.

## What it does not cover

- Whether the vulnerable code is reachable. A library that is installed but never loaded is listed like one that is.
- Packages and binaries installed on a host: Docker, Tailscale, pgBackRest, sops, the Beszel agent. They move only when
  their pin is bumped.
- The home side's images and guests.

## By hand

```sh
python3 scripts/image_scan.py targets --core > /tmp/targets
scripts/image-scan.sh /tmp/image-scan < /tmp/targets
python3 scripts/image_scan.py report /tmp/image-scan/reports --gate true
```

Without `--core`, `targets` adds the instance's tenant pins. Set `IMAGE_SCAN_ACCEPTED` to a `.trivyignore.yaml` to apply it.

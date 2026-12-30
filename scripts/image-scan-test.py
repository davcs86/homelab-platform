#!/usr/bin/env python3
"""The image scan: scripts/image_scan.py lists every *_image pin but Caddy's two bases and refuses a pin in another shape;
its report fails on an image without a usable Trivy report whatever the gate says, and on a finding only when gated;
scripts/image-scan.sh scans each image offline with no Docker socket and goes on past one that fails (fake docker)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import image_scan  # noqa: E402
import instance  # noqa: E402
import tenant_test_vars  # noqa: E402
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

tenant_test_vars.require_example()

CORE = instance.core_versions().read_text()
DIGEST = "sha256:" + "a" * 64
SCAN = ROOT / "scripts/image-scan.sh"
# What the scanner writes for --input, unless FAKE_FAIL names the step (db, pull:<ref>, save:<ref>, scan:<name>).
FAKE_DOCKER = r"""#!/bin/bash
printf '%s\n' "$*" >> "$FAKE_LOG"
fails() { case " ${FAKE_FAIL:-} " in *" $1 "*) return 0 ;; esac; return 1; }
case "$1" in
  pull) if fails "pull:${*: -1}"; then exit 1; fi; exit 0 ;;
  save) if fails "save:$4"; then exit 1; fi; : > "$3"; exit 0 ;;
  run)
    case " $* " in *" --download-db-only "*) if fails db; then exit 1; fi; exit 0 ;; esac
    out="" name=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -v) case "$2" in *:/out) out="${2%:/out}" ;; esac; shift ;;
        --output) name="$(basename "$2" .json)"; shift ;;
      esac
      shift
    done
    if fails "scan:$name"; then exit 1; fi
    printf '{"SchemaVersion": 2, "Results": [{"Class": "os-pkgs"}]}' > "$out/$name.json"; exit 0 ;;
esac
exit 2
"""


def finding(cve, severity, package="openssl", installed="3.0.1", fixed="3.0.2"):
    return {"VulnerabilityID": cve, "PkgName": package, "InstalledVersion": installed, "FixedVersion": fixed, "Severity": severity}


def trivy(*findings):
    return json.dumps({"SchemaVersion": 2, "Results": [{"Class": "os-pkgs", "Vulnerabilities": list(findings)}, {"Class": "lang-pkgs"}]})


def reports(directory, **texts):
    """A reports directory: names in the order given, and a report for each name whose text is not None."""
    Path(directory, "names").write_text("".join(f"{n}\n" for n in texts))
    for name, text in texts.items():
        if text is not None:
            Path(directory, f"{name}.json").write_text(text)
    return Path(directory)


class Targets(unittest.TestCase):
    def test_every_image_pin_yaml_sees_is_a_target_but_the_two_caddy_bases(self):
        """A pin added to versions.yml is scanned without anyone listing it; Caddy is scanned as built, not its bases."""
        pins = {k: v for k, v in yaml.safe_load(CORE).items() if k.endswith("_image")}
        self.assertEqual(image_scan.NOT_CONTAINER, ("ubuntu_image",))
        self.assertNotRegex(pins["ubuntu_image"], r"[/@:]")  # a DigitalOcean slug, the one *_image that is no container
        self.assertLessEqual(set(image_scan.CADDY_BASE), set(pins))
        want = [(k.removesuffix("_image"), v) for k, v in pins.items() if k not in image_scan.CADDY_BASE + image_scan.NOT_CONTAINER]
        self.assertEqual(image_scan.targets(CORE), want)
        self.assertIn("trivy", dict(want))  # the scanner's own image is one of them
        for _, ref in want:
            self.assertRegex(ref, r"^[^@\s]+@sha256:[0-9a-f]{64}$")

    def test_the_instances_tenant_pins_follow_the_core_pins(self):
        tenant = instance.tenant_versions().read_text()
        names = [n for n, _ in image_scan.targets(CORE, tenant)]
        self.assertEqual(names[len(image_scan.targets(CORE)):], ["ok_api", "ok_ui", "ok_mcp", "ok_files"])

    def test_a_pin_in_another_shape_is_refused_by_name(self):
        for shape, line in (("bare", f"x_image: ghcr.io/a/b@{DIGEST}"), ("single quotes", f"x_image: 'ghcr.io/a/b@{DIGEST}'"),
                            ("tag only", 'x_image: "ghcr.io/a/b:1.2"'), ("short digest", 'x_image: "ghcr.io/a/b@sha256:abc"'),
                            ("trailing comment", f'x_image: "ghcr.io/a/b@{DIGEST}"  # why'), ("empty", "x_image:"),
                            ("mapping", "x_image:\n  a: b"), ("no space", f'x_image:"ghcr.io/a/b@{DIGEST}"')):
            with self.subTest(shape=shape):
                with self.assertRaisesRegex(image_scan.ScanError, "x_image"):
                    image_scan.targets(f"other: 1\n{line}\n")

    def test_a_name_pinned_twice_is_refused(self):
        line = f'x_image: "ghcr.io/a/b@{DIGEST}"\n'
        for texts in ((line + line,), (line, line)):
            with self.subTest(texts=len(texts)):
                with self.assertRaisesRegex(image_scan.ScanError, "x_image"):
                    image_scan.targets(*texts)

    def test_a_comment_and_a_nested_key_are_not_pins(self):
        self.assertEqual(image_scan.targets(f'# x_image: "a@{DIGEST}"\nmap:\n  y_image: "b"\nz_image: "c:1@{DIGEST}"\n'),
                         [("z", f"c:1@{DIGEST}")])

    def test_the_command_prints_the_core_pins_and_with_an_instance_its_tenants_too(self):
        def run(*args):
            return subprocess.run([sys.executable, str(ROOT / "scripts/image_scan.py"), "targets", *args], capture_output=True, text=True,
                                  check=False, env=child_env({"PLATFORM_INSTANCE_DIR": str(instance.instance_dir())}))
        core, both = run("--core"), run()
        self.assertEqual((core.returncode, core.stderr, both.returncode, both.stderr), (0, "", 0, ""))
        self.assertEqual(core.stdout, "".join(f"{n}\t{r}\n" for n, r in image_scan.targets(CORE)))
        self.assertEqual(both.stdout, "".join(f"{n}\t{r}\n" for n, r in image_scan.targets(CORE, instance.tenant_versions().read_text())))


class Report(unittest.TestCase):
    def test_findings_fail_only_when_gated(self):
        with tempfile.TemporaryDirectory() as d:
            reports(d, edge=trivy(finding("CVE-1", "HIGH"), finding("CVE-2", "CRITICAL", "stdlib", "v1.2.3", "")), clean=trivy())
            gated, ungated = image_scan.report(Path(d), True), image_scan.report(Path(d), False)
        self.assertEqual((gated[1], ungated[1]), (1, 0))
        for text, _ in (gated, ungated):
            self.assertIn("### edge: 2 finding(s)", text)
            self.assertIn("### clean: 0 finding(s)", text)
            self.assertIn("| CVE-2 | stdlib | v1.2.3 |  | CRITICAL |", text)
            self.assertIn("| CVE-1 | openssl | 3.0.1 | 3.0.2 | HIGH |", text)
            self.assertLess(text.index("CVE-2"), text.index("CVE-1"))  # critical first
        self.assertIn("Report only", ungated[0])
        self.assertNotIn("Report only", gated[0])

    def test_a_lower_severity_is_not_a_finding_and_a_repeated_row_is_listed_once(self):
        with tempfile.TemporaryDirectory() as d:
            reports(d, edge=trivy(finding("CVE-1", "MEDIUM"), finding("CVE-2", "LOW"), finding("CVE-3", "HIGH"), finding("CVE-3", "HIGH")))
            text, code = image_scan.report(Path(d), True)
        self.assertEqual(code, 1)
        self.assertIn("### edge: 1 finding(s)", text)
        self.assertNotIn("CVE-1", text)

    def test_an_image_without_a_usable_report_always_fails(self):
        """A scan that did not run, or that found no package to look at, must not read as clean."""
        for case, text in (("missing", None), ("empty", ""), ("not json", "not json"), ("a list", "[]"), ("no results", '{"SchemaVersion": 2}'),
                           ("nothing inventoried", '{"SchemaVersion": 2, "Results": []}'), ("another schema", '{"SchemaVersion": 1, "Results": [{}]}'),
                           ("a finding without its fields", '{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}')):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as d:
                reports(d, clean=trivy(), broken=text)
                for gate in (True, False):
                    summary, code = image_scan.report(Path(d), gate)
                    self.assertEqual(code, 1)
                    self.assertIn("### broken: not scanned", summary)
                    self.assertIn("### clean: 0 finding(s)", summary)
                    self.assertIn("1 not scanned", summary)

    def test_a_clean_run_passes_and_names_every_image(self):
        with tempfile.TemporaryDirectory() as d:
            reports(d, one=trivy(), two=trivy(finding("CVE-1", "MEDIUM")))
            text, code = image_scan.report(Path(d), True)
        self.assertEqual(code, 0)
        self.assertIn("2 image(s)", text)
        for name in ("one", "two"):
            self.assertIn(f"### {name}: 0 finding(s)", text)

    def test_no_names_is_a_failure(self):
        for names in (None, ""):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as d:
                if names is not None:
                    Path(d, "names").write_text(names)
                self.assertEqual(image_scan.report(Path(d), False)[1], 1)

    def test_a_row_ends_with_the_package_url_an_accepted_entry_names(self):
        """Without its qualifiers, which Trivy's ignore file does not need; a finding that has none is still listed."""
        with_url = dict(finding("CVE-1", "HIGH"), PkgIdentifier={"PURL": "pkg:deb/debian/openssl@3.0.1?arch=amd64&distro=debian-13"})
        with tempfile.TemporaryDirectory() as d:
            reports(d, edge=trivy(with_url, dict(finding("CVE-2", "HIGH"), PkgIdentifier={}), finding("CVE-3", "HIGH")))
            text, _ = image_scan.report(Path(d), False)
        self.assertIn("| CVE | Package | Installed | Fixed | Severity | Package URL |", text)
        self.assertIn("| CVE-1 | openssl | 3.0.1 | 3.0.2 | HIGH | pkg:deb/debian/openssl@3.0.1 |", text)
        for cve in ("CVE-2", "CVE-3"):
            self.assertIn(f"| {cve} | openssl | 3.0.1 | 3.0.2 | HIGH |  |", text)

    def test_a_cell_cannot_break_the_table(self):
        with tempfile.TemporaryDirectory() as d:
            reports(d, edge=trivy(finding("CVE-1", "HIGH", "a|b", "1\n2")))
            text, _ = image_scan.report(Path(d), False)
        self.assertIn("| CVE-1 | a\\|b | 1 2 | 3.0.2 | HIGH |", text)

    def test_the_command_prints_the_summary_and_exits_with_the_verdict(self):
        with tempfile.TemporaryDirectory() as d:
            reports(d, edge=trivy(finding("CVE-1", "HIGH")))
            for gate, code in (("true", 1), ("false", 0)):
                with self.subTest(gate=gate):
                    r = subprocess.run([sys.executable, str(ROOT / "scripts/image_scan.py"), "report", d, "--gate", gate],
                                       capture_output=True, text=True, check=False, env=child_env())
                    self.assertEqual((r.returncode, r.stdout), (code, image_scan.report(Path(d), gate == "true")[0]))
            for bad in (["report", d], ["report", d, "--gate", "yes"], ["report"], []):
                with self.subTest(bad=bad):
                    r = subprocess.run([sys.executable, str(ROOT / "scripts/image_scan.py"), *bad], capture_output=True, text=True,
                                       check=False, env=child_env())
                    self.assertEqual((r.returncode, r.stdout), (2, ""))


class Scan(unittest.TestCase):
    """scripts/image-scan.sh against a fake docker: what it asks Docker for, and what it leaves for the report."""

    def scan(self, d, stdin="", args=(), fail="", accepted=None):
        fake = Path(d, "bin")
        fake.mkdir(exist_ok=True)
        (fake / "docker").write_text(FAKE_DOCKER)
        (fake / "docker").chmod(0o755)
        log = Path(d, "log")
        log.write_text("")
        env = child_env({"FAKE_LOG": str(log), "FAKE_FAIL": fail})
        env["PATH"] = f"{fake}{os.pathsep}{env['PATH']}"
        if accepted is not None:
            env["IMAGE_SCAN_ACCEPTED"] = str(accepted)
        r = subprocess.run([str(SCAN), str(Path(d, "work")), *args], input=stdin, capture_output=True, text=True, check=False, env=env)
        return r, log.read_text().splitlines()

    def test_the_scanner_reads_an_image_offline_and_never_gets_the_socket(self):
        with tempfile.TemporaryDirectory() as d:
            r, calls = self.scan(d, f"one\tghcr.io/a/one:1@{DIGEST}\ntwo\tb/two@{DIGEST}\n")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(Path(d, "work/reports/names").read_text(), "one\ntwo\n")
            scans = [c for c in calls if " --input " in c]
            self.assertEqual(len(scans), 2)
            trivy_image = subprocess.run([str(ROOT / "scripts/pin.sh"), "trivy_image"], capture_output=True, text=True, check=True,
                                         env=child_env()).stdout.strip()
            for call in scans:
                self.assertTrue(call.startswith("run --rm --network none "), call)
                self.assertIn(f" {trivy_image} image --input /image.tar ", call)
                for flag in ("--skip-db-update", "--skip-java-db-update", "--skip-version-check", "--offline-scan", "--cache-backend memory",
                             "--scanners vuln", "--severity CRITICAL,HIGH", "--format json"):
                    self.assertIn(f" {flag} ", call + " ")
                self.assertIn("/cache:/root/.cache:ro ", call)
                self.assertNotIn("--exit-code", call)  # Trivy's 1 is also a failed scan: the report decides
                self.assertNotIn("--ignorefile", call)
            (db,) = [c for c in calls if "--download-db-only" in c]
            self.assertNotIn("--network", db)
            self.assertLess(calls.index(db), calls.index(scans[0]))
            self.assertEqual([c for c in calls if "docker.sock" in c or "--privileged" in c or "--network host" in c], [])
            self.assertEqual([c for c in calls if c.startswith("pull ")], [f"pull -q ghcr.io/a/one:1@{DIGEST}", f"pull -q b/two@{DIGEST}"])
            self.assertEqual(image_scan.report(Path(d, "work/reports"), True)[1], 0)

    def test_one_failing_image_does_not_stop_the_rest(self):
        stdin = "".join(f"{n}\tr/{n}@{DIGEST}\n" for n in ("a", "b", "c", "d"))
        with tempfile.TemporaryDirectory() as d:
            r, calls = self.scan(d, stdin, fail=f"pull:r/a@{DIGEST} save:r/b@{DIGEST} scan:c")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(Path(d, "work/reports/names").read_text(), "a\nb\nc\nd\n")
            self.assertEqual(sorted(p.name for p in Path(d, "work/reports").glob("*.json")), ["d.json"])
            for name in ("a", "b", "c"):
                self.assertIn(f"::warning::image-scan: {name}", r.stdout)
            self.assertEqual(len([c for c in calls if " --input " in c]), 2)  # c and d reached the scanner
            summary, code = image_scan.report(Path(d, "work/reports"), False)
            self.assertEqual(code, 1)
            self.assertIn("3 not scanned", summary)

    def test_a_failed_scan_leaves_no_report_behind(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "work/reports").mkdir(parents=True)
            Path(d, "work/reports/a.json").write_text(trivy())  # an earlier run's
            r, _ = self.scan(d, f"a\tr/a@{DIGEST}\n", fail="scan:a")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(Path(d, "work/reports/a.json").exists())

    def test_a_failed_database_download_stops_the_scan(self):
        with tempfile.TemporaryDirectory() as d:
            r, calls = self.scan(d, f"a\tr/a@{DIGEST}\n", fail="db")
            self.assertEqual(r.returncode, 1)
            self.assertIn("::error::image-scan: the vulnerability database", r.stdout)
            self.assertEqual([c for c in calls if " --input " in c or c.startswith("pull")], [])

    def test_the_accepted_findings_are_passed_only_when_the_file_exists(self):
        with tempfile.TemporaryDirectory() as d:
            accepted = Path(d, "accepted.yaml")
            for exists in (False, True):
                with self.subTest(exists=exists):
                    if exists:
                        accepted.write_text("vulnerabilities: []\n")
                    r, calls = self.scan(d, f"a\tr/a@{DIGEST}\n", accepted=accepted)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    (call,) = [c for c in calls if " --input " in c]
                    self.assertEqual(f"-v {accepted.resolve()}:/accepted.yaml:ro " in call, exists)
                    self.assertEqual(" --ignorefile /accepted.yaml" in call, exists)

    def test_an_archive_is_scanned_without_a_pull_and_before_the_pins(self):
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d, "built.tar")
            archive.write_text("")
            r, calls = self.scan(d, f"a\tr/a@{DIGEST}\n", args=[f"caddy={archive}"])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(Path(d, "work/reports/names").read_text(), "caddy\na\n")
            self.assertEqual([c for c in calls if c.startswith("pull ")], [f"pull -q r/a@{DIGEST}"])
            first = [c for c in calls if " --input " in c][0]
            self.assertIn(f"-v {archive.resolve()}:/image.tar:ro ", first)
            self.assertIn("--output /out/caddy.json", first)

    def test_a_missing_archive_is_not_scanned_and_the_rest_is(self):
        with tempfile.TemporaryDirectory() as d:
            r, _ = self.scan(d, f"a\tr/a@{DIGEST}\n", args=[f"caddy={d}/none.tar"])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("::warning::image-scan: caddy", r.stdout)
            self.assertEqual(sorted(p.name for p in Path(d, "work/reports").glob("*.json")), ["a.json"])
            self.assertEqual(image_scan.report(Path(d, "work/reports"), False)[1], 1)

    def test_usage_and_a_name_or_line_in_another_shape_are_refused_before_docker_runs(self):
        with tempfile.TemporaryDirectory() as d:
            for case, stdin, args in (("a name with a slash", f"../a\tr/a@{DIGEST}\n", ()), ("no tab", f"a r/a@{DIGEST}\n", ()),
                                      ("no digest", "a\tr/a:1\n", ()), ("an argument without a name", "", ("/x.tar",)),
                                      ("a name twice", f"a\tr/a@{DIGEST}\na\tr/b@{DIGEST}\n", ()), ("nothing to scan", "", ())):
                with self.subTest(case=case):
                    r, calls = self.scan(d, stdin, args=args)
                    self.assertEqual((r.returncode, calls), (2, []), r.stdout + r.stderr)
            r = subprocess.run([str(SCAN)], capture_output=True, text=True, check=False, env=child_env())
            self.assertEqual(r.returncode, 2)
            self.assertIn("usage: image-scan.sh", r.stderr)


if __name__ == "__main__":
    unittest.main()

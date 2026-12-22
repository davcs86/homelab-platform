#!/usr/bin/env python3
"""Every pin in requirements.in and requirements-dev.in that has a row in docs/versions.md agrees with it, so a Dependabot
pull request that moves a pin fails until its row (the version and why this one) is updated in the same pull request
(docs/versions.md § Dependabot). Each compiled file holds its source's pins, every requirement in it with a hash; the dev
file holds the deploy's at the same versions, and the deploy's holds no test or lint package."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

# Pins with no row yet: each needs its reason from the owner. A name leaves this set when its row is written, never joins it.
ROWLESS = {"jmespath", "bcrypt", "ansible-lint", "yamllint"}


DEPLOY, DEV = "requirements", "requirements-dev"  # <name>.in is written by hand, <name>.txt by pip-compile
REFERENCES = {DEPLOY: [], DEV: ["-r requirements.in", "-c requirements.txt"]}
COMPILE = "#    pip-compile --generate-hashes --output-file={0}.txt --strip-extras {0}.in\n"


def pins(text):
    return dict(re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)$", text, re.M))


def source(name):
    return (ROOT / f"{name}.in").read_text()


def compiled(text):
    """{package: (version, hashes)} of a pip-compile file; any line that is neither a comment, a requirement nor its hash fails."""
    found, name = {}, None
    for line in text.splitlines():
        entry = re.fullmatch(r"([a-z0-9-]+)==(\S+) \\", line)
        digest = re.fullmatch(r"    --hash=sha256:([0-9a-f]{64})(?: \\)?", line)
        if entry:
            name = entry.group(1)
            if name in found:
                raise ValueError(f"{name} twice")
            found[name] = (entry.group(2), [])
        elif digest and name:
            found[name][1].append(digest.group(1))
        elif line.strip() and not line.lstrip().startswith("#"):
            raise ValueError(f"neither a requirement nor a hash: {line!r}")
    return found


def rows(text):
    """Package -> the Pin column of its row: a row opens with the package's name, then a space, `(` or the column's end."""
    found = {}
    for line in text.splitlines():
        m = re.match(r"^\| ([A-Za-z0-9_.-]+)(?: \([^|]*\))? \| ([^|]+) \|", line)
        if m:
            found.setdefault(m.group(1), m.group(2).strip())
    return found


class Rows(unittest.TestCase):
    def setUp(self):
        self.pins = {**pins(source(DEPLOY)), **pins(source(DEV))}
        self.rows = rows((ROOT / "docs/versions.md").read_text())

    def test_requirements_are_exact_pins(self):
        for name in (DEPLOY, DEV):
            with self.subTest(source=name):
                lines = [x for x in source(name).splitlines() if x and not x.startswith("#")]
                self.assertEqual(sorted(lines), sorted(REFERENCES[name] + [f"{n}=={v}" for n, v in pins(source(name)).items()]))
        self.assertEqual(set(pins(source(DEPLOY))) & set(pins(source(DEV))), set())

    def test_each_compiled_file_holds_its_sources_pins_and_a_hash_for_every_requirement(self):
        for name in (DEPLOY, DEV):
            with self.subTest(source=name):
                text = (ROOT / f"{name}.txt").read_text()
                self.assertIn(COMPILE.format(name), text)  # the header Dependabot reads its options from
                locked = compiled(text)
                for package, version in pins(source(name)).items():
                    self.assertEqual(locked.get(package, (None,))[0], version, f"{package}: run the header's command again")
                for package, (_, hashes) in locked.items():
                    self.assertTrue(hashes, package)

    def test_dev_holds_the_deploys_packages_at_the_same_versions_and_the_deploy_holds_none_of_devs(self):
        deploy, dev = compiled((ROOT / f"{DEPLOY}.txt").read_text()), compiled((ROOT / f"{DEV}.txt").read_text())
        self.assertEqual({k: dev.get(k) for k in deploy}, deploy)
        self.assertEqual(set(deploy) & set(pins(source(DEV))), set())
        self.assertEqual({k for k in deploy if "lint" in k}, set())

    def test_each_pin_agrees_with_its_row(self):
        for name, version in self.pins.items():
            with self.subTest(package=name):
                if name in ROWLESS:
                    self.assertNotIn(name, self.rows, f"{name} has a row now: take it out of ROWLESS")
                else:
                    self.assertIn(name, self.rows, f"docs/versions.md has no row for {name}; add one with why this version")
                    self.assertEqual(self.rows[name], version,
                                     f"docs/versions.md's {name} row says {self.rows[name]}, requirements.txt pins {version}: "
                                     "update the row (version and why) in this pull request")

    def test_rowless_names_only_pins(self):
        self.assertLessEqual(ROWLESS, set(self.pins))

    def test_the_parsers(self):
        self.assertEqual(pins("# c\n-r requirements.in\na-b==1.2\nx==0.1.0\n"), {"a-b": "1.2", "x": "0.1.0"})
        h = "a" * 64
        lock = f"#\n# header\n#\na-b==1.2 \\\n    --hash=sha256:{h} \\\n    --hash=sha256:{h}\n    # via -r x.in\nx==0.1.0 \\\n    --hash=sha256:{h}\n"
        self.assertEqual(compiled(lock), {"a-b": ("1.2", [h, h]), "x": ("0.1.0", [h])})
        for bad in ("x==0.1.0\n", "x>=0.1 \\\n", f"    --hash=sha256:{h}\n", "x==1 \\\n    --hash=md5:00\n", f"x==1 \\\n    --hash=sha256:{h}\nx==1 \\\n"):
            with self.subTest(bad=bad):
                self.assertRaises(ValueError, compiled, bad)
        doc = "| a-b (controller, `requirements.txt`) | 1.2 | why |\n| x | 0.1.0 | why |\n| x-ray | 9 | other |\n| Authelia (`i`) | 4, tag | y |\n"
        self.assertEqual(rows(doc), {"a-b": "1.2", "x": "0.1.0", "x-ray": "9", "Authelia": "4, tag"})


if __name__ == "__main__":
    unittest.main()

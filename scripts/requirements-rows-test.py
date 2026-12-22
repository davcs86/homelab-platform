#!/usr/bin/env python3
"""Every pin in requirements.txt that has a row in docs/versions.md agrees with it, so a Dependabot pull request that moves
a pin fails until its row (the version and why this one) is updated in the same pull request (docs/versions.md § Dependabot)."""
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


def pins(text):
    return dict(re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)$", text, re.M))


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
        self.pins = pins((ROOT / "requirements.txt").read_text())
        self.rows = rows((ROOT / "docs/versions.md").read_text())

    def test_requirements_are_exact_pins(self):
        lines = [x for x in (ROOT / "requirements.txt").read_text().splitlines() if x and not x.startswith("#")]
        self.assertEqual(sorted(lines), sorted(f"{n}=={v}" for n, v in self.pins.items()))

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
        self.assertEqual(pins("# c\na-b==1.2\nx==0.1.0\n"), {"a-b": "1.2", "x": "0.1.0"})
        doc = "| a-b (controller, `requirements.txt`) | 1.2 | why |\n| x | 0.1.0 | why |\n| x-ray | 9 | other |\n| Authelia (`i`) | 4, tag | y |\n"
        self.assertEqual(rows(doc), {"a-b": "1.2", "x": "0.1.0", "x-ray": "9", "Authelia": "4, tag"})


if __name__ == "__main__":
    unittest.main()

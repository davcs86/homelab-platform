#!/usr/bin/env python3
"""scripts/pin.sh is the one shell reader of versions.yml: the two shapes it accepts, every shape it refuses, each pin of the
real file read as a YAML parser reads it, and no workflow, action or shell script that reads a pin another way."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

PIN = ROOT / "scripts/pin.sh"
VERSIONS = ROOT / "versions.yml"
REFUSED = {
    "a trailing comment": 'k: "1.2.3"  # why\n',
    "a bare value with a comment": "k: v1.2.3 # why\n",
    "single quotes": "k: '1.2.3'\n",
    "a mapping": "k:\n  a: \"1\"\n",
    "an empty value": "k: \n",
    "empty quotes": 'k: ""\n',
    "two words": "k: one two\n",
    "an escape in quotes": 'k: "a\\"b"\n',
    "a flow sequence": "k: [a, b]\n",
    "no space after the colon": "k:v1\n",
    "trailing white space": "k: v1 \n",
}


def pin(key, versions=None):
    """pin.sh <key> on the repository's versions.yml, or on a copy of the script beside the given text."""
    if versions is None:
        return subprocess.run([str(PIN), key], capture_output=True, text=True, check=False, env=child_env())
    with tempfile.TemporaryDirectory() as d:
        Path(d, "scripts").mkdir()
        shutil.copy(PIN, Path(d, "scripts/pin.sh"))
        Path(d, "versions.yml").write_text(versions)
        return subprocess.run([str(Path(d, "scripts/pin.sh")), key], capture_output=True, text=True, check=False, env=child_env())


class Shapes(unittest.TestCase):
    def test_a_quoted_and_a_bare_value_are_printed(self):
        text = '---\n# c\nq: "caddy:2.11.9-builder@sha256:f9be"\nb: go1.26.11\nqq: "5:29.8.2-1~ubuntu.26.04~resolute"\nlast: v1'
        for key, want in (("q", "caddy:2.11.9-builder@sha256:f9be"), ("b", "go1.26.11"), ("qq", "5:29.8.2-1~ubuntu.26.04~resolute"),
                          ("last", "v1")):
            with self.subTest(key=key):
                r = pin(key, text)
                self.assertEqual((r.returncode, r.stdout, r.stderr), (0, want + "\n", ""))

    def test_a_missing_key_fails(self):
        for key, text in (("k", "other: v1\n"), ("k", "kk: v1\n"), ("k", "map:\n  k: v1\n"), ("k", "# k: v1\n"), ("k", "")):
            with self.subTest(text=text):
                r = pin(key, text)
                self.assertEqual((r.returncode, r.stdout), (1, ""))
                self.assertIn("0 times", r.stderr)

    def test_a_repeated_key_fails(self):
        r = pin("k", 'k: v1\nother: v2\nk: "v1"\n')
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("2 times", r.stderr)

    def test_any_other_shape_fails(self):
        for name, text in REFUSED.items():
            with self.subTest(shape=name):
                r = pin("k", text)
                self.assertEqual((r.returncode, r.stdout), (1, ""))
                self.assertIn("k in versions.yml is not one bare or double-quoted value", r.stderr)

    def test_usage(self):
        for args in ([], ["a", "b"], ["docker-ce"], ["k.*"], [""]):
            with self.subTest(args=args):
                r = subprocess.run([str(PIN), *args], capture_output=True, text=True, check=False, env=child_env())
                self.assertEqual((r.returncode, r.stdout), (2, ""))


class TheRealFile(unittest.TestCase):
    def test_the_plays_read_this_file_through_a_link(self):
        link = ROOT / "playbooks/group_vars/all/versions.yml"
        self.assertTrue(link.is_symlink(), "a copy, which drifts from the pins")
        self.assertEqual(link.resolve(), VERSIONS.resolve())

    def test_every_pin_reads_as_yaml_reads_it(self):
        """A string pin prints its value whichever way its line is quoted; a mapping (the apt package sets) is refused."""
        pins = yaml.safe_load(VERSIONS.read_text())
        self.assertTrue(pins)
        for key, value in pins.items():
            with self.subTest(key=key):
                r = pin(key)
                if isinstance(value, str):
                    self.assertEqual((r.returncode, r.stdout), (0, value + "\n"), r.stderr)
                else:
                    self.assertIsInstance(value, dict)
                    self.assertEqual((r.returncode, r.stdout), (1, ""))

    def test_no_workflow_action_or_shell_script_reads_a_pin_another_way(self):
        keys = "|".join(map(re.escape, yaml.safe_load(VERSIONS.read_text())))
        anchored = re.compile(rf"\^({keys}):")
        tool = re.compile(r"\b(awk|sed|grep|cut)\b.*((?<![\w-])versions\.yml|EDGE_CORE_VERSIONS)")
        files = [*ROOT.glob(".github/workflows/*.yml"), *ROOT.glob(".github/actions/*/action.yml"), *ROOT.glob("scripts/*.sh")]
        self.assertGreater(len(files), 10)
        for f in sorted(files):
            for n, line in enumerate(f.read_text().splitlines(), 1):
                with self.subTest(file=f.relative_to(ROOT).as_posix(), line=n):
                    self.assertIsNone(anchored.search(line), line)
                    self.assertIsNone(tool.search(line), line)


if __name__ == "__main__":
    unittest.main()

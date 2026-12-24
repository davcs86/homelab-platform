#!/usr/bin/env python3
"""scripts/edge_usage.py: the hub's rows to samples, eight days in SQLite, the week's figures and the email's exact text."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True  # no .pyc under scripts/: other suites read the tree
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

import edge_usage as eu  # noqa: E402

MIB = 1048576
END = datetime(2026, 12, 28, 8, 17, tzinfo=timezone.utc)
MINUTE = timedelta(minutes=1)

GOLDEN = """\
usage-report v1 week=2026-W53 from=2026-12-21T08:17Z to=2026-12-28T08:17Z
cpu: % of the whole machine; mem: MiB, a machine's with its swap in use; cover: % of the 10080 minutes
machine  container                days  cover  cpu_avg  cpu_p95  cpu_p99  cpu_max  mem_avg  mem_p95  mem_p99  mem_max  mem_total
db       -                         7.0   99.8      3.1      9.4     14.0     41.7      402      455      470      523        768
edge-01  -                         7.0   99.8      6.2     18.0     33.5     71.9     1701     1840     1875     1945       3915
edge-01  ok-files-ok-files-api-1   6.9   97.1      0.1      0.3      0.6      2.4       52       57       58       60          -
sha256 34aa21b862d3dc74b895c5a5a41f85e65b20eb478b8932af5d3127edba75dc91
"""
GOLDEN_ROWS = [dict(zip(eu.COLUMNS, line.split())) for line in (
    "db - 7.0 99.8 3.1 9.4 14.0 41.7 402 455 470 523 768",
    "edge-01 - 7.0 99.8 6.2 18.0 33.5 71.9 1701 1840 1875 1945 3915",
    "edge-01 ok-files-ok-files-api-1 6.9 97.1 0.1 0.3 0.6 2.4 52 57 58 60 -")]


def machine(cpu=5.0, used=400, swap=None, total=768):          # MiB; Beszel sends bytes and omits swap when it is zero
    s = {"cpu": cpu, "mem": [total * MIB, used * MIB, 0, 0]}
    return json.dumps(s | ({"swap": [512 * MIB, swap * MIB]} if swap else {}))


def hub(kind, row_id, name, stats, at=END):                    # `created` as PocketBase stores it
    return {"kind": kind, "id": row_id, "name": name, "created": at.strftime("%Y-%m-%d %H:%M:%S.000Z"), "stats": stats}


class Samples(unittest.TestCase):
    def test_a_machines_memory_includes_its_swap(self):
        m, _, bad = eu.samples([hub("m", "r1", "db", machine(used=400, swap=23))])
        self.assertEqual((m[0][4], m[0][5], bad), (423, 768, 0))

    def test_a_containers_memory_is_already_mib(self):
        _, c, _ = eu.samples([hub("c", "r2", "edge-01", '[{"n": "ok-api-1", "c": 0.3, "m": 57.25}]')])
        self.assertEqual(c[0][2:3] + c[0][4:], ("ok-api-1", 0.3, 57.25))

    def test_a_row_without_a_field_is_refused_and_the_others_are_kept(self):
        m, _, bad = eu.samples([hub("m", "r1", "db", '{"cpu": 1}'), hub("m", "r3", "pve", machine())])
        self.assertEqual(([x[1] for x in m], bad), (["pve"], 1))

    def test_stats_that_are_not_readable_are_refused(self):
        for kind, stats in (("m", "not json"), ("m", "[]"), ("c", "{}"), ("c", "null"), ("c", '[{"n": "a", "c": 1}]'),
                            ("m", '{"cpu": "1", "mem": [1, 1, 0, 0]}')):
            with self.subTest(kind=kind, stats=stats):
                self.assertEqual(eu.samples([hub(kind, "r1", "db", stats)]), ([], [], 1))

    def test_a_name_with_a_space_is_refused(self):                  # it would shift the table's columns
        self.assertEqual(eu.samples([hub("c", "r2", "edge-01", '[{"n": "a b", "c": 0, "m": 1}]')])[1:], ([], 1))
        self.assertEqual(eu.samples([hub("m", "r1", "my db", machine())]), ([], [], 1))


class Stored(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = eu.open_db(Path(tmp.name) / "usage.db")
        self.addCleanup(self.db.close)

    def put(self, hub_rows, now=END):
        machines, containers, bad = eu.samples(hub_rows)
        self.assertEqual(bad, 0)
        eu.store(self.db, machines, containers, now)

    def stored(self, count, mem=400, oldest=END - timedelta(days=7)):
        used = f'{{"cpu": 5.0, "mem": [{768 * MIB}, {mem * MIB}, 0, 0]}}'
        self.put([hub("m", f"r{n}", "db", used, oldest + n * MINUTE) for n in range(count)])
        (row,) = eu.rows(self.db, END)
        return row

    def test_the_same_hub_row_is_stored_once_and_eight_days_are_kept(self):
        row = [hub("m", "r1", "db", machine()), hub("c", "r2", "db", '[{"n": "a", "c": 1, "m": 2}, {"n": "b", "c": 1, "m": 2}]')]

        def counts():
            return [self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in ("machine", "container")]

        self.put(row)
        self.put(row)
        self.assertEqual(counts(), [1, 2])
        self.put(row, END + timedelta(days=8))
        self.assertEqual(counts(), [1, 2])
        self.put(row, END + timedelta(days=8, minutes=1))
        self.assertEqual(counts(), [0, 0])

    def test_cover_and_days_round_down_and_memory_rounds_up(self):
        row = self.stored(count=9071, mem=422.1, oldest=END - timedelta(days=6, hours=23))   # one sample a minute, then a gap
        self.assertEqual((row["cover"], row["days"], row["mem_max"]), ("89.9", "6.9", "423"))

    def test_a_silent_machine_lowers_its_cover(self):               # reported 7 days ago to 3 days ago only
        row = self.stored(count=4 * 1440 + 1)
        self.assertEqual((row["days"], row["cover"]), ("7.0", "57.1"))

    def test_the_eighth_day_counts_for_days_but_not_for_the_figures(self):
        self.put([hub("m", "r1", "db", machine(used=700, total=768), END - timedelta(days=7, hours=12)),
                  hub("m", "r2", "db", machine(cpu=2.0, used=300, total=768), END - 2 * MINUTE),
                  hub("m", "r3", "db", machine(cpu=4.0, used=301, total=1024), END - MINUTE)])
        (row,) = eu.rows(self.db, END)
        self.assertEqual(row, dict(zip(eu.COLUMNS, "db - 7.0 0.0 3.0 4.0 4.0 4.0 301 301 301 301 1024".split())))

    def test_machines_sort_by_name_each_followed_by_its_containers(self):
        stats = '[{"n": "z", "c": 1, "m": 2.5}, {"n": "a", "c": 1, "m": 2}]'
        self.put([hub("m", "r1", "pve", machine()), hub("c", "r2", "pve", stats),
                  hub("m", "r3", "db", machine()), hub("c", "r4", "db", stats),
                  hub("m", "r5", "gone", machine(), END - timedelta(days=7))])  # nothing in the week: no row
        rows = eu.rows(self.db, END)
        self.assertEqual([(r["machine"], r["container"]) for r in rows],
                         [("db", "-"), ("db", "a"), ("db", "z"), ("pve", "-"), ("pve", "a"), ("pve", "z")])
        self.assertEqual((rows[2]["mem_avg"], rows[2]["mem_total"]), ("3", "-"))


class Report(unittest.TestCase):
    def test_percentiles_are_nearest_rank(self):
        self.assertEqual(eu.figures([float(n) for n in range(200, 0, -1)]), (100.5, 190.0, 198.0, 200.0))
        self.assertEqual(eu.figures([7.0]), (7.0, 7.0, 7.0, 7.0))

    def test_the_body_is_the_contract(self):
        self.assertEqual(eu.body(GOLDEN_ROWS, END), GOLDEN)


if __name__ == "__main__":
    unittest.main()

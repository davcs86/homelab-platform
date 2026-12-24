#!/usr/bin/env python3
"""The pinned Beszel hub still has what scripts/edge_usage.py reads: one hub with the deploy's env, the pinned agent and a
busy container, started with scripts/beszel-oidc-test.py's helpers; the collector reads the hub while it runs and while it
is stopped. As root, as on the edge. BESZEL_OIDC_TEST_REQUIRE_DOCKER=1 turns a skip for want of root, Docker, the pinned
hub image or swap on this host into a failure."""
import importlib.util
import json
import math
import os
import re
import statistics
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

import edge_usage as eu  # noqa: E402

_spec = importlib.util.spec_from_file_location("beszel_oidc_test", ROOT / "scripts/beszel-oidc-test.py")
bo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bo)

MIB = 2 ** 20  # not the collector's: its unit is under test
BUSY = "usage-busy"
LOOP = "held=$(seq 1000000); while :; do :; done"  # holds some MiB: the report rounds memory up, so 1 would hide a wrong unit


def setUpModule():
    if not (bo.REQUIRE or os.geteuid() == 0 and bo.docker_ready()):
        raise unittest.SkipTest("root and docker are required")
    if os.geteuid() != 0:
        raise AssertionError("root is required")
    bo.setUpModule()
    r = bo.docker("run", "-d", "--rm", "--name", BUSY, "--entrypoint", "sh", bo.PINS["db_probe_image"], "-c", LOOP, timeout=300)
    if r.returncode:
        raise AssertionError(f"docker run {BUSY} failed: {r.stderr.strip()}")
    unittest.addModuleCleanup(bo.docker, "rm", "-f", "-v", BUSY)
    unittest.addModuleCleanup(bo.FingerprintPinning.doClassCleanups)
    bo.FingerprintPinning.setUpClass()
    bo.FingerprintPinning().start_agent("usage", bo.FINGERPRINT)


def read():
    return eu.read_hub(bo.S["base"] / "data")


def read_both_kinds():
    """The collector's read, once it holds a row of each kind."""
    def check():
        rows = read()
        return rows if {r["kind"] for r in rows} == {"m", "c"} else None

    return bo.wait_for("a row of each kind", check, 120)


def hub_records(collection):
    """The hub's own 1-minute rows over HTTP, apart from the collector's SQL."""
    return bo.S["hub"].records(collection, 'type="1m"')


def busy_samples():
    """(cpu, mem) of each 1-minute sample of BUSY."""
    return [(c["c"], c["m"]) for r in hub_records("container_stats") for c in r["stats"] if c["n"] == BUSY]


class PinnedHub(unittest.TestCase):
    def test_a_live_hub_gives_both_kinds(self):
        machines, containers, bad = eu.samples(read_both_kinds())
        self.assertEqual(bad, 0)
        self.assertEqual({m[1] for m in machines}, {bo.PUSH})
        self.assertAlmostEqual(machines[-1][5], os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / MIB, delta=1)
        self.assertIn(BUSY, {c[2] for c in containers})

    def test_a_machines_memory_is_the_hubs_with_its_swap(self):
        rows = [r for r in read_both_kinds() if r["kind"] == "m"]
        machines, _, _ = eu.samples(rows)
        hub = {r["id"]: r["stats"] for r in hub_records("system_stats")}
        host_swap = int(re.search(r"^SwapTotal: +(\d+) kB$", Path("/proc/meminfo").read_text(), re.M)[1])
        self.assertEqual({"swap" in stats for stats in hub.values()}, {host_swap > 0})
        for row_id, _, _, *sample in machines:
            cpu, mem, swap = hub[row_id]["cpu"], hub[row_id]["mem"], hub[row_id].get("swap", [0, 0])
            self.assertEqual(sample, [cpu, (mem[1] + swap[1]) / MIB, mem[0] / MIB])
        if not host_swap:
            reason = "this host has no swap, so it cannot prove that a machine's swap is read"
            if bo.REQUIRE:
                self.fail(reason)
            self.skipTest(reason)
        stats = json.loads(rows[-1]["stats"])
        stats["swap"][1] += MIB  # the host's swap may be idle, and then a key the collector misses changes nothing above
        more, _, _ = eu.samples([rows[-1] | {"stats": json.dumps(stats)}])
        self.assertEqual(more[0][4], machines[-1][4] + 1)

    def start_hub(self):
        self.assertEqual(bo.docker("start", bo.CONTAINER).returncode, 0)
        bo.wait_for("the hub's /api/health after the stop", bo.S["hub"].healthy, 60)

    def test_reads_a_stopped_hub(self):
        live = read_both_kinds()
        self.addCleanup(self.start_hub)  # the next test needs it, whatever fails here
        self.assertEqual(bo.docker("stop", bo.CONTAINER).returncode, 0)
        stopped = read()
        self.assertCountEqual([r for r in stopped if r in live], live)  # the agent may add a row before the stop
        owners = {p.name: p.stat().st_uid for p in (bo.S["base"] / "data").glob("data.db-*")}
        self.assertEqual(owners, {"data.db-shm": 10001, "data.db-wal": 10001})

    def test_the_reports_figures_are_the_hubs(self):
        # The agent reports 0 % CPU for a container younger than a minute.
        bo.wait_for(f"two CPU figures of {BUSY}", lambda: len({cpu for cpu, _ in busy_samples()}) > 1, 240)
        bo.FingerprintPinning.stop_all()  # no new row between the two reads
        now = eu.utcnow()
        db = eu.open_db(Path(":memory:"))
        self.addCleanup(db.close)
        machines, containers, _ = eu.samples(read())
        eu.store(db, machines, containers, now)
        (row,) = [r for r in eu.rows(db, now) if (r["machine"], r["container"]) == (bo.PUSH, BUSY)]

        def figures(values):
            def rank(percent):  # nearest rank, by its definition
                return min(v for v in values if 100 * sum(x <= v for x in values) >= percent * len(values))

            return statistics.fmean(values), rank(95), rank(99), max(values)

        cpu, mem = zip(*busy_samples())
        columns = ("cpu_avg", "cpu_p95", "cpu_p99", "cpu_max", "mem_avg", "mem_p95", "mem_p99", "mem_max")
        expected = [f"{v:.1f}" for v in figures(cpu)] + [str(math.ceil(v)) for v in figures(mem)]
        self.assertEqual({c: row[c] for c in columns}, dict(zip(columns, expected)))


if __name__ == "__main__":
    unittest.main(verbosity=2)

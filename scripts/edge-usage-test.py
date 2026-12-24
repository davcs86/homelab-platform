#!/usr/bin/env python3
"""scripts/edge_usage.py: hub rows to samples, eight days in SQLite, the week's figures and exact text, reading the hub, sending;
roles/usage_report, which installs it."""
import io
import json
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True  # no .pyc under scripts/: other suites read the tree
sys.path.insert(0, str(ROOT / "scripts"))
from child_env import child_env, isolate, patched_environ  # noqa: E402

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

    def test_a_restarting_container_is_not_sampled(self):           # Docker lists it, its stats are empty: Beszel sends 0 and 0
        both = '[{"n": "steady", "c": 1, "m": 60}, {"n": "crashing", "c": 1, "m": 60}]'
        one = both.replace('"crashing", "c": 1, "m": 60', '"crashing", "c": 0, "m": 0')
        self.put([hub("c", f"r{n}", "db", one if n % 2 else both, END - n * MINUTE) for n in range(7 * 1440)])
        self.assertEqual([(r["container"], r["cover"], r["mem_avg"]) for r in eu.rows(self.db, END)],
                         [("crashing", "50.0", "60"), ("steady", "100.0", "60")])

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


def expected_table(db_path, at=END):
    db = eu.open_db(db_path)
    try:
        return eu.body(eu.rows(db, at), at)
    finally:
        db.close()


class Commsgun(HTTPServer):
    """Records each POST and whether its bytes were on disk when it arrived; answers `statuses` in order, then 202."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.requests, self.statuses, self.outbox, self.answer = [], [], None, b"{}"


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        saved = sorted(self.server.outbox.iterdir()) if self.server.outbox.is_dir() else []
        self.server.requests.append(SimpleNamespace(path=self.path, headers=self.headers, body=body,
                                                    saved=[p.read_bytes() for p in saved]))
        self.send_response(self.server.statuses.pop(0) if self.server.statuses else 202)
        self.send_header("Content-Length", str(len(self.server.answer)))
        self.end_headers()
        self.wfile.write(self.server.answer)

    def log_message(self, *args):
        pass


class Cli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.server = Commsgun()
        self.server.outbox = self.state / "outbox"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.cfg = {"url": f"http://127.0.0.1:{self.server.server_port}", "app": "ops",
                    "key": "test-key-0123456789abcdef0123456789", "to": "someone@example.com"}
        self.config = self.tmp / "config.json"
        self.write_config()
        for name, value in (("STATE", self.state), ("CONFIG", self.config)):
            patch = mock.patch.object(eu, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def write_config(self):
        self.config.write_text(json.dumps(self.cfg))

    def put(self, *hub_rows):
        db = eu.open_db(self.state / "usage.db")
        try:
            machines, containers, _ = eu.samples(list(hub_rows))
            eu.store(db, machines, containers, END)
        finally:
            db.close()

    def week(self):
        self.put(hub("m", "r1", "db", machine(), END - 10 * MINUTE))

    def run_main(self, command, at=END):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(eu, "utcnow", return_value=at), redirect_stdout(out), redirect_stderr(err):
            rc = eu.main([command])
        return rc, out.getvalue() + err.getvalue()

    def assert_no_secret(self, out):
        self.assertNotIn(self.cfg["key"], out)
        self.assertNotIn(self.cfg["to"], out)
        self.assertNotIn("usage-report v1", out)
        self.assertNotIn("Traceback", out)

    def test_the_request_is_commsguns(self):
        self.week()
        self.assertEqual(eu.send(self.cfg, self.state, END), 202)
        r = self.server.requests[0]
        self.assertEqual((r.path, r.headers["X-Commsgun-App"], r.headers["Authorization"], r.headers["Idempotency-Key"]),
                         ("/v1/messages", "ops", "Bearer " + self.cfg["key"], "usage-report-2026-W53"))
        self.assertEqual(r.headers["Content-Type"], "application/json")
        self.assertEqual(json.loads(r.body), {"channel": "email", "to": [self.cfg["to"]],
                                              "subject": "[usage-report] 2026-W53",
                                              "text": expected_table(self.state / "usage.db")})

    def test_the_bytes_are_on_disk_privately_before_the_first_attempt(self):
        self.week()
        eu.send(self.cfg, self.state, END)
        r = self.server.requests[0]
        self.assertEqual(r.saved, [r.body])
        saved = self.state / "outbox" / "2026-W53.json"
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

    def test_a_crash_before_the_attempt_leaves_the_whole_message(self):
        self.week()
        with mock.patch.object(eu.urllib.request.OpenerDirector, "open", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                eu.send(self.cfg, self.state, END)
        (saved,) = (self.state / "outbox").iterdir()
        self.assertEqual(eu.send(self.cfg, self.state, END), 202)
        self.assertEqual(self.server.requests[0].body, saved.read_bytes())

    def test_a_crash_while_writing_leaves_no_partial_message(self):
        self.week()
        with mock.patch.object(eu.os, "replace", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                eu.send(self.cfg, self.state, END)
        self.assertFalse((self.state / "outbox" / "2026-W53.json").exists())
        self.assertEqual(eu.send(self.cfg, self.state, END), 202)
        self.assertEqual([p.name for p in (self.state / "outbox").iterdir()], ["2026-W53.json"])

    def test_a_retry_sends_the_saved_bytes(self):     # 503, then new samples are stored, then 200 (a duplicate is a success)
        self.week()
        self.server.statuses = [503, 200]
        first, out = self.run_main("send")
        self.assertIn("503", out)
        self.put(hub("m", "r2", "pve", machine(), END - MINUTE))
        second, out = self.run_main("send", END + 5 * MINUTE)
        self.assertEqual([first, second], [1, 0])
        self.assertIn("200", out)
        self.assert_no_secret(out)
        self.assertEqual(self.server.requests[0].body, self.server.requests[1].body)

    def test_the_next_week_is_a_new_message_and_the_old_one_is_deleted(self):
        self.week()
        eu.send(self.cfg, self.state, END)
        eu.send(self.cfg, self.state, END + timedelta(days=6))       # Sunday: still week 53
        self.put(hub("m", "r2", "db", machine(), END + timedelta(days=7) - MINUTE))
        eu.send(self.cfg, self.state, END + timedelta(days=7))
        self.assertEqual([r.headers["Idempotency-Key"] for r in self.server.requests],
                         ["usage-report-2026-W53", "usage-report-2026-W53", "usage-report-2027-W01"])
        self.assertEqual([p.name for p in (self.state / "outbox").iterdir()], ["2027-W01.json"])

    def test_a_refusal_exits_1_and_names_no_secret(self):
        self.week()
        self.server.answer = json.dumps({"error": self.cfg["key"] + self.cfg["to"]}).encode()
        for status in (401, 409, 422, 429, 500, 201):
            with self.subTest(status=status):
                self.server.statuses = [status]
                rc, out = self.run_main("send")
                self.assertEqual(rc, 1)
                self.assertIn(str(status), out)
                self.assert_no_secret(out)
        with self.subTest("closed port"):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                self.cfg["url"] = f"http://127.0.0.1:{s.getsockname()[1]}"
            self.write_config()
            rc, out = self.run_main("send")
            self.assertEqual(rc, 1)
            self.assert_no_secret(out)
        with self.subTest("a key no header can carry"):   # http.client's message holds the value
            self.cfg["key"] += "\nx"
            self.write_config()
            rc, out = self.run_main("send")
            self.assertEqual(rc, 1)
            self.assertNotIn("test-key", out)

    def test_a_proxy_in_the_environment_is_ignored(self):
        self.week()
        with patched_environ({"http_proxy": "http://127.0.0.1:1"}, unset=("no_proxy", "NO_PROXY")):
            self.assertEqual(eu.send(self.cfg, self.state, END), 202)

    def test_no_samples_is_a_failure_not_an_empty_mail(self):
        rc, out = self.run_main("send")
        self.assertEqual((rc, self.server.requests), (1, []))
        self.assertIn("no samples", out)
        self.assertFalse(list((self.state / "outbox").glob("*")))

    def test_report_prints_the_body_and_sends_nothing(self):
        self.week()
        rc, out = self.run_main("report")
        self.assertEqual((rc, out, self.server.requests), (0, expected_table(self.state / "usage.db"), []))
        self.assertFalse((self.state / "outbox").exists())

    def test_collect_stores_the_good_rows_and_exits_1_when_one_is_refused(self):
        rows = [hub("m", "r1", "db", machine()), hub("c", "r2", "db", '[{"n": "a", "c": 1, "m": 2}]')]
        for extra, code in (([], 0), ([hub("m", "r3", "bad name", machine())], 1)):
            with self.subTest(code=code), mock.patch.object(eu, "read_hub", return_value=rows + extra) as read:
                rc, out = self.run_main("collect")
                self.assertEqual(rc, code)
                read.assert_called_once_with(eu.HUB_DATA)
                self.assertIn(f"1 machine, 1 container, {code} refused", out)
        db = eu.open_db(self.state / "usage.db")
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT machine FROM machine").fetchall(), [("db",)])

    def test_collect_without_a_machine_is_a_fault(self):            # the edge's own agent always reports
        with mock.patch.object(eu, "read_hub", return_value=[]):
            self.assertEqual(self.run_main("collect"), (1, "collect: 0 machine, 0 container, 0 refused\n"))

    def test_collect_says_briefly_that_the_hub_cannot_be_read(self):
        error = eu.subprocess.CalledProcessError(1, ["unshare"], "row data", "stderr text")
        with mock.patch.object(eu.subprocess, "run", side_effect=error), mock.patch.object(eu, "RUN", self.tmp):
            rc, out = self.run_main("collect")
        self.assertEqual((rc, out), (1, "edge_usage: error: reading the hub failed (exit 1)\n"))

    def test_an_unknown_command_is_refused(self):
        for argv in ([], ["sendx"], ["send", "now"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                self.assertEqual(eu.main(argv), 2)
        self.assertEqual(self.server.requests, [])


class ReadHub(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run_dir = Path(tmp.name)
        patch = mock.patch.object(eu, "RUN", self.run_dir)
        patch.start()
        self.addCleanup(patch.stop)

    def read(self, stdout="", error=None):
        seen = []

        def run(argv, **kwargs):
            mount = Path(argv[-2])
            seen.append((argv, kwargs, mount.parent, stat.S_IMODE(mount.stat().st_mode)))
            if error:
                raise error
            return eu.subprocess.CompletedProcess(argv, 0, stdout, "")

        with mock.patch.object(eu.subprocess, "run", run):
            return eu.read_hub(Path("/data/dir")), seen

    def test_it_reads_as_the_hubs_uid_through_a_private_bind_mount(self):
        rows, ((argv, kwargs, parent, mode),) = self.read('[{"kind": "m"}]\n')
        self.assertEqual(rows, [{"kind": "m"}])
        self.assertEqual(argv[:8], ["unshare", "--mount", "--propagation", "private", "--", "sh", "-c",
                                    'mount --bind "$1" "$2" && exec setpriv --reuid=10001 --regid=10001 --clear-groups '
                                    'sqlite3 -readonly -cmd ".timeout 5000" -json "$2/data.db" "$3"'])
        self.assertEqual(argv[8:10], ["sh", "/data/dir"])
        self.assertEqual((len(argv), argv[11], parent, mode), (12, eu.SQL, self.run_dir, 0o755))
        self.assertTrue(kwargs["check"])
        self.assertEqual(list(self.run_dir.iterdir()), [])

    def test_it_waits_for_a_locked_database(self):                 # two collects at once on a stopped hub, or the hub starting
        held = sqlite3.connect(self.run_dir / "data.db", isolation_level=None, check_same_thread=False)
        self.addCleanup(held.close)
        held.executescript("CREATE TABLE t (x); INSERT INTO t VALUES (1); BEGIN EXCLUSIVE")
        release = threading.Timer(0.5, held.execute, ("COMMIT",))
        release.start()
        self.addCleanup(release.join)
        command = eu.READ.partition("--clear-groups ")[2]           # the mount and the uid need root
        r = subprocess.run(["sh", "-c", command, "sh", "", str(self.run_dir), "SELECT x FROM t"], capture_output=True, text=True,
                           env=child_env(), timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, '[{"x":1}]\n'), r.stderr)

    def test_no_output_is_no_rows(self):
        self.assertEqual(self.read("")[0], [])

    def test_a_failing_command_raises_and_leaves_no_mount_point(self):
        with self.assertRaises(eu.UsageError):
            self.read(error=eu.subprocess.CalledProcessError(1, ["unshare"]))
        self.assertEqual(list(self.run_dir.iterdir()), [])

    def test_the_query_yields_the_1_minute_hub_rows(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE systems (id TEXT, name TEXT);
            CREATE TABLE system_stats (id TEXT, system TEXT, created TEXT, stats TEXT, type TEXT);
            CREATE TABLE container_stats (id TEXT, system TEXT, created TEXT, stats TEXT, type TEXT);
            INSERT INTO systems VALUES ('s1', 'db');
        """)
        for table, row_id, kind, stats in (("system_stats", "m1", "1m", machine()), ("system_stats", "m2", "10m", machine()),
                                           ("container_stats", "c1", "1m", '[{"n": "a", "c": 1, "m": 2}]'),
                                           ("container_stats", "c2", "10m", "[]")):
            db.execute(f"INSERT INTO {table} VALUES (?, 's1', '2026-12-28 08:17:00.000Z', ?, ?)", (row_id, stats, kind))
        found = [dict(r) for r in db.execute(eu.SQL)]
        self.assertEqual([(r["kind"], r["id"], r["name"]) for r in found], [("m", "m1", "db"), ("c", "c1", "db")])
        self.assertEqual(eu.samples(found)[2], 0)


class Role(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        role = ROOT / "roles/usage_report"
        cls.defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
        cls.main = yaml.safe_load((role / "tasks/main.yml").read_text())
        cls.tasks = cls.main[0]["block"]
        render = jinja2.Environment(undefined=jinja2.StrictUndefined).from_string
        cls.files = {item["name"]: render(item["content"]).render(cls.defaults)
                     for t in cls.tasks for item in t.get("loop", []) if isinstance(item, dict) and "content" in item}

    def named(self, name):
        (task,) = [t for t in self.tasks if t["name"] == name]
        return task

    def lines(self, unit):
        return self.files[unit].splitlines()

    def test_the_role_runs_last(self):
        plays = yaml.safe_load((ROOT / "playbooks/site.yml").read_text())
        self.assertEqual(plays[-1]["roles"][-1], "usage_report")

    def test_the_role_does_nothing_without_usage_report(self):
        (block,) = self.main
        self.assertEqual((block["when"], set(block)), ("usage_report is defined", {"name", "when", "block"}))

    def test_the_config_is_root_only_and_never_logged(self):
        task = self.named("Usage report settings")
        content = "{{ {%s} | to_json }}" % ", ".join(f"'{k}': usage_report.{k}" for k in ("url", "app", "key", "to"))
        self.assertEqual(task["ansible.builtin.copy"], {"dest": str(eu.CONFIG), "mode": "0600", "content": content})
        self.assertIs(task["no_log"], True)
        self.assertIs(self.named("Every usage report value resolves")["no_log"], True)
        reads = [t["name"] for t in self.tasks if re.search(r"\busage_report\b", yaml.safe_dump(t))]  # any way of reading it
        guard = self.named("Every usage report value resolves")
        self.assertEqual(reads, [guard["name"], task["name"]])
        self.assertEqual(guard["loop"], ["url", "app", "key", "to"])

    def play_the_role(self, settings):
        """ansible-playbook --check of the role with these lines under usage_report; a deploy's log is public."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "playbooks").mkdir()
            (Path(tmp) / "scripts").symlink_to(ROOT / "scripts")    # the role installs playbook_dir/../scripts/edge_usage.py
            play = Path(tmp) / "playbooks/play.yml"
            play.write_text(yaml.safe_dump([{"hosts": "localhost", "gather_facts": False,
                                             "roles": [str(ROOT / "roles/usage_report")]}]))
            (Path(tmp) / "vars.yml").write_text("tenant_secrets: {}\nusage_report:\n" + "".join(f"  {x}\n" for x in settings))
            r = subprocess.run(["ansible-playbook", "-c", "local", "-i", "localhost,", "--check", "--diff", "-e", "@vars.yml",
                                str(play)], capture_output=True, text=True, cwd=tmp, env=child_env(), timeout=120)
        self.assertNotIn("CANARY", r.stdout + r.stderr)
        return r.returncode, r.stdout + r.stderr

    def test_a_value_that_does_not_resolve_is_named_and_the_inventory_is_not_quoted(self):
        rc, out = self.play_the_role(["url: http://127.0.0.1:9", "app: a", "to: CANARY-TO@example.com",
                                      "key: \"{{ tenant_secrets['gone'].key }}\""])
        self.assertNotEqual(rc, 0, out)
        self.assertIn("usage_report.key does not resolve", out)

    def test_a_key_the_role_does_not_know_is_never_evaluated(self):
        rc, out = self.play_the_role(["url: http://127.0.0.1:9", "app: a", "key: CANARY-KEY", "to: CANARY-TO@example.com",
                                      "cc: \"{{ tenant_secrets['gone'].key }}\""])
        self.assertEqual(rc, 0, out)

    def test_the_directories_are_root_only_before_the_first_run(self):
        task = self.named("Usage report directories")
        self.assertEqual(task["ansible.builtin.file"], {"path": "{{ item }}", "state": "directory", "mode": "0700"})
        self.assertEqual(task["loop"], [str(eu.CONFIG.parent), str(eu.STATE)])

    def test_the_script_is_the_repositorys(self):
        self.assertEqual(self.named("Usage report script")["ansible.builtin.copy"],
                         {"src": "{{ playbook_dir }}/../scripts/edge_usage.py", "dest": "/usr/local/sbin/edge-usage", "mode": "0750"})

    def test_the_units(self):
        collect_service, send_service = self.lines("edge-usage-collect.service"), self.lines("edge-usage-send.service")
        collect_timer, send_timer = self.lines("edge-usage-collect.timer"), self.lines("edge-usage-send.timer")
        self.assertIn("OnCalendar=*:05/30", collect_timer)         # the hub deletes hour-old rows at minute 8
        self.assertIn("OnCalendar=Mon *-*-* 08:17:00 UTC", send_timer)
        self.assertIn("Persistent=true", send_timer)
        self.assertIn("ExecStart=/usr/local/sbin/edge-usage collect", collect_service)
        self.assertIn("ExecStart=/usr/local/sbin/edge-usage send", send_service)
        for line in ("Type=oneshot", "StateDirectory=edge-usage", "StateDirectoryMode=0700", "OnFailure=edge-notify@%n.service"):
            self.assertIn(line, collect_service)
            self.assertIn(line, send_service)
        for line in ("Restart=on-failure", "RestartMode=direct", "RestartSec=5min", "StartLimitIntervalSec=1h", "StartLimitBurst=4"):
            self.assertIn(line, send_service)                      # without RestartMode=direct, OnFailure= fires on every try
        for name in ("StartLimitIntervalSec=1h", "StartLimitBurst=4"):  # systemd reads the start limit from [Unit] only
            self.assertLess(send_service.index(name), send_service.index("[Service]"))

    def test_a_run_that_never_returns_fails(self):                 # a oneshot's start timeout is infinite
        for unit in ("edge-usage-collect.service", "edge-usage-send.service"):
            self.assertIn("TimeoutStartSec=5min", self.lines(unit))

    def test_the_send_collects_first(self):                        # or the minutes since the last collect are in no week's report
        (line,) = [x for x in self.lines("edge-usage-send.service") if x.startswith("ExecStartPre=")]
        self.assertEqual(line, "ExecStartPre=-/usr/bin/timeout 2m /usr/local/sbin/edge-usage collect")
        command = line.removeprefix("ExecStartPre=-").replace("/usr/local/sbin/edge-usage", "echo").split()
        r = subprocess.run(command, capture_output=True, text=True, env=child_env(), timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, "collect\n"), r.stderr)  # the `-` would hide a line that cannot run

    def test_a_plan_on_a_new_edge_passes(self):                    # the enable and restart conditions of headscale-key-expiry
        units = self.named("Usage report units")
        self.assertEqual({i["name"] for i in units["loop"]},
                         {f"edge-usage-{job}.{ext}" for job in ("collect", "send") for ext in ("service", "timer")})
        self.assertEqual(units["register"], "_usage_units")
        enable = self.named("Enable the usage report timers")
        self.assertEqual(enable["ansible.builtin.systemd_service"],
                         {"name": "{{ item }}", "enabled": True, "state": "started", "daemon_reload": True})
        self.assertEqual(enable["loop"], ["edge-usage-collect.timer", "edge-usage-send.timer"])
        self.assertEqual(enable["when"], "not (ansible_check_mode and _usage_units is changed)")
        restart = self.named("Restart a usage report timer whose unit changed")
        self.assertEqual(restart["ansible.builtin.systemd_service"],
                         {"name": "{{ item.item.name }}", "state": "restarted", "daemon_reload": True})
        self.assertEqual(restart["loop"], "{{ _usage_units.results | selectattr('item.name', 'match', '.*[.]timer$') }}")
        self.assertEqual(restart["when"], ["item is changed", "not ansible_check_mode"])


if __name__ == "__main__":
    unittest.main()

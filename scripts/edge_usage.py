#!/usr/bin/env python3
"""The weekly usage report: Beszel's 1-minute rows kept in SQLite, and the week's figures as the email's text.

A hub row is {"kind": "m" (system_stats) | "c" (container_stats), "id", "name" (the machine), "created", "stats" (JSON)}.
The text is read by a person and parsed by the proposal script: its columns and its SHA-256 line are a contract.

  edge_usage.py collect | report | send    as root on the edge; only `report` prints the mail's text
"""
import hashlib
import json
import math
import os
import re
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

COLUMNS = ("machine", "container", "days", "cover", "cpu_avg", "cpu_p95", "cpu_p99", "cpu_max",
           "mem_avg", "mem_p95", "mem_p99", "mem_max", "mem_total")
WINDOW = timedelta(days=7)
KEEP = timedelta(days=8)
MINUTES = WINDOW // timedelta(minutes=1)
MIB = 1048576
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")  # the table is split on spaces; "-" alone means none
Row = dict[str, str]
HUB_DATA = Path("/var/lib/docker/volumes/edge_beszel-data/_data")
STATE = Path("/var/lib/edge-usage")
CONFIG = Path("/etc/edge-usage/config.json")  # {"url", "app", "key", "to"}
RUN = Path("/run")
SQL = " UNION ALL ".join(
    f"SELECT '{kind}' AS kind, t.id, s.name, t.created, t.stats FROM {table} t JOIN systems s ON s.id = t.system "
    "WHERE t.type = '1m'" for kind, table in (("m", "system_stats"), ("c", "container_stats")))
# Least privilege: the read needs only the hub's uid. That uid cannot traverse Docker's directories, hence the bind mount.
# The wait: a second reader of a stopped hub, or the hub starting, locks the database for a moment.
READ = ('mount --bind "$1" "$2" && exec setpriv --reuid=10001 --regid=10001 --clear-groups '
        'sqlite3 -readonly -cmd ".timeout 5000" -json "$2/data.db" "$3"')


class UsageError(Exception):
    """Exit 1. The message holds counts and codes, never a value."""


def _number(value) -> float:
    if type(value) not in (int, float):
        raise TypeError("not a number")
    return value


def _name(value) -> str:
    if not NAME.fullmatch(value):
        raise ValueError("not a name")
    return value


def samples(hub_rows: list[dict]) -> tuple[list[tuple], list[tuple], int]:
    """Machine tuples (id, machine, at, cpu, mem_mib, total_mib), container tuples (id, machine, container, at, cpu,
    mem_mib), and the number refused: a hub row, or one container of it."""
    machines, containers, bad = [], [], 0
    unreadable = (AttributeError, IndexError, KeyError, TypeError, ValueError)
    for row in hub_rows:
        try:
            name, stats = _name(row["name"]), json.loads(row["stats"])
            at = int(datetime.fromisoformat(row["created"]).timestamp())
            if row["kind"] == "m":
                total, used = stats["mem"][0], stats["mem"][1]
                used += stats["swap"][1] if "swap" in stats else 0  # Beszel omits swap when the machine has none
                machines.append((row["id"], name, at, _number(stats["cpu"]), _number(used) / MIB, _number(total) / MIB))
                continue
            if not isinstance(stats, list):
                raise TypeError("not a list of containers")
        except unreadable:
            bad += 1
            continue
        for c in stats:
            try:
                sample = (row["id"], name, _name(c["n"]), at, _number(c["c"]), _number(c["m"]))
            except unreadable:
                bad += 1
                continue
            if sample[-1]:  # Docker lists a restarting container with empty stats, which Beszel sends as 0 MiB
                containers.append(sample)
    return machines, containers, bad


def open_db(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS machine (id TEXT PRIMARY KEY, machine TEXT, at INTEGER, cpu REAL, mem REAL, total REAL);
        CREATE TABLE IF NOT EXISTS container (id TEXT, machine TEXT, container TEXT, at INTEGER, cpu REAL, mem REAL,
                                              PRIMARY KEY (id, container));
    """)
    return db


def store(db: sqlite3.Connection, machines: list[tuple], containers: list[tuple], now: datetime) -> None:
    oldest = (now - KEEP).timestamp()
    with db:
        db.executemany("INSERT OR IGNORE INTO machine VALUES (?, ?, ?, ?, ?, ?)", machines)
        db.executemany("INSERT OR IGNORE INTO container VALUES (?, ?, ?, ?, ?, ?)", containers)
        for table in ("machine", "container"):
            db.execute(f"DELETE FROM {table} WHERE at < ?", (oldest,))


def figures(values: list[float]) -> tuple[float, float, float, float]:
    """avg, p95, p99 (nearest rank), max."""
    ordered = sorted(values)

    def rank(percent: int) -> float:
        return ordered[(percent * len(ordered) + 99) // 100 - 1]

    return statistics.fmean(ordered), rank(95), rank(99), ordered[-1]


def rows(db: sqlite3.Connection, end: datetime) -> list[Row]:
    """The week before `end`: machines by name, each followed by its containers."""
    until = end.timestamp()
    since = (end - WINDOW).timestamp()
    series: dict[tuple[str, str], list[tuple]] = {}
    query = ("SELECT machine, '', at, cpu, mem, total FROM machine WHERE at <= :until UNION ALL "
             "SELECT machine, container, at, cpu, mem, NULL FROM container WHERE at <= :until ORDER BY at")
    for machine, container, *sample in db.execute(query, {"until": until}):
        series.setdefault((machine, container), []).append(sample)
    table = []
    for (machine, container), kept in sorted(series.items()):
        week = [s for s in kept if s[0] > since]
        if not week:
            continue
        days = min(int(until - kept[0][0]) * 10 // 86400, WINDOW.days * 10) / 10
        cover = min(len(week) * 1000 // MINUTES, 1000) / 10
        cpu = figures([s[1] for s in week])
        mem = figures([s[2] for s in week])
        total = week[-1][3]
        values = [machine, container or "-", f"{days:.1f}", f"{cover:.1f}", *(f"{v:.1f}" for v in cpu),
                  *(str(math.ceil(v)) for v in mem), "-" if total is None else str(math.ceil(total))]
        table.append(dict(zip(COLUMNS, values)))
    return table


def body(rows: list[Row], end: datetime) -> str:
    year, week, _ = end.isocalendar()
    stamp = "%Y-%m-%dT%H:%MZ"
    table = [dict(zip(COLUMNS, COLUMNS)), *rows]
    widths = {c: max(len(r[c]) for r in table) for c in COLUMNS}
    lines = [f"usage-report v1 week={year}-W{week:02d} from={end - WINDOW:{stamp}} to={end:{stamp}}",
             f"cpu: % of the whole machine; mem: MiB, a machine's with its swap in use; cover: % of the {MINUTES} minutes"]
    for r in table:
        cells = [r[c].ljust(widths[c]) if c in ("machine", "container") else r[c].rjust(widths[c]) for c in COLUMNS]
        lines.append("  ".join(cells))
    text = "".join(line.rstrip() + "\n" for line in lines)
    return f"{text}sha256 {hashlib.sha256(text.encode()).hexdigest()}\n"


def read_hub(data_dir: Path) -> list[dict]:
    """The hub's 1-minute rows, read from its live database."""
    mount = tempfile.mkdtemp(prefix="edge-usage-", dir=RUN)
    try:
        os.chmod(mount, 0o755)
        argv = ["unshare", "--mount", "--propagation", "private", "--", "sh", "-c", READ, "sh", str(data_dir), mount, SQL]
        out = subprocess.run(argv, check=True, capture_output=True, text=True).stdout
    except subprocess.CalledProcessError as x:
        raise UsageError(f"reading the hub failed (exit {x.returncode})") from None
    finally:
        os.rmdir(mount)
    return json.loads(out) if out.strip() else []


def report(state: Path, now: datetime) -> str:
    db = open_db(state / "usage.db")
    try:
        table = rows(db, now)
    finally:
        db.close()
    if not table:
        raise UsageError("no samples in the week")
    return body(table, now)


def _write(path: Path, data: bytes) -> None:
    """Whole or absent, mode 0600: a later try sends whatever is there."""
    fd, partial = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(partial, path)


def send(cfg: dict, state: Path, now: datetime) -> int:
    """POSTs this ISO week's mail and returns the HTTP status. A week's bytes never change: commsgun dedupes on them."""
    year, number, _ = now.isocalendar()
    week = f"{year}-W{number:02d}"
    outbox = state / "outbox"
    outbox.mkdir(mode=0o700, parents=True, exist_ok=True)
    saved = outbox / f"{week}.json"
    if not saved.exists():
        message = {"channel": "email", "to": [cfg["to"]], "subject": f"[usage-report] {week}", "text": report(state, now)}
        _write(saved, json.dumps(message).encode())
    for old in outbox.iterdir():
        if old != saved:
            old.unlink()
    headers = {"Content-Type": "application/json", "X-Commsgun-App": cfg["app"], "Authorization": "Bearer " + cfg["key"],
               "Idempotency-Key": f"usage-report-{week}"}
    request = urllib.request.Request(cfg["url"].rstrip("/") + "/v1/messages", data=saved.read_bytes(), headers=headers,
                                     method="POST")
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as response:
            return response.status
    except urllib.error.HTTPError as x:
        return x.code


def collect() -> int:
    machines, containers, bad = samples(read_hub(HUB_DATA))
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    db = open_db(STATE / "usage.db")
    try:
        store(db, machines, containers, utcnow())
    finally:
        db.close()
    print(f"collect: {len(machines)} machine, {len(containers)} container, {bad} refused")
    return 1 if bad or not machines else 0  # the edge's own agent always reports


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def main(argv: list[str]) -> int:
    if argv not in (["collect"], ["report"], ["send"]):
        print("usage: edge_usage.py collect | report | send", file=sys.stderr)
        return 2
    try:
        if argv == ["collect"]:
            return collect()
        if argv == ["report"]:
            print(report(STATE, utcnow()), end="")
            return 0
        status = send(json.loads(CONFIG.read_text()), STATE, utcnow())
        print(f"send: HTTP {status}")
        return 0 if status in (200, 202) else 1
    except UsageError as x:
        print(f"edge_usage: error: {x}", file=sys.stderr)
    except Exception as x:  # its message could hold the key or the recipient: name the type only
        print(f"edge_usage: error: {type(x).__name__}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

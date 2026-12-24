#!/usr/bin/env python3
"""The weekly usage report: Beszel's 1-minute rows kept in SQLite, and the week's figures as the email's text.

A hub row is {"kind": "m" (system_stats) | "c" (container_stats), "id", "name" (the machine), "created", "stats" (JSON)}.
The text is read by a person and parsed by the proposal script: its columns and its SHA-256 line are a contract.
"""
import hashlib
import json
import math
import re
import sqlite3
import statistics
from datetime import datetime, timedelta
from pathlib import Path

COLUMNS = ("machine", "container", "days", "cover", "cpu_avg", "cpu_p95", "cpu_p99", "cpu_max",
           "mem_avg", "mem_p95", "mem_p99", "mem_max", "mem_total")
WINDOW = timedelta(days=7)
KEEP = timedelta(days=8)
MINUTES = WINDOW // timedelta(minutes=1)
MIB = 1048576
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")  # the table is split on spaces; "-" alone means none
Row = dict[str, str]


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
                used += stats["swap"][1] if "swap" in stats else 0  # Beszel omits swap when it is zero
                machines.append((row["id"], name, at, _number(stats["cpu"]), _number(used) / MIB, _number(total) / MIB))
                continue
            if not isinstance(stats, list):
                raise TypeError("not a list of containers")
        except unreadable:
            bad += 1
            continue
        for c in stats:
            try:
                containers.append((row["id"], name, _name(c["n"]), at, _number(c["c"]), _number(c["m"])))
            except unreadable:
                bad += 1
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

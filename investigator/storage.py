"""SQLite storage, additive migration from v1, and shared report filters."""

import hashlib
import json
import sqlite3
from datetime import UTC, datetime

from flask import current_app, g

from .analysis import analyze
from .parsing import parse_files

COLUMNS = (
    "timestamp",
    "log_type",
    "source",
    "user",
    "ip",
    "process",
    "file",
    "event",
    "raw",
    "anomaly",
    "risk_score",
    "severity",
    "attack_type",
    "filename",
    "record_no",
    "event_id",
    "reasons",
    "ml_flag",
)
SORTS = {
    "risk": "risk_score DESC, timestamp DESC, id DESC",
    "latest": "timestamp DESC, id DESC",
    "earliest": "timestamp = '', timestamp, id",
    "original": "id",
}
PAGE_SIZE = 25


def db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, created TEXT NOT NULL,
            digest TEXT UNIQUE, model TEXT NOT NULL, sample INTEGER DEFAULT 0)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, log_type TEXT, source TEXT,
            user TEXT, ip TEXT, process TEXT, file TEXT, event TEXT, raw TEXT, anomaly INTEGER,
            risk_score INTEGER, severity TEXT, attack_type TEXT)""")
        existing = {c["name"] for c in conn.execute("PRAGMA table_info(logs)")}
        for field, sql_type in {
            "case_id": "INTEGER REFERENCES investigations(id) ON DELETE CASCADE",
            "filename": "TEXT DEFAULT ''",
            "record_no": "INTEGER",
            "event_id": "TEXT DEFAULT ''",
            "reasons": "TEXT DEFAULT '[]'",
            "ml_flag": "INTEGER",
        }.items():
            if field not in existing:
                conn.execute(f"ALTER TABLE logs ADD COLUMN {field} {sql_type}")
        if conn.execute("SELECT 1 FROM logs WHERE case_id IS NULL LIMIT 1").fetchone():
            legacy = conn.execute("""INSERT INTO investigations(title,created,model)
                VALUES ('Previous imports','','Legacy scores')""").lastrowid
            conn.execute("UPDATE logs SET case_id=? WHERE case_id IS NULL", (legacy,))
        conn.execute(
            "CREATE INDEX IF NOT EXISTS case_risk ON logs(case_id,risk_score DESC,timestamp DESC,id DESC)"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS case_time ON logs(case_id,timestamp)")


def save_investigation(files, sample=False):
    fingerprint = [(name, hashlib.sha256(content).hexdigest()) for name, content in files]
    digest = hashlib.sha256(json.dumps([sample, fingerprint]).encode()).hexdigest()
    conn = db()
    previous = conn.execute("SELECT id FROM investigations WHERE digest=?", (digest,)).fetchone()
    if previous:
        return previous[0], False
    rows = parse_files(files)
    model = analyze(rows)
    title = files[0][0] if len(files) == 1 else f"{files[0][0]} + {len(files) - 1} more"
    created = datetime.now(UTC).strftime("%Y-%m-%d %H:%M")
    with conn:
        saved = conn.execute(
            """INSERT INTO investigations(title,created,digest,model,sample)
            VALUES (?,?,?,?,?) ON CONFLICT(digest) DO NOTHING""",
            (title, created, digest, model, sample),
        )
        if not saved.rowcount:
            return conn.execute(
                "SELECT id FROM investigations WHERE digest=?", (digest,)
            ).fetchone()[0], False
        case_id = saved.lastrowid
        for row in rows:
            row["case_id"] = case_id
            row["reasons"] = json.dumps(row["reasons"], ensure_ascii=False)
        conn.executemany(
            f"INSERT INTO logs(case_id,{','.join(COLUMNS)}) VALUES (:case_id,:{',:'.join(COLUMNS)})",
            rows,
        )
    return case_id, True


def history():
    return (
        db()
        .execute("""SELECT i.*, COUNT(*) AS total, SUM(l.risk_score>=60) AS alerts,
        MAX(l.risk_score) AS peak FROM investigations i JOIN logs l ON l.case_id=i.id
        GROUP BY i.id ORDER BY i.id DESC""")
        .fetchall()
    )


def selection(case_id, filters):
    clauses = ["case_id=?"]
    values = [case_id]
    if filters["q"]:
        clauses.append(
            "instr(lower(raw),lower(?))>0 OR instr(lower(user),lower(?))>0 OR instr(ip,?)>0 OR instr(lower(source),lower(?))>0"
        )
        values.extend([filters["q"]] * 4)
    for field in ("severity", "filename", "ip", "user"):
        if filters[field]:
            clauses.append(f"{field}=?")
            values.append(filters[field])
    if filters["detection"]:
        clauses.append("""attack_type=? OR EXISTS (SELECT 1 FROM json_each(logs.reasons)
            WHERE json_extract(value,'$.name')=?)""")
        values.extend([filters["detection"]] * 2)
    if filters["alerts"]:
        clauses.append("risk_score>=60")
    if filters["outliers"]:
        clauses.append("ml_flag=1")
    where = " AND ".join(f"({c})" for c in clauses)
    return f"FROM logs WHERE {where} ORDER BY {SORTS[filters['sort']]}", values

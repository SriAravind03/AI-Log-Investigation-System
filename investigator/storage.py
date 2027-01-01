"""Case-scoped evidence. SQLite and PostgreSQL use the same schema and filters."""

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime

from flask import current_app, g

from .analysis import DEFAULTS, analyze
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
    "position",
    "model_info",
)
# user and position can have special meaning to the SQL engine.
PROJECTION = ",".join(f'"{name}"' for name in COLUMNS)
SORTS = {
    "risk": "risk_score DESC, timestamp DESC, id DESC",
    "latest": "timestamp DESC, id DESC",
    "earliest": "timestamp = '', timestamp, id",
    "original": "id",
}
PAGE_SIZE = 25
STATES = ("Open", "Investigating", "Resolved", "False positive")
LIMITS = {"minutes": (1, 120), "failures": (2, 50), "high": (41, 79), "outlier_weight": (0, 40)}


def now():
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")


class Row(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


class Postgres:
    """Adapt the project's fixed qmark SQL statements to psycopg."""

    def __init__(self, url):
        import psycopg

        def factory(cursor):
            names = [c.name for c in cursor.description or ()]
            return lambda values: Row(zip(names, values, strict=True))

        self.conn = psycopg.connect(url, autocommit=True, row_factory=factory, connect_timeout=6)

    def execute(self, query, values=()):
        return self.conn.execute(query.replace("%", "%%").replace("?", "%s"), values)

    def executemany(self, query, rows):
        with self.conn.cursor() as cur:
            cur.executemany(query.replace("?", "%s"), rows)

    def close(self):
        self.conn.close()


def db():
    if "db" not in g:
        path = str(current_app.config["DATABASE"])
        if path.startswith(("postgresql://", "postgres://")):
            g.db = Postgres(path)
        else:
            g.db = sqlite3.connect(path, timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@contextmanager
def transaction():
    conn = db()
    if isinstance(conn, Postgres):
        with conn.conn.transaction():
            yield conn
    else:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            yield conn


def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    with transaction() as conn:
        pg = isinstance(conn, Postgres)
        identity = "BIGSERIAL PRIMARY KEY" if pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
        if pg:
            conn.execute("SELECT pg_advisory_xact_lock(85403917)")
        conn.execute(f"""CREATE TABLE IF NOT EXISTS investigations (
            id {identity},title TEXT NOT NULL,created TEXT NOT NULL,digest TEXT UNIQUE,
            model TEXT NOT NULL,sample INTEGER DEFAULT 0)""")
        conn.execute(f"""CREATE TABLE IF NOT EXISTS logs (
            id {identity},timestamp TEXT,log_type TEXT,source TEXT,"user" TEXT,
            ip TEXT,process TEXT,file TEXT,event TEXT,raw TEXT,anomaly INTEGER,
            risk_score INTEGER,severity TEXT,attack_type TEXT)""")

        def extend(table, columns):
            if pg:
                existing = {
                    r[0]
                    for r in conn.execute(
                        "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?",
                        (table,),
                    )
                }
            else:
                existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
            for name, definition in columns.items():
                if name not in existing:
                    conn.execute(f'ALTER TABLE {table} ADD COLUMN "{name}" {definition}')

        extend(
            "investigations",
            {
                "status": "TEXT NOT NULL DEFAULT 'Open'",
                "notes": "TEXT NOT NULL DEFAULT ''",
                "policy": "TEXT DEFAULT '{}'",
                "revision": "INTEGER NOT NULL DEFAULT 0",
            },
        )
        extend(
            "logs",
            {
                "case_id": "BIGINT REFERENCES investigations(id) ON DELETE CASCADE",
                "filename": "TEXT DEFAULT ''",
                "record_no": "INTEGER",
                "event_id": "TEXT DEFAULT ''",
                "reasons": "TEXT DEFAULT '[]'",
                "ml_flag": "INTEGER",
                "position": "INTEGER",
                "model_info": "TEXT DEFAULT '{}'",
                "review": "TEXT DEFAULT 'Open'",
                "comment": "TEXT DEFAULT ''",
                "revision": "INTEGER NOT NULL DEFAULT 0",
            },
        )
        if conn.execute("SELECT 1 FROM logs WHERE case_id IS NULL LIMIT 1").fetchone():
            legacy = conn.execute("""INSERT INTO investigations(title,created,model)
                VALUES ('Previous imports','','Legacy scores') RETURNING id""").fetchone()[0]
            conn.execute("UPDATE logs SET case_id=? WHERE case_id IS NULL", (legacy,))
        conn.execute(
            "CREATE INDEX IF NOT EXISTS case_risk ON logs(case_id,risk_score DESC,timestamp DESC,id DESC)"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS case_time ON logs(case_id,timestamp)")
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS case_position ON logs(case_id,"position")')
        conn.execute("""CREATE TABLE IF NOT EXISTS evidence(
            case_id BIGINT REFERENCES investigations(id) ON DELETE CASCADE,
            filename TEXT, size INTEGER, sha256 TEXT,PRIMARY KEY(case_id,filename))""")
        conn.execute(f"""CREATE TABLE IF NOT EXISTS audit(
            id {identity},case_id BIGINT REFERENCES investigations(id) ON DELETE CASCADE,
            created TEXT,action TEXT,detail TEXT)""")
        conn.execute("CREATE INDEX IF NOT EXISTS audit_case ON audit(case_id,id)")
        conn.execute("CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, policy TEXT)")


def audit(case_id, action, detail):
    db().execute(
        "INSERT INTO audit(case_id,created,action,detail) VALUES(?,?,?,?)",
        (case_id, now(), action, detail),
    )


def policy():
    row = db().execute("SELECT policy FROM settings WHERE id=1").fetchone()
    return json.loads(row[0]) if row else dict(DEFAULTS)


def set_policy(values):
    rules = {name: int(values.get(name, "")) for name in LIMITS}
    if any(not low <= rules[k] <= high for k, (low, high) in LIMITS.items()):
        raise ValueError("Out of range")
    with transaction() as conn:
        conn.execute(
            "INSERT INTO settings(id,policy) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET policy=excluded.policy",
            (json.dumps(rules),),
        )
        audit(None, "Settings changed", json.dumps(rules))


def file_hash(content):
    return hashlib.sha256(content).hexdigest()


def save_investigation(files, sample=False):
    rules = policy()
    fingerprint = [(name, file_hash(content)) for name, content in files]
    digest = file_hash(json.dumps(["2.0", sample, fingerprint, rules], sort_keys=True).encode())
    previous = db().execute("SELECT id FROM investigations WHERE digest=?", (digest,)).fetchone()
    if previous:
        return previous[0], False
    rows = parse_files(files)
    model = analyze(rows, rules)
    title = files[0][0] if len(files) == 1 else f"{files[0][0]} + {len(files) - 1} more"
    with transaction() as conn:
        saved = conn.execute(
            """INSERT INTO investigations(title,created,digest,model,sample,policy)
            VALUES(?,?,?,?,?,?) ON CONFLICT(digest) DO NOTHING RETURNING id""",
            (title, now(), digest, model, int(sample), json.dumps(rules)),
        ).fetchone()
        if not saved:
            return conn.execute(
                "SELECT id FROM investigations WHERE digest=?", (digest,)
            ).fetchone()[0], False
        cid = saved[0]
        for row in rows:
            for k in ("reasons", "model_info"):
                row[k] = json.dumps(row[k], ensure_ascii=False)
        placeholders = ",".join("?" for _ in COLUMNS)
        conn.executemany(
            f"INSERT INTO logs(case_id,{PROJECTION}) VALUES (?,{placeholders})",
            [(cid, *(row[k] for k in COLUMNS)) for row in rows],
        )
        conn.executemany(
            "INSERT INTO evidence(case_id,filename,size,sha256) VALUES(?,?,?,?)",
            [
                (cid, name, len(data), sha)
                for (name, sha), (_, data) in zip(fingerprint, files, strict=True)
            ],
        )
        audit(cid, "Imported", f"{len(rows):,} events from {len(files)} file(s). LogLens 2.0.")
    return cid, True


def history():
    return (
        db()
        .execute("""SELECT i.*,COUNT(*) AS total,
        SUM(CASE WHEN l.severity IN ('High','Critical') THEN 1 ELSE 0 END) AS alerts,
        MAX(l.risk_score) AS peak FROM investigations i JOIN logs l ON l.case_id=i.id
        GROUP BY i.id ORDER BY i.id DESC""")
        .fetchall()
    )


def evidence(cid):
    return (
        db().execute("SELECT * FROM evidence WHERE case_id=? ORDER BY filename", (cid,)).fetchall()
    )


def unpack(row):
    return {
        **row,
        "reasons": json.loads(row["reasons"] or "[]"),
        "model_info": json.loads(row["model_info"] or "{}"),
    }


def selection(case_id, filters, *, ordered=True):
    clauses = ["case_id=?"]
    values = [case_id]
    if filters.get("q"):
        func = "strpos" if isinstance(db(), Postgres) else "instr"
        clauses.append(
            " OR ".join(
                f'{func}(lower("{name}"),lower(?))>0' for name in ("raw", "user", "ip", "source")
            )
        )
        values.extend([filters["q"]] * 4)
    for field in ("severity", "filename", "ip", "user", "source", "review"):
        if filters.get(field):
            clauses.append(f'"{field}"=?')
            values.append(filters[field])
    if filters.get("detection"):
        test = (
            "SELECT 1 FROM json_array_elements(logs.reasons::json) AS r WHERE r->>'name'=?"
            if isinstance(db(), Postgres)
            else "SELECT 1 FROM json_each(logs.reasons) WHERE json_extract(value,'$.name')=?"
        )
        clauses.append(f"attack_type=? OR EXISTS ({test})")
        values.extend([filters["detection"]] * 2)
    if filters.get("alerts"):
        clauses.append("severity IN ('High','Critical')")
    if filters.get("outliers"):
        clauses.append("ml_flag=1")
    for key, op in (("start", ">="), ("end", "<")):
        if filters.get(key):
            clauses.append(f"timestamp {op} ?")
            values.append(filters[key])
    where = " AND ".join(f"({c})" for c in clauses)
    order = f" ORDER BY {SORTS[filters['sort']]}" if ordered else ""
    return f"FROM logs WHERE {where}{order}", values

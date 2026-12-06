"""
SQLite persistence layer.

Raw sqlite3 (no ORM) keeps the single-file Streamlit app simple to run and
reset, while the *schema* is the rich one from the FastAPI project: alerts
carry attack type, severity, confidence, MITRE ATT&CK mapping, evidence and
mitigation, plus an analyst triage status.

All timestamps are stored as UTC ISO-8601 strings and converted to IST only
for display (see config.to_ist_str).
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, Iterable, List, Optional

import bcrypt

from nids import config
from nids.config import now_utc


# --------------------------------------------------------------------------- #
# Connection
# --------------------------------------------------------------------------- #
def connect() -> sqlite3.Connection:
    c = sqlite3.connect(str(config.DB_PATH))
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    return c


def _iso() -> str:
    return now_utc().isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# Schema + seed
# --------------------------------------------------------------------------- #
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    user_id       INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    email         TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS datasets(
    dataset_id        INTEGER PRIMARY KEY,
    filename          TEXT NOT NULL,
    uploaded_by       INTEGER,
    upload_time       TEXT NOT NULL,
    row_count         INTEGER,
    rejected_count    INTEGER,
    validation_status TEXT
);

CREATE TABLE IF NOT EXISTS detection_runs(
    run_id         INTEGER PRIMARY KEY,
    dataset_id     INTEGER,
    rule_version   TEXT,
    mode           TEXT DEFAULT 'batch',           -- 'batch' or 'live'
    started_at     TEXT NOT NULL,
    completed_at   TEXT,
    status         TEXT DEFAULT 'running',
    total_samples  INTEGER DEFAULT 0,
    total_alerts   INTEGER DEFAULT 0,
    FOREIGN KEY(dataset_id) REFERENCES datasets(dataset_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS alerts(
    alert_id         INTEGER PRIMARY KEY,
    run_id           INTEGER,
    timestamp        TEXT,
    source_ip        TEXT,
    destination_ip   TEXT,
    source_port      INTEGER,
    destination_port INTEGER,
    protocol         TEXT,
    attack_type      TEXT,
    severity         TEXT,
    confidence       REAL,
    rule_name        TEXT,
    mitre_id         TEXT,
    mitre_name       TEXT,
    mitre_tactic     TEXT,
    evidence         TEXT,
    mitigation       TEXT,
    description      TEXT,
    payload_preview  TEXT,
    review_status    TEXT DEFAULT 'New',
    created_at       TEXT,
    FOREIGN KEY(run_id) REFERENCES detection_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log(
    log_id    INTEGER PRIMARY KEY,
    user_id   INTEGER,
    action    TEXT NOT NULL,
    details   TEXT,
    timestamp TEXT NOT NULL,
    outcome   TEXT DEFAULT 'success'
);
"""

ALERT_COLUMNS = [
    "run_id", "timestamp", "source_ip", "destination_ip", "source_port",
    "destination_port", "protocol", "attack_type", "severity", "confidence",
    "rule_name", "mitre_id", "mitre_name", "mitre_tactic", "evidence",
    "mitigation", "description", "payload_preview",
]


def init_db() -> None:
    with connect() as c:
        c.executescript(SCHEMA)
        existing = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if not existing:
            for name, email, role in config.DEFAULT_USERS:
                pw = f"{role}123".encode()
                h = bcrypt.hashpw(pw, bcrypt.gensalt()).decode()
                c.execute(
                    "INSERT INTO users(name,email,password_hash,role,is_active,created_at)"
                    " VALUES(?,?,?,?,1,?)",
                    (name, email, h, role, _iso()),
                )


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #
def get_user(email: str) -> Optional[sqlite3.Row]:
    with connect() as c:
        return c.execute(
            "SELECT * FROM users WHERE email=? AND is_active=1",
            (email.strip().lower(),),
        ).fetchone()


def add_user(name: str, email: str, password: str, role: str) -> tuple[bool, str]:
    """Create a user. Password must be >= 8 chars; email must be unique."""
    email = email.strip().lower()
    if role not in ("admin", "analyst", "viewer"):
        return False, "Invalid role."
    if "@" not in email or not name.strip():
        return False, "Name and a valid email are required."
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    h = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    try:
        with connect() as c:
            c.execute(
                "INSERT INTO users(name,email,password_hash,role,is_active,created_at)"
                " VALUES(?,?,?,?,1,?)",
                (name.strip(), email, h, role, _iso()),
            )
    except sqlite3.IntegrityError:
        return False, "That email already exists."
    return True, "User created."


# --------------------------------------------------------------------------- #
# Datasets + runs
# --------------------------------------------------------------------------- #
def add_dataset(filename, user_id, rows, rejected, status="valid") -> int:
    with connect() as c:
        return c.execute(
            "INSERT INTO datasets(filename,uploaded_by,upload_time,row_count,rejected_count,validation_status)"
            " VALUES(?,?,?,?,?,?)",
            (filename, user_id, _iso(), rows, rejected, status),
        ).lastrowid


def add_run(dataset_id, rule_version, mode="batch") -> int:
    with connect() as c:
        return c.execute(
            "INSERT INTO detection_runs(dataset_id,rule_version,mode,started_at,status)"
            " VALUES(?,?,?,?,'running')",
            (dataset_id, rule_version, mode, _iso()),
        ).lastrowid


def finish_run(run_id, total_samples, total_alerts, status="completed") -> None:
    with connect() as c:
        c.execute(
            "UPDATE detection_runs SET completed_at=?, status=?, total_samples=?, total_alerts=?"
            " WHERE run_id=?",
            (_iso(), status, total_samples, total_alerts, run_id),
        )


def bump_run(run_id, total_samples, total_alerts) -> None:
    """Update a live run's running totals without closing it."""
    with connect() as c:
        c.execute(
            "UPDATE detection_runs SET total_samples=?, total_alerts=? WHERE run_id=?",
            (total_samples, total_alerts, run_id),
        )


def list_runs(limit: int = 50) -> List[Dict[str, Any]]:
    with connect() as c:
        rows = c.execute(
            "SELECT r.*, d.filename FROM detection_runs r"
            " LEFT JOIN datasets d ON d.dataset_id=r.dataset_id"
            " ORDER BY r.run_id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #
def _alert_params(run_id: int, a: Dict[str, Any]) -> tuple:
    return (
        run_id, a.get("timestamp"), a.get("source_ip"), a.get("destination_ip"),
        a.get("source_port"), a.get("destination_port"), a.get("protocol"),
        a.get("attack_type"), a.get("severity"), a.get("confidence"),
        a.get("rule_name"), a.get("mitre_id"), a.get("mitre_name"),
        a.get("mitre_tactic"), a.get("evidence"), a.get("mitigation"),
        a.get("description"), a.get("payload_preview"),
    )


_INSERT_SQL = (
    "INSERT INTO alerts(" + ",".join(ALERT_COLUMNS) + ",created_at)"
    " VALUES(" + ",".join("?" * len(ALERT_COLUMNS)) + ",?)"
)


def insert_alerts(run_id: int, alerts: Iterable[Dict[str, Any]]) -> int:
    rows = [(*_alert_params(run_id, a), _iso()) for a in alerts]
    if not rows:
        return 0
    with connect() as c:
        c.executemany(_INSERT_SQL, rows)
    return len(rows)


def insert_alert(run_id: int, a: Dict[str, Any]) -> int:
    """Insert a single alert (used by the live monitor) and return its id."""
    with connect() as c:
        return c.execute(_INSERT_SQL, (*_alert_params(run_id, a), _iso())).lastrowid


def get_alerts(f: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    f = f or {}
    q = "SELECT * FROM alerts WHERE 1=1"
    p: List[Any] = []
    if f.get("run_id"):
        q += " AND run_id = ?"; p.append(f["run_id"])
    if f.get("severity"):
        q += f" AND severity IN ({','.join('?' * len(f['severity']))})"; p += f["severity"]
    if f.get("protocol"):
        q += f" AND protocol IN ({','.join('?' * len(f['protocol']))})"; p += f["protocol"]
    if f.get("status"):
        q += f" AND review_status IN ({','.join('?' * len(f['status']))})"; p += f["status"]
    if f.get("search"):
        like = f"%{f['search']}%"
        q += (" AND (source_ip LIKE ? OR destination_ip LIKE ? OR attack_type LIKE ?"
              " OR protocol LIKE ? OR description LIKE ?)")
        p += [like, like, like, like, like]
    q += " ORDER BY timestamp DESC, alert_id DESC"
    if f.get("limit"):
        q += " LIMIT ?"; p.append(f["limit"])
    with connect() as c:
        return [dict(r) for r in c.execute(q, p).fetchall()]


def update_status(alert_id: int, status: str) -> None:
    with connect() as c:
        c.execute("UPDATE alerts SET review_status=? WHERE alert_id=?", (status, alert_id))


def total_records() -> int:
    with connect() as c:
        r = c.execute(
            "SELECT row_count FROM datasets ORDER BY dataset_id DESC LIMIT 1"
        ).fetchone()
        return r[0] if r and r[0] else 0


def summary() -> Dict[str, Any]:
    with connect() as c:
        total_alerts = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        runs = c.execute("SELECT COUNT(*) FROM detection_runs").fetchone()[0]
        sev = dict(
            c.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall()
        )
    return {
        "total_records": total_records(),
        "total_alerts": total_alerts,
        "total_runs": runs,
        "high": sev.get("High", 0),
        "medium": sev.get("Medium", 0),
        "low": sev.get("Low", 0),
    }


# --------------------------------------------------------------------------- #
# Audit log
# --------------------------------------------------------------------------- #
def log_action(user_id, action, details=None, outcome="success") -> None:
    with connect() as c:
        c.execute(
            "INSERT INTO audit_log(user_id,action,details,timestamp,outcome) VALUES(?,?,?,?,?)",
            (user_id, action, details, _iso(), outcome),
        )


def table(name: str) -> List[Dict[str, Any]]:
    """Return rows of an admin-visible table (newest first)."""
    if name == "users":
        with connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT user_id,name,email,role,is_active,created_at FROM users ORDER BY user_id"
            ).fetchall()]
    if name == "audit_log":
        with connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT a.*, u.name AS user_name FROM audit_log a"
                " LEFT JOIN users u ON u.user_id=a.user_id ORDER BY a.log_id DESC LIMIT 500"
            ).fetchall()]
    if name in ("datasets", "detection_runs"):
        key = "dataset_id" if name == "datasets" else "run_id"
        with connect() as c:
            return [dict(r) for r in c.execute(
                f"SELECT * FROM {name} ORDER BY {key} DESC"
            ).fetchall()]
    return []

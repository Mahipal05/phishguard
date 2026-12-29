import json
import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.getenv("DB_PATH", "data/phishguard.db")


def get_conn():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS verdicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            verdict TEXT NOT NULL,
            score REAL NOT NULL,
            source TEXT NOT NULL,
            reasons_json TEXT NOT NULL,
            username TEXT DEFAULT 'staff',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS domain_lists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            list_type TEXT NOT NULL CHECK(list_type IN ('allow', 'block')),
            note TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            username TEXT DEFAULT 'staff',
            note TEXT DEFAULT '',
            status TEXT DEFAULT 'open',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS model_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            version TEXT NOT NULL,
            f1 REAL NOT NULL,
            precision_score REAL NOT NULL,
            recall_score REAL NOT NULL,
            metrics_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    now = datetime.now(timezone.utc).isoformat()
    cur.execute(
        "INSERT OR IGNORE INTO domain_lists (domain, list_type, note, created_at) VALUES (?, ?, ?, ?)",
        ("google.com", "allow", "Trusted corporate search", now),
    )
    cur.execute(
        "INSERT OR IGNORE INTO domain_lists (domain, list_type, note, created_at) VALUES (?, ?, ?, ?)",
        ("github.com", "allow", "Trusted developer platform", now),
    )
    cur.execute(
        "INSERT OR IGNORE INTO domain_lists (domain, list_type, note, created_at) VALUES (?, ?, ?, ?)",
        ("secure-paypa1-verify.xyz", "block", "Known test phishing domain", now),
    )

    conn.commit()
    conn.close()


def check_list_override(domain: str):
    conn = get_conn()
    row = conn.execute(
        "SELECT list_type, note FROM domain_lists WHERE domain = ?", (domain.lower(),)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def log_verdict(url: str, domain: str, verdict: str, score: float, source: str, reasons: list, username: str = "staff"):
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO verdicts (url, domain, verdict, score, source, reasons_json, username, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (url, domain.lower(), verdict, round(float(score), 4), source, json.dumps(reasons), username, now),
    )
    conn.commit()
    conn.close()


def log_report(url: str, domain: str, username: str = "staff", note: str = ""):
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO reports (url, domain, username, note, status, created_at) VALUES (?, ?, ?, ?, 'open', ?)",
        (url, domain.lower(), username, note, now),
    )
    conn.commit()
    conn.close()

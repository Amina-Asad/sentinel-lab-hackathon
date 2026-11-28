import os
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
EVIDENCE_DIR = ROOT / "evidence"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
VULNERABLE_DB = DATA_DIR / "vulnerable.db"
FIXED_DB = DATA_DIR / "fixed.db"
DASHBOARD_DB = DATA_DIR / "dashboard.db"


def connect(path):
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


EMPLOYEES = [
    ("alice", "Alice Morgan", "Engineering", "Senior Engineer", "alice@sentinel.lab", "employee"),
    ("ben", "Ben Carter", "Operations", "Security Analyst", "ben@sentinel.lab", "employee"),
    ("maya", "Maya Chen", "Finance", "Risk Consultant", "maya@sentinel.lab", "employee"),
    ("leo", "Leo Grant", "People", "HR Partner", "leo@sentinel.lab", "employee"),
    ("admin", "Sam Rivera", "Administration", "Security Administrator", "admin@sentinel.lab", "admin"),
]


def init_employee_db(path, secure=False):
    with connect(path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS employees (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                department TEXT NOT NULL,
                title TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('employee','admin'))
            );
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER NOT NULL UNIQUE,
                password_hash TEXT,
                plaintext_password TEXT,
                FOREIGN KEY(employee_id) REFERENCES employees(id) ON DELETE CASCADE
            );
            """
        )
        existing = conn.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
        if existing == 0:
            for username, name, department, title, email, role in EMPLOYEES:
                cursor = conn.execute(
                    "INSERT INTO employees (username, full_name, department, title, email, role) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (username, name, department, title, email, role),
                )
                password = "Sentinel123!"
                conn.execute(
                    "INSERT INTO credentials (employee_id, password_hash, plaintext_password) VALUES (?, ?, ?)",
                    (cursor.lastrowid, generate_password_hash(password) if secure else password, password if not secure else None),
                )


def reset_employee_db(path, secure=False):
    # Avoid unlinking SQLite files on Windows; active connections can keep the
    # file locked and an unlink/recreate reset can lose committed records.
    with connect(path) as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("DROP TABLE IF EXISTS credentials")
        conn.execute("DROP TABLE IF EXISTS employees")
        conn.execute("PRAGMA foreign_keys = ON")
    init_employee_db(path, secure)


def init_dashboard_db(path=None):
    path = path or DASHBOARD_DB
    with connect(path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS test_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                test_id TEXT NOT NULL,
                target_kind TEXT NOT NULL,
                status TEXT NOT NULL,
                verdict TEXT NOT NULL,
                http_status INTEGER,
                target_url TEXT,
                payload_identifier TEXT,
                detail TEXT,
                evidence TEXT,
                remediation TEXT,
                before_state TEXT,
                after_state TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                test_run_id INTEGER NOT NULL,
                evidence_type TEXT NOT NULL,
                evidence_data TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(test_run_id) REFERENCES test_runs(id) ON DELETE CASCADE
            );
            """
        )

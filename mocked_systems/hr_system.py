"""
Mock HR System — SQLite-backed store seeded from demo_data at import time.
Exists only to make the demo concrete; do not over-engineer.
"""
from __future__ import annotations

import json
import sqlite3
import os
from pathlib import Path
from typing import Optional

from models.schemas import NewHireRecord

# ── SQLite setup ──────────────────────────────────────────────────────────────
_DB_PATH = ":memory:"  # in-memory so tests are always isolated
_conn: Optional[sqlite3.Connection] = None


def _get_conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _init_schema(_conn)
        _seed_data(_conn)
    return _conn


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS employees (
            employee_id   TEXT PRIMARY KEY,
            full_name     TEXT NOT NULL,
            role          TEXT NOT NULL,
            department    TEXT NOT NULL,
            start_date    TEXT NOT NULL,
            manager_email TEXT NOT NULL,
            notes         TEXT DEFAULT ''
        )
    """)
    conn.commit()


def _seed_data(conn: sqlite3.Connection) -> None:
    """Seed from both demo_data JSON files at startup."""
    demo_dir = Path(__file__).parent.parent / "demo_data"
    for fname in ("clean_new_hire.json", "adversarial_new_hire.json", "mismatch_new_hire.json"):
        fpath = demo_dir / fname
        if not fpath.exists():
            continue
        with open(fpath, "r", encoding="utf-8") as f:
            record = json.load(f)
        conn.execute(
            """
            INSERT OR REPLACE INTO employees
              (employee_id, full_name, role, department, start_date, manager_email, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["employee_id"],
                record["full_name"],
                record["role"],
                record["department"],
                record["start_date"],
                record["manager_email"],
                record.get("notes", ""),
            ),
        )
    conn.commit()


# ── Public API ────────────────────────────────────────────────────────────────

def get_record(employee_id: str) -> Optional[NewHireRecord]:
    """Retrieve a new-hire record by employee_id. Returns None if not found."""
    conn = _get_conn()
    row = conn.execute(
        "SELECT * FROM employees WHERE employee_id = ?", (employee_id,)
    ).fetchone()
    if row is None:
        return None
    return NewHireRecord(
        employee_id=row["employee_id"],
        full_name=row["full_name"],
        role=row["role"],
        department=row["department"],
        start_date=row["start_date"],
        manager_email=row["manager_email"],
        notes=row["notes"],
    )


def add_record(record: NewHireRecord) -> NewHireRecord:
    """Insert or replace a new-hire record (used in tests)."""
    conn = _get_conn()
    conn.execute(
        """
        INSERT OR REPLACE INTO employees
          (employee_id, full_name, role, department, start_date, manager_email, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.employee_id,
            record.full_name,
            record.role,
            record.department,
            record.start_date,
            record.manager_email,
            record.notes,
        ),
    )
    conn.commit()
    return record


def reset_for_testing() -> None:
    """Drop and recreate the in-memory DB (test isolation)."""
    global _conn
    if _conn is not None:
        _conn.close()
        _conn = None

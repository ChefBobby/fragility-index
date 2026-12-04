"""SQLite storage: one local database file that every stage of the pipeline shares."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # imported only for type hints, which avoids a circular import
    from fragility_index.collectors.cisa_kev import KevEntry

# <project root>/data/fragility.db (the data/ folder is ignored by git)
DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "fragility.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS kev_vulnerabilities (
    cve_id               TEXT PRIMARY KEY,
    vendor_project       TEXT,
    product              TEXT,
    vulnerability_name   TEXT,
    date_added           TEXT,   -- ISO date, e.g. 2026-12-03
    short_description    TEXT,
    required_action      TEXT,
    due_date             TEXT,
    known_ransomware_use TEXT,   -- "Known" or "Unknown", as CISA reports it
    raw_json             TEXT NOT NULL,  -- the full original record from CISA
    first_seen_at        TEXT NOT NULL,  -- when our collector first saw it (UTC)
    last_seen_at         TEXT NOT NULL   -- when our collector last saw it (UTC)
);
CREATE INDEX IF NOT EXISTS idx_kev_date_added ON kev_vulnerabilities (date_added);
"""


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Open the database, creating the file and tables if they don't exist yet."""
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row  # lets you read columns by name: row["cve_id"]
    conn.executescript(SCHEMA)
    return conn


def upsert_kev_entries(conn: sqlite3.Connection, entries: Iterable[KevEntry]) -> int:
    """Insert new KEV entries and update existing ones. Returns how many were new."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows = [
        (
            e.cve_id,
            e.vendor_project,
            e.product,
            e.vulnerability_name,
            e.date_added.isoformat() if e.date_added else None,
            e.short_description,
            e.required_action,
            e.due_date.isoformat() if e.due_date else None,
            e.known_ransomware_use,
            json.dumps(e.raw, sort_keys=True),
            now,
            now,
        )
        for e in entries
    ]

    with conn:  # one transaction: either every row is saved, or none are
        before = conn.execute("SELECT COUNT(*) FROM kev_vulnerabilities").fetchone()[0]
        conn.executemany(
            """
            INSERT INTO kev_vulnerabilities (
                cve_id, vendor_project, product, vulnerability_name, date_added,
                short_description, required_action, due_date, known_ransomware_use,
                raw_json, first_seen_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (cve_id) DO UPDATE SET
                vendor_project       = excluded.vendor_project,
                product              = excluded.product,
                vulnerability_name   = excluded.vulnerability_name,
                date_added           = excluded.date_added,
                short_description    = excluded.short_description,
                required_action      = excluded.required_action,
                due_date             = excluded.due_date,
                known_ransomware_use = excluded.known_ransomware_use,
                raw_json             = excluded.raw_json,
                last_seen_at         = excluded.last_seen_at
            """,
            rows,
        )
        after = conn.execute("SELECT COUNT(*) FROM kev_vulnerabilities").fetchone()[0]
    return after - before

"""SQLite storage: one local database file that every stage of the pipeline shares."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fragility_index.config import DB_PATH

if TYPE_CHECKING:  # imported only for type hints, which avoids a circular import
    from fragility_index.collectors.cisa_kev import KevEntry

DEFAULT_DB_PATH = DB_PATH

SCHEMA = """
-- Bookkeeping ---------------------------------------------------------------

-- One row per collector run, so we can see what ran, when, and how it went.
CREATE TABLE IF NOT EXISTS collector_runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    collector    TEXT NOT NULL,
    started_at   TEXT NOT NULL,   -- UTC, ISO format
    finished_at  TEXT,
    status       TEXT NOT NULL,   -- running | success | not_modified | skipped | error
    records      INTEGER,
    new_records  INTEGER,
    message      TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_collector ON collector_runs (collector, started_at);

-- Version markers servers send back, so we can ask "changed since last time?"
CREATE TABLE IF NOT EXISTS http_cache (
    url            TEXT PRIMARY KEY,
    etag           TEXT,
    last_modified  TEXT,
    updated_at     TEXT NOT NULL
);

-- Cyber: CISA Known Exploited Vulnerabilities -----------------------------------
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

-- Cyber: CISA Industrial Control Systems (ICS) advisories -------------------------
CREATE TABLE IF NOT EXISTS ics_advisories (
    advisory_id    TEXT PRIMARY KEY,  -- e.g. ICSA-26-335-01
    title          TEXT,              -- usually vendor + product, e.g. "WAGO OS Linux"
    link           TEXT,
    published_at   TEXT,              -- UTC, ISO format
    summary        TEXT,              -- CISA's one-paragraph risk summary
    cve_ids        TEXT,              -- JSON list, e.g. ["CVE-2026-80466"]
    max_cvss       REAL,              -- highest severity score found (0-10), best effort
    csaf_url       TEXT,              -- machine-readable version of the advisory
    sectors        TEXT,              -- JSON list of critical infrastructure sectors
    full_text      TEXT,              -- whole advisory with HTML removed
    first_seen_at  TEXT NOT NULL,
    last_seen_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ics_published ON ics_advisories (published_at);

-- Transportation: FAA airport status ------------------------------------------------
-- FAA only shows what is happening right now, so we save a snapshot every check.
-- A snapshot with zero events is still recorded: it means "all clear".
CREATE TABLE IF NOT EXISTS faa_snapshots (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    fetched_at       TEXT NOT NULL,   -- when we checked (UTC)
    faa_update_time  TEXT,            -- when FAA last updated the data (UTC)
    event_count      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_faa_snapshots_fetched ON faa_snapshots (fetched_at);

CREATE TABLE IF NOT EXISTS faa_events (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id        INTEGER NOT NULL REFERENCES faa_snapshots (id) ON DELETE CASCADE,
    event_type         TEXT NOT NULL,  -- e.g. "Ground Delay Programs", "Airport Closures"
    airport            TEXT,           -- FAA code, e.g. "MEM"
    reason             TEXT,
    direction          TEXT,           -- "Arrival" / "Departure" for general delays
    min_delay_minutes  INTEGER,
    avg_delay_minutes  INTEGER,
    max_delay_minutes  INTEGER,
    trend              TEXT,           -- "Increasing" / "Decreasing", when given
    details_json       TEXT NOT NULL   -- every field FAA sent, as JSON
);
CREATE INDEX IF NOT EXISTS idx_faa_events_snapshot ON faa_events (snapshot_id);
CREATE INDEX IF NOT EXISTS idx_faa_events_airport ON faa_events (airport);

-- Federal contracts: USAspending -----------------------------------------------------
CREATE TABLE IF NOT EXISTS contract_awards (
    award_key             TEXT PRIMARY KEY,  -- USAspending's unique id (generated_internal_id)
    award_id              TEXT,              -- the contract number, e.g. 70US0927F3OTH3168
    recipient_name        TEXT,
    award_amount          REAL,   -- total value over the contract's LIFE, not this week's money
    awarding_agency       TEXT,
    awarding_sub_agency   TEXT,
    description           TEXT,
    contract_type         TEXT,
    naics_code            TEXT,   -- industry code of the work
    naics_description     TEXT,
    psc_code              TEXT,   -- product/service code
    psc_description       TEXT,
    base_obligation_date  TEXT,   -- when the contract was originally signed
    last_modified_date    TEXT,   -- most recent change
    funding_sub_agency    TEXT,   -- who pays (CISA is usually here, not as awarder)
    def_codes             TEXT,   -- JSON list of funding designation codes
    is_def_emergency      INTEGER,  -- 1 if a code marks emergency/disaster funding
    recipient_parent_name TEXT,     -- from the award detail page (subsidiaries)
    extent_competed       TEXT,     -- detail page, e.g. "C" = not competed
    other_than_full_and_open TEXT,  -- detail page justification, e.g. "ONE", "URG"
    national_interest_action TEXT,  -- detail page, e.g. a named disaster response
    is_noncompetitive     INTEGER,  -- 1 if sole-source / no-bid
    is_detail_emergency   INTEGER,  -- 1 if urgency or national-interest action
    details_fetched_at    TEXT,     -- when we read the detail page (NULL = not yet)
    raw_json              TEXT NOT NULL,
    first_seen_at         TEXT NOT NULL,
    last_seen_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_awards_signed ON contract_awards (base_obligation_date);
CREATE INDEX IF NOT EXISTS idx_awards_agency ON contract_awards (awarding_agency);

-- Energy: EIA hourly electricity demand by grid operator --------------------------
CREATE TABLE IF NOT EXISTS eia_grid_hourly (
    period           TEXT NOT NULL,  -- hour in UTC, e.g. 2026-12-04T08
    respondent       TEXT NOT NULL,  -- grid operator code, e.g. ERCO (Texas)
    series_type      TEXT NOT NULL,  -- D = actual demand, DF = day-ahead demand forecast
    respondent_name  TEXT,
    type_name        TEXT,
    value            REAL,           -- megawatthours
    units            TEXT,
    first_seen_at    TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL,
    PRIMARY KEY (period, respondent, series_type)
);
CREATE INDEX IF NOT EXISTS idx_eia_period ON eia_grid_hourly (period);

-- Scores: one row per meter reading produced by a scoring agent --------------------
CREATE TABLE IF NOT EXISTS meter_scores (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    sector             TEXT NOT NULL,   -- cyber | transportation | energy | federal_response
    scored_at          TEXT NOT NULL,   -- UTC
    score              INTEGER NOT NULL,  -- 0 (normal) to 100 (severe)
    level              TEXT NOT NULL,   -- band computed from the score in code
    headline           TEXT NOT NULL,
    explanation        TEXT NOT NULL,
    confidence         TEXT NOT NULL,   -- low | medium | high
    drivers_json       TEXT NOT NULL,   -- what pushed the score, with evidence references
    data_gaps_json     TEXT NOT NULL,
    warnings_json      TEXT NOT NULL,   -- problems our own checks found in the answer
    evidence_json      TEXT NOT NULL,   -- the exact evidence the model saw
    evidence_hash      TEXT NOT NULL,   -- fingerprint, to skip re-scoring unchanged evidence
    model              TEXT NOT NULL,   -- model that produced the answer
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cost_usd           REAL,            -- estimate from published prices
    scored_by          TEXT NOT NULL DEFAULT 'primary',  -- primary | fallback
    fallback_model     TEXT,            -- model that took over after a refusal
    refusal_stop_reason TEXT,           -- why the primary model handed over ("refusal")
    refusal_category   TEXT,            -- policy category, e.g. "cyber" (may be empty)
    refusal_message    TEXT,            -- explanation, when the API provides one
    cache_read_tokens  INTEGER,         -- prompt tokens served from the cache
    cache_write_tokens INTEGER,         -- prompt tokens written to the cache
    change_text        TEXT             -- e.g. "down 14 from 32", written by code
);
CREATE INDEX IF NOT EXISTS idx_scores_sector ON meter_scores (sector, scored_at);
-- scored_by values: primary | fallback (a backup model answered) | decay (no model call)

-- Small pieces of state each job keeps between runs (e.g. a meter's bookmark) ----------
CREATE TABLE IF NOT EXISTS job_state (
    name        TEXT PRIMARY KEY,   -- e.g. "meter:cyber", "alerts"
    state_json  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- Provisional flags: drops seen in EIA's newest (often revised) hours ----------------
-- Shown on the dashboard as flagged, not scored, until confirmed.
CREATE TABLE IF NOT EXISTS provisional_flags (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    flag_key     TEXT NOT NULL UNIQUE,  -- e.g. "operator_drop:ERCO:2026-12-04T14"
    sector       TEXT NOT NULL,
    flag_type    TEXT NOT NULL,         -- national_drop | operator_drop | reported_zero
    period       TEXT NOT NULL,         -- the EIA hour, UTC
    respondent   TEXT,                  -- grid operator code (NULL for national)
    title        TEXT NOT NULL,
    details_json TEXT NOT NULL,
    detected_at  TEXT NOT NULL,
    status       TEXT NOT NULL,   -- flagged | confirmed | revised_away | persisted | recovered | expired
    confirmed_by TEXT,            -- confirmation source, e.g. an outage tracker
    resolved_at  TEXT,
    dashboard    INTEGER NOT NULL  -- 1 = show on the dashboard
);
CREATE INDEX IF NOT EXISTS idx_flags_status ON provisional_flags (status, detected_at);

-- Critical alerts: fixed rules, no AI ----------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_key    TEXT NOT NULL UNIQUE,  -- one alert per event, e.g. "ics_critical:ICSA-26-335-01"
    rule         TEXT NOT NULL,         -- ics_critical | national_ground_stop | kev_energy_water
    sector       TEXT NOT NULL,
    title        TEXT NOT NULL,
    details_json TEXT NOT NULL,
    detected_at  TEXT NOT NULL,
    status       TEXT NOT NULL,         -- new | baseline (already there on the first run)
    dashboard    INTEGER NOT NULL       -- 1 = show on the dashboard
);
CREATE INDEX IF NOT EXISTS idx_alerts_detected ON alerts (detected_at);

-- Memory (RAG): past items in plain words, for "has something like this happened?" -----
-- One row per remembered item. Its embedding (a list of numbers standing for what the
-- text means) lives in the memory_vec table, which the memory code creates itself
-- because it needs the sqlite-vec extension loaded. Same id in both tables.
CREATE TABLE IF NOT EXISTS memory_docs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,  -- = rowid in memory_vec
    doc_id       TEXT NOT NULL UNIQUE,  -- e.g. kev:CVE-2026-1234, faa:ATL:ground_stop:<start>
    kind         TEXT NOT NULL,         -- kev | ics | award | faa_episode | flag | alert | assessment
    sector       TEXT NOT NULL,
    occurred_at  TEXT,                  -- when it happened (date or UTC time)
    text         TEXT NOT NULL,         -- what gets embedded
    snippet      TEXT NOT NULL,         -- short readable version, for logs and later the prompt
    text_hash    TEXT NOT NULL,         -- re-embed only when the embedded text changes
    doc_hash     TEXT NOT NULL,         -- text, snippet and keys together
    model        TEXT,                  -- embedding model used (NULL = not embedded yet)
    indexed_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_kind ON memory_docs (kind, occurred_at);

-- Exact-match keys for each item: same CVE, vendor, actor, airport, recipient, operator.
CREATE TABLE IF NOT EXISTS memory_keys (
    doc_id     TEXT NOT NULL REFERENCES memory_docs (doc_id) ON DELETE CASCADE,
    key_type   TEXT NOT NULL,   -- cve | vendor | actor | airport | recipient | operator | ref | ...
    key_value  TEXT NOT NULL,
    PRIMARY KEY (doc_id, key_type, key_value)
);
CREATE INDEX IF NOT EXISTS idx_memory_keys_lookup ON memory_keys (key_type, key_value);

-- Shadow retrieval log: what memory found for each scoring run (not sent to the model).
CREATE TABLE IF NOT EXISTS memory_retrievals (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at             TEXT NOT NULL,
    sector             TEXT NOT NULL,
    items              INTEGER NOT NULL,  -- new items looked up
    matches            INTEGER NOT NULL,
    exact_matches      INTEGER NOT NULL,  -- same CVE, vendor, airport ...
    similar_matches    INTEGER NOT NULL,  -- similar text only
    prior_assessments  INTEGER NOT NULL,  -- matches that are past score explanations
    note               TEXT
);
CREATE INDEX IF NOT EXISTS idx_retrievals_sector ON memory_retrievals (sector, run_at);

CREATE TABLE IF NOT EXISTS retrieval_log (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    retrieval_id      INTEGER NOT NULL REFERENCES memory_retrievals (id) ON DELETE CASCADE,
    item_ref          TEXT NOT NULL,     -- the new item, e.g. kev:CVE-2026-1234
    rank              INTEGER NOT NULL,  -- 1 = best match for this item
    match_doc_id      TEXT NOT NULL,
    match_kind        TEXT NOT NULL,
    prior_assessment  INTEGER NOT NULL,  -- 1 = a past score explanation, not evidence
    reason            TEXT NOT NULL,     -- same_cve | same_vendor | ... | similar_text
    similarity        REAL,              -- 0-1, how close in meaning (cosine)
    occurred_at       TEXT,
    snippet           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retrieval_log_run ON retrieval_log (retrieval_id);

-- With/without-memory comparison runs (scheduler --compare-memory). Never live scores:
-- nothing here moves a meter or its bookmark. Costs count toward the daily budget.
CREATE TABLE IF NOT EXISTS memory_comparisons (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    batch              TEXT NOT NULL,     -- one comparison run, UTC start time
    sector             TEXT NOT NULL,
    variant            TEXT NOT NULL,     -- without | with
    run                INTEGER NOT NULL,  -- 1, 2, ...
    scored_at          TEXT NOT NULL,
    score              INTEGER NOT NULL,
    level              TEXT NOT NULL,
    confidence         TEXT NOT NULL,
    headline           TEXT NOT NULL,
    explanation        TEXT NOT NULL,
    drivers_json       TEXT NOT NULL,
    warnings_json      TEXT NOT NULL,
    memory_json        TEXT,              -- what memory was sent (with only)
    memory_refs_cited  INTEGER NOT NULL,
    model              TEXT NOT NULL,
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    cost_usd           REAL
);
CREATE INDEX IF NOT EXISTS idx_comparisons_batch ON memory_comparisons (batch);
"""


def utc_now() -> str:
    """The current time in UTC as an ISO string, e.g. 2026-12-03T17:50:29+00:00."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Columns added after a table was first created. CREATE TABLE IF NOT EXISTS never
# changes an existing table, so connect() adds any of these that are missing.
# Each entry: (table, column, definition). Only ever append to this list.
MIGRATIONS = [
    ("meter_scores", "scored_by", "TEXT NOT NULL DEFAULT 'primary'"),
    ("meter_scores", "fallback_model", "TEXT"),
    ("meter_scores", "refusal_stop_reason", "TEXT"),
    ("meter_scores", "refusal_category", "TEXT"),
    ("meter_scores", "refusal_message", "TEXT"),
    ("ics_advisories", "sectors", "TEXT"),
    ("contract_awards", "funding_sub_agency", "TEXT"),
    ("contract_awards", "def_codes", "TEXT"),
    ("contract_awards", "is_def_emergency", "INTEGER"),
    ("contract_awards", "recipient_parent_name", "TEXT"),
    ("contract_awards", "extent_competed", "TEXT"),
    ("contract_awards", "other_than_full_and_open", "TEXT"),
    ("contract_awards", "national_interest_action", "TEXT"),
    ("contract_awards", "is_noncompetitive", "INTEGER"),
    ("contract_awards", "is_detail_emergency", "INTEGER"),
    ("contract_awards", "details_fetched_at", "TEXT"),
    ("meter_scores", "cache_read_tokens", "INTEGER"),
    ("meter_scores", "cache_write_tokens", "INTEGER"),
    ("meter_scores", "change_text", "TEXT"),
    ("meter_scores", "memory_json", "TEXT"),  # memory sent with the call (NULL = none)
]


def migrate(conn: sqlite3.Connection) -> list[str]:
    """Add any missing columns to existing tables. Returns the columns it added."""
    added = []
    with conn:
        for table, column, definition in MIGRATIONS:
            existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if column not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
                added.append(f"{table}.{column}")
    return added


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Open the database, creating the file and tables if they don't exist yet."""
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)  # wait up to 30s if another process is writing
    conn.row_factory = sqlite3.Row  # lets you read columns by name: row["cve_id"]
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    migrate(conn)
    return conn


# --- Generic helpers --------------------------------------------------------------


def upsert_rows(
    conn: sqlite3.Connection,
    table: str,
    rows: Sequence[dict[str, Any]],
    key: Sequence[str],
    keep_on_update: Sequence[str] = ("first_seen_at",),
) -> int:
    """Insert rows, or update them if a row with the same key already exists.

    key:            the column(s) that identify a record (e.g. ["cve_id"])
    keep_on_update: columns that keep their original value on update
    Returns how many rows were new.

    Table and column names come from our own code, never from downloaded data,
    so building them into the SQL text is safe. The values themselves always go
    through "?" placeholders, which prevents SQL injection.
    """
    if not rows:
        return 0
    columns = list(rows[0].keys())
    update_cols = [c for c in columns if c not in key and c not in keep_on_update]
    sql = (
        f"INSERT INTO {table} ({', '.join(columns)}) "
        f"VALUES ({', '.join('?' for _ in columns)}) "
        f"ON CONFLICT ({', '.join(key)}) DO "
        + (
            "UPDATE SET " + ", ".join(f"{c} = excluded.{c}" for c in update_cols)
            if update_cols
            else "NOTHING"
        )
    )
    with conn:  # one transaction: either every row is saved, or none are
        before = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        conn.executemany(sql, [tuple(row[c] for c in columns) for row in rows])
        after = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    return after - before


def get_http_cache(conn: sqlite3.Connection, url: str) -> tuple[str | None, str | None]:
    row = conn.execute(
        "SELECT etag, last_modified FROM http_cache WHERE url = ?", (url,)
    ).fetchone()
    return (row["etag"], row["last_modified"]) if row else (None, None)


def save_http_cache(
    conn: sqlite3.Connection, url: str, etag: str | None, last_modified: str | None
) -> None:
    with conn:
        conn.execute(
            """
            INSERT INTO http_cache (url, etag, last_modified, updated_at) VALUES (?, ?, ?, ?)
            ON CONFLICT (url) DO UPDATE SET etag = excluded.etag,
                last_modified = excluded.last_modified, updated_at = excluded.updated_at
            """,
            (url, etag, last_modified, utc_now()),
        )


# --- Collector run log ------------------------------------------------------------


def start_run(conn: sqlite3.Connection, collector: str) -> int:
    with conn:
        cur = conn.execute(
            "INSERT INTO collector_runs (collector, started_at, status) VALUES (?, ?, 'running')",
            (collector, utc_now()),
        )
    return cur.lastrowid


def finish_run(
    conn: sqlite3.Connection,
    run_id: int,
    status: str,
    records: int | None = None,
    new_records: int | None = None,
    message: str | None = None,
) -> None:
    with conn:
        conn.execute(
            """
            UPDATE collector_runs
            SET finished_at = ?, status = ?, records = ?, new_records = ?, message = ?
            WHERE id = ?
            """,
            (utc_now(), status, records, new_records, message, run_id),
        )


def last_completed_run(conn: sqlite3.Connection, collector: str) -> sqlite3.Row | None:
    """The most recent run that finished without an error (errors are retried)."""
    return conn.execute(
        """
        SELECT * FROM collector_runs
        WHERE collector = ? AND status IN ('success', 'not_modified', 'skipped')
        ORDER BY started_at DESC, id DESC LIMIT 1
        """,
        (collector,),
    ).fetchone()


def last_run(conn: sqlite3.Connection, collector: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM collector_runs WHERE collector = ? ORDER BY started_at DESC, id DESC LIMIT 1",
        (collector,),
    ).fetchone()


# --- Source-specific savers ---------------------------------------------------------


def upsert_kev_entries(conn: sqlite3.Connection, entries: Iterable[KevEntry]) -> int:
    """Insert new KEV entries and update existing ones. Returns how many were new."""
    now = utc_now()
    rows = [
        {
            "cve_id": e.cve_id,
            "vendor_project": e.vendor_project,
            "product": e.product,
            "vulnerability_name": e.vulnerability_name,
            "date_added": e.date_added.isoformat() if e.date_added else None,
            "short_description": e.short_description,
            "required_action": e.required_action,
            "due_date": e.due_date.isoformat() if e.due_date else None,
            "known_ransomware_use": e.known_ransomware_use,
            "raw_json": json.dumps(e.raw, sort_keys=True),
            "first_seen_at": now,
            "last_seen_at": now,
        }
        for e in entries
    ]
    return upsert_rows(conn, "kev_vulnerabilities", rows, key=["cve_id"])


# --- Meter scores --------------------------------------------------------------------


def latest_score(conn: sqlite3.Connection, sector: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM meter_scores WHERE sector = ? ORDER BY scored_at DESC, id DESC LIMIT 1",
        (sector,),
    ).fetchone()


def spend_today_usd(conn: sqlite3.Connection) -> float:
    """Estimated model spend so far today (UTC day): live scores plus comparison runs."""
    today = datetime.now(timezone.utc).date().isoformat()
    row = conn.execute(
        "SELECT (SELECT COALESCE(SUM(cost_usd), 0) FROM meter_scores WHERE substr(scored_at, 1, 10) = ?)"
        " + (SELECT COALESCE(SUM(cost_usd), 0) FROM memory_comparisons WHERE substr(scored_at, 1, 10) = ?)",
        (today, today),
    ).fetchone()
    return float(row[0])


def save_score(conn: sqlite3.Connection, row: dict[str, Any]) -> int:
    columns = list(row)
    with conn:
        cur = conn.execute(
            f"INSERT INTO meter_scores ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' for _ in columns)})",
            [row[c] for c in columns],
        )
    return cur.lastrowid


def fallback_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """How many saved scores per sector were produced by a fallback model."""
    return {
        row["sector"]: row["n"]
        for row in conn.execute(
            "SELECT sector, COUNT(*) AS n FROM meter_scores WHERE scored_by = 'fallback' GROUP BY sector"
        )
    }


def cost_summary(conn: sqlite3.Connection, now: datetime | None = None) -> dict[str, dict[str, Any]]:
    """Per sector: model spend today and over 7 days, call counts and cache tokens.
    Decay entries are counted separately; they cost nothing."""
    now = now or datetime.now(timezone.utc)
    today = now.date().isoformat()
    week_ago = (now.date() - timedelta(days=6)).isoformat()  # today plus the 6 days before
    out: dict[str, dict[str, Any]] = {}
    for r in conn.execute(
        """
        SELECT sector, model,
               SUM(CASE WHEN substr(scored_at, 1, 10) = ? THEN cost_usd ELSE 0 END) AS today_usd,
               SUM(CASE WHEN substr(scored_at, 1, 10) = ? AND scored_by != 'decay' THEN 1 ELSE 0 END) AS today_calls,
               SUM(cost_usd) AS week_usd,
               SUM(scored_by != 'decay') AS week_calls,
               SUM(scored_by = 'decay') AS week_decays,
               SUM(COALESCE(cache_read_tokens, 0)) AS cache_read,
               SUM(COALESCE(cache_write_tokens, 0)) AS cache_write
        FROM meter_scores WHERE substr(scored_at, 1, 10) >= ?
        GROUP BY sector, model
        """,
        (today, today, week_ago),
    ):
        s = out.setdefault(r["sector"], {"today_usd": 0.0, "today_calls": 0, "week_usd": 0.0,
                                          "week_calls": 0, "week_decays": 0, "by_model": []})
        s["today_usd"] += r["today_usd"] or 0
        s["today_calls"] += r["today_calls"] or 0
        s["week_usd"] += r["week_usd"] or 0
        s["week_calls"] += r["week_calls"] or 0
        s["week_decays"] += r["week_decays"] or 0
        s["by_model"].append((r["model"], r["cache_read"], r["cache_write"]))
    return out


# --- Job state -------------------------------------------------------------------------


def get_state(conn: sqlite3.Connection, name: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT state_json FROM job_state WHERE name = ?", (name,)).fetchone()
    return json.loads(row[0]) if row else None


def save_state(conn: sqlite3.Connection, name: str, state: dict[str, Any]) -> None:
    with conn:
        conn.execute(
            "INSERT INTO job_state (name, state_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT (name) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at",
            (name, json.dumps(state, sort_keys=True), utc_now()),
        )


# --- Alerts ----------------------------------------------------------------------------


def save_alert(conn: sqlite3.Connection, alert: dict[str, Any]) -> bool:
    """Store an alert unless one with the same key exists. Returns True if it was new."""
    with conn:
        cur = conn.execute(
            "INSERT INTO alerts (alert_key, rule, sector, title, details_json, detected_at, status, dashboard) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (alert_key) DO NOTHING",
            (alert["alert_key"], alert["rule"], alert["sector"], alert["title"],
             json.dumps(alert.get("details", {}), sort_keys=True), utc_now(),
             alert["status"], alert["dashboard"]),
        )
    return cur.rowcount == 1


def dashboard_alerts(conn: sqlite3.Connection, limit: int = 50) -> list[sqlite3.Row]:
    """Alerts flagged for the dashboard, newest first."""
    return conn.execute(
        "SELECT * FROM alerts WHERE dashboard = 1 ORDER BY detected_at DESC, id DESC LIMIT ?", (limit,)
    ).fetchall()


# --- Provisional flags -----------------------------------------------------------------

FLAG_OUTCOMES = ("flagged", "confirmed", "revised_away", "persisted", "expired")


def flag_counts(conn: sqlite3.Connection, days: int = 7) -> dict[str, dict[str, int]]:
    """How often each type of provisional flag fired, and how each ended, over N days.
    Used to tune the thresholds."""
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    out: dict[str, dict[str, int]] = {}
    for r in conn.execute(
        "SELECT flag_type, status, COUNT(*) FROM provisional_flags WHERE detected_at >= ? GROUP BY 1, 2", (since,)
    ):
        counts = out.setdefault(r[0], dict.fromkeys(FLAG_OUTCOMES, 0))
        counts[r[1]] = counts.get(r[1], 0) + r[2]
    return out


def dashboard_flags(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Provisional flags to show on the dashboard: open ones ("flagged, not scored")
    and confirmed ones, newest first."""
    return conn.execute(
        "SELECT * FROM provisional_flags WHERE dashboard = 1 ORDER BY period DESC, id DESC"
    ).fetchall()

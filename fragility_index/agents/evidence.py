"""Evidence builders: turn raw collector tables into a compact summary per sector.

The scoring model only ever sees what these functions return, so this is where the
data quirks are handled and where cost is controlled (fixed caps on list sizes).
Every notable item carries a `ref` id; the model must cite refs, and the scorer
checks each cited ref really exists here.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from typing import Any

MAX_ITEMS = 20  # cap on any list of notable items
TEXT_LIMIT = 280  # cap on any free-text field, in characters

# Collectors each sector depends on, for the freshness report.
SECTOR_SOURCES = {
    "cyber": ["cisa_kev", "cisa_ics"],
    "transportation": ["faa_status"],
    "energy": ["eia_grid"],
    "federal_response": ["usaspending"],
}


def _clip(text: str | None, limit: int = TEXT_LIMIT) -> str | None:
    if text is None:
        return None
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _freshness(conn: sqlite3.Connection, sector: str) -> dict[str, Any]:
    """When each source last ran successfully, so the model can spot stale data."""
    out = {}
    for name in SECTOR_SOURCES[sector]:
        row = conn.execute(
            "SELECT MAX(started_at) FROM collector_runs "
            "WHERE collector = ? AND status IN ('success', 'not_modified')",
            (name,),
        ).fetchone()
        out[name] = row[0]
    return out


# --- Cyber -------------------------------------------------------------------------


def cyber_evidence(conn: sqlite3.Connection, today: date) -> dict[str, Any]:
    d7, d30, d90 = (today - timedelta(days=n) for n in (7, 30, 90))

    def kev_count(since: date, until: date | None = None, ransomware: bool = False) -> int:
        sql = "SELECT COUNT(*) FROM kev_vulnerabilities WHERE date_added >= ?"
        args: list[Any] = [since.isoformat()]
        if until:
            sql += " AND date_added < ?"
            args.append(until.isoformat())
        if ransomware:
            sql += " AND known_ransomware_use = 'Known'"
        return conn.execute(sql, args).fetchone()[0]

    # Baseline: the average week over the 12 weeks before the current one.
    baseline_weekly = round(kev_count(d90, d7) / 11.9, 1)

    recent_kev = [
        {
            "ref": f"kev:{r['cve_id']}",
            "vendor": r["vendor_project"],
            "product": r["product"],
            "name": _clip(r["vulnerability_name"], 140),
            "date_added": r["date_added"],
            "ransomware_use": r["known_ransomware_use"],
        }
        for r in conn.execute(
            "SELECT * FROM kev_vulnerabilities WHERE date_added >= ? "
            "ORDER BY date_added DESC, cve_id LIMIT ?",
            (d30.isoformat(), MAX_ITEMS),
        )
    ]

    kev_ids = {r[0] for r in conn.execute("SELECT cve_id FROM kev_vulnerabilities")}
    recent_ics = []
    for r in conn.execute(
        "SELECT * FROM ics_advisories WHERE published_at >= ? "
        "ORDER BY max_cvss DESC NULLS LAST, published_at DESC LIMIT ?",
        (d30.isoformat(), MAX_ITEMS),
    ):
        cves = json.loads(r["cve_ids"] or "[]")
        recent_ics.append({
            "ref": f"ics:{r['advisory_id']}",
            "title": r["title"],
            "published": (r["published_at"] or "")[:10] or None,
            "max_cvss": r["max_cvss"],
            "summary": _clip(r["summary"]),
            "cve_count": len(cves),
            # A flaw in industrial equipment that is ALSO being actively exploited
            "cves_also_actively_exploited": sorted(set(cves) & kev_ids),
        })

    def ics_count(since: date, min_cvss: float | None = None) -> int:
        sql = "SELECT COUNT(*) FROM ics_advisories WHERE published_at >= ?"
        args: list[Any] = [since.isoformat()]
        if min_cvss is not None:
            sql += " AND max_cvss >= ?"
            args.append(min_cvss)
        return conn.execute(sql, args).fetchone()[0]

    return {
        "known_exploited_vulnerabilities": {
            "added_last_7_days": kev_count(d7),
            "added_last_30_days": kev_count(d30),
            "baseline_added_per_week": baseline_weekly,
            "ransomware_linked_added_last_30_days": kev_count(d30, ransomware=True),
            "recent": recent_kev,
        },
        "industrial_control_system_advisories": {
            "published_last_7_days": ics_count(d7),
            "published_last_30_days": ics_count(d30),
            "critical_cvss_9_plus_last_30_days": ics_count(d30, 9.0),
            "most_severe_recent": recent_ics,
            "note": "Our ICS history only covers the ~30 advisories in CISA's current feed.",
        },
    }


# --- Transportation ------------------------------------------------------------------


def _closure_kind(reason: str | None) -> str:
    """'CLSD TO <some traffic>' closes an airport only to certain aircraft."""
    return "restricted" if reason and "CLSD TO" in reason.upper() else "full"


def transportation_evidence(conn: sqlite3.Connection, today: date) -> dict[str, Any]:
    latest = conn.execute("SELECT * FROM faa_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    if latest is None:
        return {"latest_snapshot": None, "note": "No FAA snapshots collected yet."}

    events = []
    for e in conn.execute(
        "SELECT * FROM faa_events WHERE snapshot_id = ? ORDER BY event_type, airport",
        (latest["id"],),
    ):
        item = {
            "ref": f"faa:{e['id']}",
            "type": e["event_type"],
            "airport": e["airport"],
            "reason": _clip(e["reason"], 160),
        }
        for key in ("direction", "avg_delay_minutes", "max_delay_minutes", "trend"):
            if e[key] is not None:
                item[key] = e[key]
        if e["event_type"] == "Airport Closures":
            item["closure_kind"] = _closure_kind(e["reason"])
        events.append(item)

    # Disruptions first; long-standing restricted closures are mostly routine.
    events.sort(key=lambda x: (x.get("closure_kind") == "restricted", -(x.get("max_delay_minutes") or 0)))

    # Hour-by-hour history for the last 24 hours (worst snapshot in each hour).
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    hourly = [
        dict(r)
        for r in conn.execute(
            """
            SELECT substr(s.fetched_at, 1, 13) AS hour_utc,
                   COALESCE(MAX(stops), 0) AS ground_stops,
                   COALESCE(MAX(gdps), 0) AS ground_delay_programs,
                   COALESCE(MAX(delays), 0) AS general_delays,
                   MAX(worst) AS max_delay_minutes
            -- LEFT JOIN keeps "all clear" snapshots (no events) as zeros
            FROM faa_snapshots s LEFT JOIN (
                SELECT snapshot_id,
                       SUM(event_type LIKE 'Ground Stop%') AS stops,
                       SUM(event_type = 'Ground Delay Programs') AS gdps,
                       SUM(event_type LIKE 'General%') AS delays,
                       MAX(max_delay_minutes) AS worst
                FROM faa_events GROUP BY snapshot_id
            ) c ON c.snapshot_id = s.id
            WHERE s.fetched_at >= ?
            GROUP BY hour_utc ORDER BY hour_utc
            """,
            (since,),
        )
    ]
    history_hours = conn.execute(
        "SELECT (julianday(MAX(fetched_at)) - julianday(MIN(fetched_at))) * 24 FROM faa_snapshots"
    ).fetchone()[0] or 0

    return {
        "latest_snapshot": {
            "faa_update_time": latest["faa_update_time"],
            "event_count": latest["event_count"],
            "events": events[:MAX_ITEMS],
        },
        "last_24_hours_by_hour": hourly,
        "history_available_hours": round(history_hours, 1),
    }


# --- Energy ----------------------------------------------------------------------------


def energy_evidence(conn: sqlite3.Connection, today: date) -> dict[str, Any]:
    periods = [
        r[0]
        for r in conn.execute(
            "SELECT DISTINCT period FROM eia_grid_hourly WHERE series_type = 'D' "
            "ORDER BY period DESC LIMIT 8"
        )
    ]
    if len(periods) < 3:
        return {"note": "Not enough EIA data collected yet."}

    # The newest two hours are often incomplete, so judge the 6 hours before them.
    window = periods[2:8]
    placeholders = ", ".join("?" for _ in window)
    rows = conn.execute(
        f"""
        SELECT d.period, d.respondent, d.respondent_name, d.value AS actual, f.value AS forecast
        FROM eia_grid_hourly d
        JOIN eia_grid_hourly f ON f.period = d.period AND f.respondent = d.respondent
                              AND f.series_type = 'DF'
        WHERE d.series_type = 'D' AND d.period IN ({placeholders})
        """,
        window,
    ).fetchall()

    complete = [r for r in rows if r["actual"] is not None and r["forecast"]]
    deviations = sorted(
        (
            {
                "ref": f"eia:{r['respondent']}:{r['period']}",
                "operator": _clip(r["respondent_name"], 80),
                "hour_utc": r["period"],
                "actual_mwh": round(r["actual"]),
                "forecast_mwh": round(r["forecast"]),
                "pct_vs_forecast": round(100 * (r["actual"] - r["forecast"]) / r["forecast"], 1),
            }
            for r in complete
        ),
        key=lambda x: -abs(x["pct_vs_forecast"]),
    )
    total_actual = sum(r["actual"] for r in complete)
    total_forecast = sum(r["forecast"] for r in complete)
    operators = {r["respondent"] for r in rows}
    reporting = {r["respondent"] for r in complete}

    return {
        "hours_judged_utc": [window[-1], window[0]],
        "excluded_newest_hours": periods[:2],
        "national_pct_vs_forecast": (
            round(100 * (total_actual - total_forecast) / total_forecast, 1) if total_forecast else None
        ),
        "operators_total": len(operators),
        "operators_with_complete_data": len(reporting),
        "operator_hours_off_forecast_by_15pct_or_more": sum(
            1 for d in deviations if abs(d["pct_vs_forecast"]) >= 15
        ),
        "largest_deviations": deviations[:MAX_ITEMS],
        "caution": "Large single-operator deviations are often reporting problems, not real "
                   "demand changes. Broad, same-direction deviations are more meaningful.",
    }


# --- Federal response --------------------------------------------------------------------


def federal_response_evidence(conn: sqlite3.Connection, today: date) -> dict[str, Any]:
    since = (today - timedelta(days=7)).isoformat()
    by_agency = [
        dict(r)
        for r in conn.execute(
            """
            SELECT awarding_agency AS agency, awarding_sub_agency AS sub_agency,
                   COUNT(*) AS new_awards, ROUND(COALESCE(SUM(award_amount), 0)) AS total_value_usd
            FROM contract_awards WHERE base_obligation_date >= ?
            GROUP BY 1, 2 ORDER BY total_value_usd DESC LIMIT ?
            """,
            (since, MAX_ITEMS),
        )
    ]
    largest = [
        {
            "ref": f"award:{r['award_key']}",
            "sub_agency": r["awarding_sub_agency"],
            "recipient": r["recipient_name"],
            "value_usd": round(r["award_amount"]) if r["award_amount"] is not None else None,
            "signed": r["base_obligation_date"],
            "industry": _clip(r["naics_description"], 80),
            "description": _clip(r["description"], 200),
        }
        for r in conn.execute(
            "SELECT * FROM contract_awards WHERE base_obligation_date >= ? "
            "ORDER BY award_amount DESC NULLS LAST LIMIT ?",
            (since, MAX_ITEMS),
        )
    ]
    history_days = conn.execute(
        "SELECT julianday('now') - julianday(MIN(first_seen_at)) FROM contract_awards"
    ).fetchone()[0] or 0
    return {
        "newly_signed_last_7_days": {
            "count": sum(a["new_awards"] for a in by_agency),
            "by_agency": by_agency,
            "largest": largest,
        },
        "history_available_days": round(history_days, 1),
        "note": "Values are lifetime contract values. Agencies covered: DHS, Energy, "
                "Transportation. Not every DHS award relates to critical infrastructure.",
    }


# --- Shared ------------------------------------------------------------------------------

BUILDERS: dict[str, Callable[[sqlite3.Connection, date], dict[str, Any]]] = {
    "cyber": cyber_evidence,
    "transportation": transportation_evidence,
    "energy": energy_evidence,
    "federal_response": federal_response_evidence,
}


def build_evidence(conn: sqlite3.Connection, sector: str, today: date | None = None) -> dict[str, Any]:
    today = today or datetime.now(timezone.utc).date()
    return {
        "sector": sector,
        "as_of_date": today.isoformat(),
        "source_last_updated_utc": _freshness(conn, sector),
        "data": BUILDERS[sector](conn, today),
    }


def evidence_hash(evidence: dict[str, Any]) -> str:
    """Fingerprint of the evidence. Ignores freshness timestamps, which change every
    collector run even when the data itself doesn't."""
    stable = {k: v for k, v in evidence.items() if k != "source_last_updated_utc"}
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()


def collect_refs(evidence: Any) -> set[str]:
    """Every `ref` id anywhere in the evidence."""
    refs: set[str] = set()
    if isinstance(evidence, dict):
        if isinstance(evidence.get("ref"), str):
            refs.add(evidence["ref"])
        for value in evidence.values():
            refs |= collect_refs(value)
    elif isinstance(evidence, list):
        for value in evidence:
            refs |= collect_refs(value)
    return refs

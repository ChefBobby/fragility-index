"""Evidence: what each meter looks like right now, and what changed since its last score.

All plain code, no AI. For each sector a *snapshot* lists the current items, each
under a stable key, plus a two-line summary of recent activity and whether a
condition is still ongoing. Comparing the snapshot's keys with the meter's
*bookmark* (the keys it saw at its last score) tells us whether anything new
arrived, and only those new items go to the model.

Two kinds of sector:
- "stream" (cyber, federal response): items arrive and pile up. New keys count;
  keys that age out of the window don't.
- "state" (transportation, energy): items describe the current condition. A key
  appearing OR disappearing counts, e.g. a ground stop starting or ending.

Every item carries a `ref` id; the model must cite refs, and the scorer checks
each cited ref really exists in what it was sent.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any

from fragility_index.agents.provisional import (
    confirmed_national_pct,
    confirmed_operator_pcts,
    hour_figures,
    national_pct,
    split_periods,
)
from fragility_index.config import get_float_setting, get_setting
from fragility_index.filters import (
    contract_min_usd,
    contract_passes,
    exception_reasons,
    ics_sectors,
    nobid_min_usd,
)

MAX_ITEMS = 20  # cap on any list sent to the model
TEXT_LIMIT = 200  # cap on any free-text field, in characters
MAX_CVES = 15  # cap on CVE numbers listed per advisory
WINDOW_DAYS = 30  # stream items stay in the bookmark this long
FIRST_RUN_DAYS = 7  # a meter's first score treats this many days as "new"

# Collectors each sector depends on: for the freshness report and the stale check.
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


def _number_list(name: str, default: str) -> list[float]:
    return sorted(float(x) for x in get_setting(name, default).split(",") if x.strip())


def _band(value: float, edges: list[float]) -> int:
    """Which band a value falls in: 0 below the first edge, 1 after it, and so on."""
    return sum(value >= edge for edge in edges)


@dataclass
class Snapshot:
    sector: str
    kind: str  # "stream" or "state"
    items: dict[str, dict[str, Any]]  # stable key -> compact item for the model
    summary: list[str]  # two plain-language lines of recent activity
    ongoing: bool  # a condition is still active, so the meter must not decay
    item_dates: dict[str, str] = field(default_factory=dict)  # stream key -> ISO date
    # Sent to the model with every call but never counted as a change (e.g. provisional hours).
    context: dict[str, Any] = field(default_factory=dict)
    # Order for new items when more than MAX_ITEMS arrive at once (default: as listed).
    rank: Callable[[dict[str, Any]], Any] | None = None


@dataclass
class Changes:
    added: list[str]
    removed: list[str]
    first: bool  # the meter has never been scored

    @property
    def any(self) -> bool:
        return self.first or bool(self.added or self.removed)


def diff(snapshot: Snapshot, bookmark: set[str] | None, today: date) -> Changes:
    """What changed between the meter's bookmark and this snapshot."""
    if bookmark is None:
        if snapshot.kind == "stream":
            since = (today - timedelta(days=FIRST_RUN_DAYS)).isoformat()
            added = [k for k in snapshot.items if snapshot.item_dates.get(k, "") >= since]
        else:
            added = list(snapshot.items)
        return Changes(added=added, removed=[], first=True)
    added = [k for k in snapshot.items if k not in bookmark]
    removed = sorted(bookmark - set(snapshot.items)) if snapshot.kind == "state" else []
    return Changes(added=added, removed=removed, first=False)


# --- Cyber ---------------------------------------------------------------------------


def cyber_snapshot(conn: sqlite3.Connection, today: date) -> Snapshot:
    d7, d30, d90 = ((today - timedelta(days=n)).isoformat() for n in (7, 30, 90))
    items: dict[str, dict[str, Any]] = {}
    dates: dict[str, str] = {}

    for r in conn.execute(
        "SELECT * FROM kev_vulnerabilities WHERE date_added >= ? ORDER BY date_added DESC", (d30,)
    ):
        key = f"kev:{r['cve_id']}"
        items[key] = {
            "ref": key,
            "vendor": r["vendor_project"],
            "product": r["product"],
            "name": _clip(r["vulnerability_name"], 140),
            "date_added": r["date_added"],
            "ransomware_use": r["known_ransomware_use"],
        }
        dates[key] = r["date_added"] or ""

    kev_ids = {row[0] for row in conn.execute("SELECT cve_id FROM kev_vulnerabilities")}
    exploited_ics = exploited_ics_7 = 0
    for r in conn.execute(
        "SELECT * FROM ics_advisories WHERE published_at >= ? ORDER BY published_at DESC", (d30,)
    ):
        cves = json.loads(r["cve_ids"] or "[]")
        exploited = bool(set(cves) & kev_ids)
        exploited_ics += exploited
        exploited_ics_7 += exploited and (r["published_at"] or "")[:10] >= d7
        key = f"ics:{r['advisory_id']}"
        # Advisories go to the model as title, sectors, severity and CVE numbers only.
        items[key] = {
            "ref": key,
            "title": r["title"],
            "sectors": ics_sectors(dict(r)),
            "severity_cvss": r["max_cvss"],
            "cves": cves[:MAX_CVES] + ([f"(+{len(cves) - MAX_CVES} more)"] if len(cves) > MAX_CVES else []),
        }
        dates[key] = (r["published_at"] or "")[:10]

    def count(sql: str, *args: Any) -> int:
        return conn.execute(sql, args).fetchone()[0]

    kev_7 = count("SELECT COUNT(*) FROM kev_vulnerabilities WHERE date_added >= ?", d7)
    ransomware_7 = count(
        "SELECT COUNT(*) FROM kev_vulnerabilities WHERE date_added >= ? AND known_ransomware_use = 'Known'", d7
    )
    baseline = count(
        "SELECT COUNT(*) FROM kev_vulnerabilities WHERE date_added >= ? AND date_added < ?", d90, d7
    ) / 11.9
    ics_30 = count("SELECT COUNT(*) FROM ics_advisories WHERE published_at >= ?", d30)
    critical_30 = count("SELECT COUNT(*) FROM ics_advisories WHERE published_at >= ? AND max_cvss >= 9", d30)
    summary = [
        f"Last 7 days: {kev_7} actively exploited vulnerabilities added (normal week ≈ {baseline:.0f}), "
        f"{ransomware_7} linked to ransomware.",
        f"Last 30 days: {ics_30} industrial control system advisories, {critical_30} at severity 9.0+, "
        f"{exploited_ics} with flaws also being actively exploited.",
    ]
    def severity_rank(item: dict[str, Any]) -> tuple[int, float, int]:
        """Most severe first, when more than MAX_ITEMS arrive at once. KEV entries have
        no CVSS score, but every one is already being exploited, so they rank above
        unexploited advisories of similar severity:
          0  industrial advisory with a flaw that is actively exploited
          1  exploited vulnerability linked to ransomware
          2  industrial advisory, CVSS 9.0+
          3  any other exploited vulnerability
          4  industrial advisory, CVSS 7.0-8.9
          5  the rest
        Ties: higher CVSS, then newest."""
        cvss = item.get("severity_cvss") or 0.0
        try:
            day = date.fromisoformat(dates.get(item["ref"], "")).toordinal()
        except ValueError:
            day = 0
        if item["ref"].startswith("ics:"):
            if set(item["cves"]) & kev_ids:
                tier = 0
            else:
                tier = 2 if cvss >= 9 else 4 if cvss >= 7 else 5
        else:
            tier = 1 if item.get("ransomware_use") == "Known" else 3
        return (tier, -cvss, -day)  # minus: higher CVSS and newer sort first

    # A newly published industrial-equipment flaw under active attack is an ongoing
    # condition. Only the last 7 days count: one shared flaw often appears in many
    # advisories, which would otherwise block decay for a month.
    return Snapshot("cyber", "stream", items, summary, ongoing=exploited_ics_7 > 0, item_dates=dates,
                    rank=severity_rank)


# --- Transportation ------------------------------------------------------------------


def _closure_kind(reason: str | None) -> str:
    """'CLSD TO <some traffic>' closes an airport only to certain aircraft."""
    return "restricted" if reason and "CLSD TO" in reason.upper() else "full"


def delay_bands() -> list[float]:
    return _number_list("FAA_DELAY_BANDS_MIN", "30,60,120")


def _delay_label(minutes: int | None, edges: list[float]) -> str:
    if minutes is None:
        return "active"
    band = _band(minutes, edges)
    if band == 0:
        return f"under {edges[0]:g} min"
    upper = f"-{edges[band] - 1:g}" if band < len(edges) else "+"
    return f"{edges[band - 1]:g}{upper} min"


def transportation_snapshot(conn: sqlite3.Connection, today: date) -> Snapshot:
    latest = conn.execute("SELECT * FROM faa_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    edges = delay_bands()
    items: dict[str, dict[str, Any]] = {}
    ongoing = False
    if latest is not None:
        for e in conn.execute("SELECT * FROM faa_events WHERE snapshot_id = ?", (latest["id"],)):
            is_closure = e["event_type"] == "Airport Closures"
            if is_closure and _closure_kind(e["reason"]) == "restricted":
                continue  # routine: bars only certain aircraft
            delay = e["max_delay_minutes"] or e["avg_delay_minutes"]
            label = _delay_label(delay, edges)
            # The key changes only when an airport appears, disappears or crosses a band.
            key = f"{e['event_type']}|{e['airport']}|{label}"
            item = {"ref": f"faa:{e['id']}", "type": e["event_type"], "airport": e["airport"],
                    "delay_band": label, "reason": _clip(e["reason"], 120)}
            for column in ("avg_delay_minutes", "max_delay_minutes", "trend"):
                if e[column] is not None:
                    item[column] = e[column]
            items[key] = item
            routine_delay = delay is not None and _band(delay, edges) == 0 and not is_closure
            ongoing = ongoing or not routine_delay

    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    day = conn.execute(
        """
        SELECT COUNT(DISTINCT CASE WHEN e.event_type LIKE 'Ground Stop%' THEN e.airport END),
               COUNT(DISTINCT CASE WHEN e.event_type = 'Ground Delay Programs' THEN e.airport END),
               MAX(e.max_delay_minutes)
        FROM faa_snapshots s JOIN faa_events e ON e.snapshot_id = s.id WHERE s.fetched_at >= ?
        """,
        (since,),
    ).fetchone()
    summary = [
        f"Last 24 hours: ground stops at {day[0]} airports, ground delay programs at {day[1]}, "
        f"longest delay {day[2] or 0} min.",
        f"Right now: {len(items)} active disruptions (restricted closures ignored)"
        + ("." if latest is not None else "; no FAA snapshot collected yet."),
    ]
    return Snapshot("transportation", "state", items, summary, ongoing=ongoing)


# --- Energy --------------------------------------------------------------------------


def national_band_pct() -> float:
    return get_float_setting("ENERGY_NATIONAL_BAND_PCT", 2.5)


def operator_bands() -> list[float]:
    """Bands for how many operators are 15%+ off forecast. 6-11 is the normal
    background of reporting quirks (measured Dec 2026), so bands start above it."""
    return _number_list("ENERGY_OPERATOR_BANDS", "12,16,20")


def energy_snapshot(conn: sqlite3.Connection, today: date) -> Snapshot:
    provisional, window = split_periods(conn)
    if len(window) < 1:
        return Snapshot("energy", "state", {}, ["Not enough EIA data collected yet.", ""], ongoing=False)

    # The meter is judged on confirmed hours. EIA's newest hours are provisional:
    # shown and flagged (agents/provisional.py), but they can't move the meter alone.
    by_operator = confirmed_operator_pcts(conn, window)
    names = dict(conn.execute(
        "SELECT respondent, MAX(respondent_name) FROM eia_grid_hourly GROUP BY respondent").fetchall())
    national = confirmed_national_pct(conn, window) or 0.0
    off = sorted(
        ({"ref": f"eia:{code}:{window[-1]}/{window[0]}", "operator": _clip(names.get(code), 80),
          "pct_vs_forecast": value} for code, value in by_operator.items()),
        key=lambda x: -abs(x["pct_vs_forecast"]),
    )
    off = [o for o in off if abs(o["pct_vs_forecast"]) >= 15]

    step = national_band_pct()
    nat_band = int(national // step) if national >= 0 else -int(-national // step)
    op_band = _band(len(off), operator_bands())
    hours = f"{window[-1]} to {window[0]} UTC"
    items: dict[str, dict[str, Any]] = {
        f"national_band:{nat_band}": {
            "ref": f"eia:national:{window[-1]}/{window[0]}",
            "hours_judged": hours,
            "national_pct_vs_forecast": national,
            "band": f"{nat_band * step:+g}% to {(nat_band + (1 if nat_band >= 0 else -1)) * step:+g}%"
            if nat_band else f"within ±{step:g}%",
        },
        f"operators_off_band:{op_band}": {
            "ref": f"eia:operators:{window[-1]}/{window[0]}",
            "hours_judged": hours,
            "operators_15pct_off_forecast": len(off),
            "operators_reporting": len(by_operator),
            "largest": off[:10],
        },
    }

    # A provisional drop that an independent source confirmed counts right away.
    oldest = window[-1]
    for f in conn.execute(
        "SELECT * FROM provisional_flags WHERE sector = 'energy' AND status = 'confirmed' AND period >= ?",
        (oldest,),
    ):
        items[f"confirmed_drop:{f['flag_key']}"] = {
            "ref": f"flag:{f['flag_key']}",
            "status": f"CONFIRMED by {f['confirmed_by']} (counts fully)",
            "title": f["title"],
            **json.loads(f["details_json"]),
        }

    open_flags = conn.execute(
        "SELECT * FROM provisional_flags WHERE sector = 'energy' AND status = 'flagged' ORDER BY period DESC"
    ).fetchall()
    provisional_rows = []
    for period in provisional:
        figures = hour_figures(conn, period)
        provisional_rows.append({
            "ref": f"eia:provisional:{period}",
            "hour_utc": period,
            "national_pct_vs_forecast": national_pct(figures),
            "operators_reporting": sum(1 for f in figures.values() if f["actual"]),
        })
    context = {
        "provisional_hours": {
            "status": "PROVISIONAL: EIA's newest hours, often revised. Context only: they must not "
                      "move the score unless a drop is confirmed.",
            "hours": provisional_rows,
            "open_flags": [{"ref": f"flag:{f['flag_key']}", "type": f["flag_type"], "title": f["title"]}
                           for f in open_flags[:MAX_ITEMS]],
        }
    }

    lows_highs = conn.execute(
        """
        SELECT d.period, 100.0 * (SUM(d.value) - SUM(f.value)) / SUM(f.value)
        FROM eia_grid_hourly d JOIN eia_grid_hourly f
          ON f.period = d.period AND f.respondent = d.respondent AND f.series_type = 'DF'
        WHERE d.series_type = 'D' AND d.value > 0 AND f.value > 0 AND d.period <= ?
        GROUP BY d.period ORDER BY d.period DESC LIMIT 24
        """,
        (window[0],),
    ).fetchall()
    pcts = [row[1] for row in lows_highs if row[1] is not None]
    day_range = f" 24-hour range {min(pcts):+.1f}% to {max(pcts):+.1f}%." if pcts else ""
    newest = provisional_rows[0] if provisional_rows else None
    summary = [
        f"Confirmed hours ({hours}): national demand {national:+.1f}% vs forecast; "
        f"{len(off)} of {len(by_operator)} operators 15%+ off forecast.{day_range}",
        (f"Provisional newest hour ({newest['hour_utc']} UTC, may be revised): national "
         f"{newest['national_pct_vs_forecast']:+.1f}%; " if newest and newest["national_pct_vs_forecast"] is not None
         else "Provisional hours: none yet; ")
        + f"{len(open_flags)} provisional drop flags open (flagged, not scored).",
    ]
    # An open flag pauses decay until it is confirmed, revised away or settled.
    ongoing = abs(national) >= step or len(off) >= operator_bands()[0] or bool(open_flags)
    return Snapshot("energy", "state", items, summary, ongoing=ongoing, context=context)


# --- Federal response ----------------------------------------------------------------


def federal_response_snapshot(conn: sqlite3.Connection, today: date) -> Snapshot:
    d7, d30 = ((today - timedelta(days=n)).isoformat() for n in (7, 30))
    items: dict[str, dict[str, Any]] = {}
    dates: dict[str, str] = {}
    emergency_7 = noncompetitive_7 = watched_7 = value_7 = count_7 = 0
    for r in conn.execute(
        "SELECT * FROM contract_awards WHERE base_obligation_date >= ? ORDER BY award_amount DESC", (d30,)
    ):
        row = dict(r)
        if not contract_passes(row):
            continue
        reasons = exception_reasons(row)
        key = f"award:{row['award_key']}"
        items[key] = {
            "ref": key,
            "agency": row["awarding_agency"],
            "sub_agency": row["awarding_sub_agency"],
            "funded_by": row["funding_sub_agency"],
            "recipient": row["recipient_name"],
            "value_usd": round(row["award_amount"]) if row["award_amount"] is not None else None,
            "signed": row["base_obligation_date"],
            "industry": _clip(row["naics_description"], 80),
            "description": _clip(row["description"]),
            "flags": reasons,
        }
        dates[key] = row["base_obligation_date"] or ""
        if dates[key] >= d7:
            count_7 += 1
            value_7 += row["award_amount"] or 0
            emergency_7 += "emergency" in reasons
            noncompetitive_7 += "sole-source/no-bid" in reasons
            watched_7 += "watched recipient" in reasons

    summary = [
        f"Last 7 days: {count_7} contracts passed the filters (${value_7 / 1e6:,.1f}M lifetime value): "
        f"{emergency_7} emergency, {noncompetitive_7} sole-source/no-bid, {watched_7} to watched recipients.",
        f"Last 30 days: {len(items)} contracts passed (filters: ${contract_min_usd() / 1e6:g}M+, emergency or "
        f"watched recipient at any value, no-bid ${nobid_min_usd() / 1e3:g}K+; DHS limited to CISA, FEMA, "
        "Coast Guard and TSA).",
    ]
    return Snapshot("federal_response", "stream", items, summary, ongoing=emergency_7 > 0, item_dates=dates,
                    rank=_federal_rank)


def _federal_rank(item: dict[str, Any]) -> tuple[int, int]:
    """Flagged awards (emergency, no-bid, watched recipient) first, then newest."""
    try:
        day = date.fromisoformat(item.get("signed") or "").toordinal()
    except ValueError:
        day = 0
    return (0 if item.get("flags") else 1, -day)  # minus: newest sorts first


# --- Shared --------------------------------------------------------------------------

SNAPSHOTS: dict[str, Callable[[sqlite3.Connection, date], Snapshot]] = {
    "cyber": cyber_snapshot,
    "transportation": transportation_snapshot,
    "energy": energy_snapshot,
    "federal_response": federal_response_snapshot,
}
SECTORS = list(SNAPSHOTS)


def build_snapshot(conn: sqlite3.Connection, sector: str, today: date | None = None) -> Snapshot:
    return SNAPSHOTS[sector](conn, today or datetime.now(timezone.utc).date())


def freshness(conn: sqlite3.Connection, sector: str) -> dict[str, str | None]:
    """When each source last ran successfully."""
    return {
        name: conn.execute(
            "SELECT MAX(started_at) FROM collector_runs WHERE collector = ? "
            "AND status IN ('success', 'not_modified')",
            (name,),
        ).fetchone()[0]
        for name in SECTOR_SOURCES[sector]
    }


def build_evidence(
    conn: sqlite3.Connection, snapshot: Snapshot, changes: Changes, today: date | None = None
) -> dict[str, Any]:
    """The message body for the model: only what's new, plus the two-line summary."""
    today = today or datetime.now(timezone.utc).date()
    new_items = [snapshot.items[k] for k in changes.added]
    if snapshot.rank:
        new_items.sort(key=snapshot.rank)
    evidence: dict[str, Any] = {
        "sector": snapshot.sector,
        "as_of_date": today.isoformat(),
        "first_assessment": changes.first,
        "recent_activity": activity_lines(snapshot),
        "new_since_last_score": new_items[:MAX_ITEMS],
        "new_since_last_score_total": len(new_items),
        "source_last_updated_utc": freshness(conn, snapshot.sector),
    }
    if snapshot.kind == "state":
        evidence["ended_since_last_score"] = [_describe_key(k) for k in changes.removed][:MAX_ITEMS]
    evidence.update(snapshot.context)
    return evidence


def activity_lines(snapshot: Snapshot) -> list[dict[str, str]]:
    """The two-line summary, each line with a ref so the model can cite it."""
    return [{"ref": f"activity:{snapshot.sector}:{n}", "text": line}
            for n, line in enumerate(snapshot.summary, start=1) if line]


def _slug(text: str) -> str:
    return re.sub(r"\s+", "_", text.strip()).lower()


def ended_ref(key: str) -> str:
    """A citable ref for an item that has ended, built from its bookmark key."""
    parts = key.split("|")
    if len(parts) == 3:  # FAA: type|airport|delay band
        kind, airport, band = parts
        return f"ended:faa:{airport.upper()}:{_slug(kind)}:{_slug(band)}"
    return f"ended:{_slug(key)}"


def _describe_key(key: str) -> dict[str, str]:
    """Turn an ended item's key back into something readable (its event row is gone)."""
    parts = key.split("|")
    if len(parts) == 3:
        return {"ref": ended_ref(key), "type": parts[0], "airport": parts[1], "delay_band": parts[2]}
    return {"ref": ended_ref(key), "was": key}


def evidence_hash(evidence: dict[str, Any]) -> str:
    """Fingerprint of the evidence, stored with each score. Ignores freshness timestamps."""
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

"""Critical alerts: fixed rules that run every 15 minutes without any AI model.

Rules:
  ics_critical          an industrial control system advisory with severity 9.0+
  national_ground_stop  an explicit national ground stop, or ground stops at 10+
                        airports across at least 3 FAA regions
  kev_energy_water      a new actively exploited vulnerability (CISA KEV) from an
                        energy or water vendor

Each alert is stored once (deduplicated by a key), logged as a warning, and flagged
for the dashboard. On the very first run, whatever already matches is recorded as
the starting point ("baseline", not flagged), so only events arriving afterwards alert.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

from fragility_index.agents.faa_regions import region_for
from fragility_index.collectors.base import CollectResult, Collector
from fragility_index.config import PROJECT_ROOT
from fragility_index.filters import ics_sectors
from fragility_index.storage.database import get_state, save_alert, save_state

log = logging.getLogger(__name__)

ICS_CRITICAL_CVSS = 9.0
GROUND_STOP_MIN_AIRPORTS = 10
GROUND_STOP_MIN_REGIONS = 3
VENDOR_FILE = PROJECT_ROOT / "config" / "energy_water_vendors.txt"
ENERGY_WATER_SECTORS = {"energy", "water and wastewater systems"}
# Airport values or reason wording that mean the whole country, not one airport.
NATIONAL_AIRPORT_CODES = {"ALL", "NAS", "USA", "US", "CONUS", "NATIONWIDE"}
NATIONAL_WORDING = re.compile(
    r"\bnation(?:al|wide)\s+ground\s+stop\b|\bnationwide\b|\ball\s+(?:us\s+|u\.s\.\s+)?airports\b"
    r"|\bnational\s+airspace\s+system\b",
    re.I,
)


# --- Rule 1: critical ICS advisories ------------------------------------------------


def ics_critical(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    return [
        {
            "alert_key": f"ics_critical:{r['advisory_id']}",
            "rule": "ics_critical",
            "sector": "cyber",
            "title": f"Critical industrial advisory (CVSS {r['max_cvss']:g}): {r['title']}",
            "details": {"advisory": r["advisory_id"], "severity_cvss": r["max_cvss"],
                        "sectors": ics_sectors(dict(r)), "cves": json.loads(r["cve_ids"] or "[]"),
                        "link": r["link"]},
        }
        for r in conn.execute(
            "SELECT * FROM ics_advisories WHERE max_cvss >= ? ORDER BY published_at", (ICS_CRITICAL_CVSS,)
        )
    ]


# --- Rule 2: nationwide ground stop -------------------------------------------------


def national_ground_stop(conn: sqlite3.Connection) -> dict[str, Any] | None:
    """Check the latest FAA snapshot. Returns a description if the rule matches."""
    latest = conn.execute("SELECT * FROM faa_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    if latest is None:
        return None
    stops = conn.execute(
        "SELECT airport, reason FROM faa_events WHERE snapshot_id = ? AND event_type LIKE 'Ground Stop%'",
        (latest["id"],),
    ).fetchall()
    explicit = [
        s["airport"] for s in stops
        if (s["airport"] or "").upper() in NATIONAL_AIRPORT_CODES or NATIONAL_WORDING.search(s["reason"] or "")
    ]
    airports = sorted({s["airport"] for s in stops if s["airport"]})
    regions = sorted({r for r in map(region_for, airports) if r})
    # Unmapped airports still count toward the 10, but not toward the 3 regions.
    unmapped = [a for a in airports if region_for(a) is None and a.upper() not in NATIONAL_AIRPORT_CODES]
    if unmapped:
        log.info("Ground stops at airports with no FAA region on file (add to faa_regions.py): %s",
                 ", ".join(unmapped))
    widespread = len(airports) >= GROUND_STOP_MIN_AIRPORTS and len(regions) >= GROUND_STOP_MIN_REGIONS
    if not explicit and not widespread:
        return None
    return {
        "snapshot_id": latest["id"],
        "faa_update_time": latest["faa_update_time"],
        "explicit_national": bool(explicit),
        "airports": airports,
        "regions": regions,
        "unmapped_airports": unmapped,
    }


# --- Rule 3: KEV entries from energy and water vendors ------------------------------


def watched_vendors(conn: sqlite3.Connection, vendor_file: Path = VENDOR_FILE) -> set[str]:
    """Hand-written list plus vendors named in Energy/Water ICS advisories."""
    names: set[str] = set()
    if vendor_file.exists():
        for line in vendor_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                names.add(line.lower())
    for r in conn.execute("SELECT title, sectors FROM ics_advisories"):
        if ENERGY_WATER_SECTORS & {s.lower() for s in ics_sectors(dict(r))}:
            vendor = (r["title"] or "").split(" ")[0].strip()  # titles start with the vendor
            if len(vendor) >= 3:
                names.add(vendor.lower())
    return names


def _vendor_matches(vendor: str | None, watched: set[str]) -> bool:
    words = (vendor or "").lower()
    return any(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", words) for name in watched)


def kev_energy_water(conn: sqlite3.Connection, vendor_file: Path = VENDOR_FILE) -> list[dict[str, Any]]:
    watched = watched_vendors(conn, vendor_file)
    return [
        {
            "alert_key": f"kev_energy_water:{r['cve_id']}",
            "rule": "kev_energy_water",
            "sector": "cyber",
            "title": f"Actively exploited flaw in {r['vendor_project']} {r['product']} ({r['cve_id']})",
            "details": {"cve": r["cve_id"], "vendor": r["vendor_project"], "product": r["product"],
                        "date_added": r["date_added"], "ransomware_use": r["known_ransomware_use"]},
        }
        for r in conn.execute("SELECT * FROM kev_vulnerabilities ORDER BY date_added")
        if _vendor_matches(r["vendor_project"], watched)
    ]


# --- The job ----------------------------------------------------------------------------


def run_alerts(conn: sqlite3.Connection, vendor_file: Path = VENDOR_FILE) -> CollectResult:
    state = get_state(conn, "alerts")
    first_run = state is None
    state = state or {"ground_stop_active": False}

    candidates = ics_critical(conn) + kev_energy_water(conn, vendor_file)

    # A ground stop alerts once per episode: when it starts, not every 15 minutes.
    stop = national_ground_stop(conn)
    if stop and not state["ground_stop_active"]:
        kind = "National ground stop" if stop["explicit_national"] else (
            f"Ground stops at {len(stop['airports'])} airports in {len(stop['regions'])} FAA regions")
        candidates.append({
            "alert_key": f"national_ground_stop:{stop['snapshot_id']}",
            "rule": "national_ground_stop",
            "sector": "transportation",
            "title": kind,
            "details": stop,
        })
    state["ground_stop_active"] = stop is not None

    new = []
    for alert in candidates:
        alert["status"] = "baseline" if first_run else "new"
        alert["dashboard"] = 0 if first_run else 1
        if save_alert(conn, alert) and not first_run:
            new.append(alert)
            log.warning("CRITICAL ALERT [%s] %s", alert["rule"], alert["title"])
    save_state(conn, "alerts", state)

    if first_run:
        note = f"first run: recorded {len(candidates)} existing matches as the starting point (no alerts)"
    else:
        note = f"{len(new)} new critical alerts" + (": " + "; ".join(a["title"] for a in new) if new else "")
    return CollectResult(records=len(candidates), new=len(new), note=note[:400])


ALERTS_JOB = Collector(
    name="alerts",
    description="Rule-based critical alerts (no AI model)",
    interval=timedelta(minutes=15),
    collect=run_alerts,
)

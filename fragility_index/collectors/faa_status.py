"""Collector for FAA National Airspace System (NAS) airport status.

Shows live ground stops, ground delay programs, general arrival/departure delays
and airport closures across the US. FAA only publishes the current state, so each
run saves a timestamped snapshot; over time the snapshots become a history.

Run it with:  python -m fragility_index.collectors.faa_status
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from fragility_index.collectors.base import CollectResult, Collector, http_get
from fragility_index.storage.database import connect, utc_now

FAA_URL = "https://nasstatus.faa.gov/api/airport-status-information"

log = logging.getLogger(__name__)

HOURS = re.compile(r"(\d+)\s*hour", re.I)
MINUTES = re.compile(r"(\d+)\s*min", re.I)


@dataclass(frozen=True)
class FaaSnapshot:
    update_time: str | None  # when FAA last updated the data (ISO UTC, or raw text)
    events: list[dict[str, Any]]


def parse_duration_minutes(text: str | None) -> int | None:
    """'1 hour and 48 minutes' -> 108, '57 minutes' -> 57, '2 hours' -> 120."""
    if not text:
        return None
    hours, minutes = HOURS.search(text), MINUTES.search(text)
    if not hours and not minutes:
        return None
    return (int(hours.group(1)) * 60 if hours else 0) + (int(minutes.group(1)) if minutes else 0)


def _parse_update_time(text: str | None) -> str | None:
    """'Fri Dec 4 02:43:50 2026 GMT' -> '2026-12-04T02:43:50+00:00'. Keeps raw text if odd."""
    if not text:
        return None
    try:
        parsed = datetime.strptime(text.strip(), "%a %b %d %H:%M:%S %Y GMT")
        return parsed.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        log.warning("Unrecognized FAA Update_Time: %r", text)
        return text.strip()


def _leaf_fields(element: ET.Element) -> dict[str, str]:
    """Text of an element's direct children that have no children of their own."""
    fields = {}
    for child in element:
        if len(child) == 0:
            fields[child.tag] = (child.text or "").strip()
    return fields


def _make_event(event_type: str, fields: dict[str, str]) -> dict[str, Any]:
    return {
        "event_type": event_type,
        "airport": fields.get("ARPT") or None,
        "reason": fields.get("Reason") or None,
        "direction": fields.get("Type") or None,
        "min_delay_minutes": parse_duration_minutes(fields.get("Min")),
        "avg_delay_minutes": parse_duration_minutes(fields.get("Avg")),
        "max_delay_minutes": parse_duration_minutes(fields.get("Max")),
        "trend": fields.get("Trend") or None,
        "details_json": json.dumps(fields, sort_keys=True),
    }


def parse_status(xml_bytes: bytes) -> FaaSnapshot:
    """Parse FAA's XML into a snapshot.

    The XML is a list of <Delay_type> blocks, each with a <Name> and a list of records:
        <Delay_type><Name>Ground Delay Programs</Name>
          <Ground_Delay_List><Ground_Delay><ARPT>MEM</ARPT>...</Ground_Delay></Ground_Delay_List>
    Rather than hard-coding each type, we read any block generically, so new types
    FAA adds later are still captured. A record can contain nested groups (e.g. one
    <Arrival_Departure Type="Arrival"> and one Type="Departure"): each becomes its own event.
    """
    root = ET.fromstring(xml_bytes)
    events = []
    for block in root.iter("Delay_type"):
        event_type = (block.findtext("Name") or "Unknown").strip()
        for record_list in block:
            if record_list.tag == "Name":
                continue
            for record in record_list:
                base = _leaf_fields(record)
                groups = [child for child in record if len(child) > 0]
                if not groups:
                    events.append(_make_event(event_type, base))
                for group in groups:
                    fields = {**base, **group.attrib, **_leaf_fields(group)}
                    events.append(_make_event(event_type, fields))
    return FaaSnapshot(_parse_update_time(root.findtext("Update_Time")), events)


def save_snapshot(conn: sqlite3.Connection, snapshot: FaaSnapshot) -> bool:
    """Save a snapshot unless FAA hasn't updated since the last one. Returns True if saved."""
    latest = conn.execute(
        "SELECT faa_update_time FROM faa_snapshots ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if latest and snapshot.update_time and latest["faa_update_time"] == snapshot.update_time:
        return False

    with conn:  # snapshot and its events are saved together, or not at all
        cur = conn.execute(
            "INSERT INTO faa_snapshots (fetched_at, faa_update_time, event_count) VALUES (?, ?, ?)",
            (utc_now(), snapshot.update_time, len(snapshot.events)),
        )
        snapshot_id = cur.lastrowid
        conn.executemany(
            """
            INSERT INTO faa_events (
                snapshot_id, event_type, airport, reason, direction, min_delay_minutes,
                avg_delay_minutes, max_delay_minutes, trend, details_json
            ) VALUES (:snapshot_id, :event_type, :airport, :reason, :direction,
                :min_delay_minutes, :avg_delay_minutes, :max_delay_minutes, :trend, :details_json)
            """,
            [{**event, "snapshot_id": snapshot_id} for event in snapshot.events],
        )
    return True


def collect(conn: sqlite3.Connection) -> CollectResult:
    response = http_get(FAA_URL)
    snapshot = parse_status(response.content)
    if not save_snapshot(conn, snapshot):
        return CollectResult(
            records=len(snapshot.events), new=0,
            note=f"FAA data unchanged since {snapshot.update_time}", not_modified=True,
        )
    types: dict[str, int] = {}
    for event in snapshot.events:
        types[event["event_type"]] = types.get(event["event_type"], 0) + 1
    summary = ", ".join(f"{n} {t}" for t, n in sorted(types.items())) or "all clear"
    return CollectResult(records=len(snapshot.events), new=len(snapshot.events), note=summary)


COLLECTOR = Collector(
    name="faa_status",
    description="FAA airport delays, ground stops and closures",
    interval=timedelta(minutes=15),
    collect=collect,
)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    conn = connect()
    try:
        result = collect(conn)
    finally:
        conn.close()
    print(f"faa_status: {result.records} active events. {result.note}")


if __name__ == "__main__":
    main()

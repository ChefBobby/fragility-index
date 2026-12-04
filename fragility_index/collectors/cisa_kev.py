"""Collector for CISA's Known Exploited Vulnerabilities (KEV) catalog.

KEV lists software flaws that attackers are actively exploiting in the wild.
CISA publishes it as a free JSON feed with no API key required.

Run it with:  python -m fragility_index.collectors.cisa_kev
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from fragility_index.collectors.base import CollectResult, Collector, http_get, remember_version
from fragility_index.storage.database import connect, upsert_kev_entries

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class KevEntry:
    """One vulnerability from the KEV catalog, cleaned up for our use."""

    cve_id: str
    vendor_project: str | None
    product: str | None
    vulnerability_name: str | None
    date_added: date | None
    short_description: str | None
    required_action: str | None
    due_date: date | None
    known_ransomware_use: str | None
    raw: dict[str, Any] = field(repr=False)  # the untouched original record


def _parse_date(value: Any) -> date | None:
    """Turn '2026-12-03' into a date. Missing or malformed values become None."""
    if not value:
        return None
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        log.warning("Unrecognized date value: %r", value)
        return None


def parse_entry(item: dict[str, Any]) -> KevEntry:
    """Convert one raw KEV record into a KevEntry. Raises KeyError if cveID is missing."""
    return KevEntry(
        cve_id=item["cveID"],
        vendor_project=item.get("vendorProject"),
        product=item.get("product"),
        vulnerability_name=item.get("vulnerabilityName"),
        date_added=_parse_date(item.get("dateAdded")),
        short_description=item.get("shortDescription"),
        required_action=item.get("requiredAction"),
        due_date=_parse_date(item.get("dueDate")),
        known_ransomware_use=item.get("knownRansomwareCampaignUse"),
        raw=item,
    )


def parse_feed(feed: dict[str, Any]) -> list[KevEntry]:
    """Convert the whole feed into KevEntry records, skipping any malformed ones."""
    if "vulnerabilities" not in feed:
        raise ValueError("KEV feed has no 'vulnerabilities' list; the format may have changed")

    entries = []
    for item in feed["vulnerabilities"]:
        try:
            entries.append(parse_entry(item))
        except KeyError:
            log.warning("Skipping KEV record with no cveID: %r", item)
    return entries


def collect(conn: sqlite3.Connection) -> CollectResult:
    """Fetch the KEV catalog (only if it changed) and save it. Used by the scheduler."""
    response = http_get(KEV_URL, conn=conn, conditional=True)
    if response is None:
        return CollectResult(records=0, new=0, note="catalog unchanged", not_modified=True)

    feed = response.json()
    entries = parse_feed(feed)
    new_count = upsert_kev_entries(conn, entries)
    remember_version(conn, KEV_URL, response)  # only after the data is safely saved

    week_ago = date.today() - timedelta(days=7)
    recent = sum(1 for e in entries if e.date_added and e.date_added >= week_ago)
    return CollectResult(
        records=len(entries),
        new=new_count,
        note=f"catalog {feed.get('catalogVersion', '?')}; {recent} added by CISA in last 7 days",
    )


COLLECTOR = Collector(
    name="cisa_kev",
    description="CISA Known Exploited Vulnerabilities",
    interval=timedelta(hours=1),
    collect=collect,
)


def main() -> None:
    """Run this one collector by hand: python -m fragility_index.collectors.cisa_kev"""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    conn = connect()
    try:
        result = collect(conn)
    finally:
        conn.close()
    print(f"cisa_kev: {result.records} records, {result.new} new. {result.note}")


if __name__ == "__main__":
    main()

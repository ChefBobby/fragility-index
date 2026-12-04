"""Collector for CISA's Industrial Control Systems (ICS) advisories.

ICS advisories warn about flaws in the equipment that runs physical infrastructure:
power grids, water treatment, factories, pipelines. CISA publishes them as an RSS feed.

Run it with:  python -m fragility_index.collectors.cisa_ics
"""

from __future__ import annotations

import html
import json
import logging
import re
import sqlite3
import xml.etree.ElementTree as ET
from datetime import timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from fragility_index.collectors.base import CollectResult, Collector, http_get
from fragility_index.storage.database import connect, upsert_rows, utc_now

ICS_FEED_URL = "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"

log = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
# Severity scores appear two ways in CISA's text. Scores may be whole numbers ("9").
#   summary table:  "v3 8.8", "v3 9"
#   detail table:   "3.1 9 CRITICAL", "4.0 9.4 CRITICAL"  (version, score, severity)
CVSS_PATTERNS = [
    re.compile(r"\bv[34](?:\.\d)?\s+(\d{1,2}(?:\.\d)?)\b"),
    re.compile(r"\b[34]\.\d\s+(\d{1,2}(?:\.\d)?)\s+(?:NONE|LOW|MEDIUM|HIGH|CRITICAL)\b"),
]
SUMMARY_SECTION = re.compile(r"<h2[^>]*>\s*Summary\s*</h2>(.*?)(?:<h2|$)", re.S | re.I)
FIRST_PARAGRAPH = re.compile(r"<p[^>]*>(.*?)</p>", re.S | re.I)
CSAF_LINK = re.compile(r'href="([^"]+\.json)"', re.I)
# e.g. "CRITICAL INFRASTRUCTURE SECTORS: Energy, Water and Wastewater Systems Countries/Areas..."
SECTORS = re.compile(
    r"CRITICAL INFRASTRUCTURE SECTORS?\s*:?\s*(.+?)\s*(?:Countries/Areas Deployed|"
    r"Company Headquarters|Vulnerabilities|$)",
    re.I,
)


def parse_sectors(text: str) -> list[str]:
    """The critical infrastructure sectors an advisory lists, e.g. ["Energy", "Water and Wastewater Systems"]."""
    match = SECTORS.search(text)
    if not match:
        return []
    return [s.strip() for s in match.group(1).split(",") if s.strip()]


def html_to_text(fragment: str) -> str:
    """Remove HTML tags, decode entities like &lt;, and tidy up whitespace."""
    text = re.sub(r"<[^>]+>", " ", fragment)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def max_cvss(text: str) -> float | None:
    """Highest valid (0-10) CVSS score mentioned in the text, or None if there are none."""
    scores = [float(m) for pattern in CVSS_PATTERNS for m in pattern.findall(text)]
    return max((s for s in scores if 0 <= s <= 10), default=None)


def _parse_pub_date(value: str | None) -> str | None:
    """RSS dates look like 'Tue, 01 Dec 26 12:00:00 +0000'. Return ISO UTC or None."""
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        log.warning("Unrecognized pubDate: %r", value)
        return None


def parse_item(item: ET.Element) -> dict[str, Any] | None:
    """Turn one RSS <item> into a row for ics_advisories, or None if unusable."""
    link = (item.findtext("link") or "").strip()
    if not link:
        log.warning("Skipping ICS item with no link: %r", item.findtext("title"))
        return None

    description = item.findtext("description") or ""
    full_text = html_to_text(description)

    summary = None
    section = SUMMARY_SECTION.search(description)
    if section:
        paragraph = FIRST_PARAGRAPH.search(section.group(1))
        if paragraph:
            summary = html_to_text(paragraph.group(1))

    csaf = CSAF_LINK.search(description)

    return {
        "advisory_id": link.rstrip("/").rsplit("/", 1)[-1].upper(),
        "title": (item.findtext("title") or "").strip() or None,
        "link": link,
        "published_at": _parse_pub_date(item.findtext("pubDate")),
        "summary": summary,
        "cve_ids": json.dumps(sorted(set(CVE_PATTERN.findall(full_text)))),
        "max_cvss": max_cvss(full_text),
        "csaf_url": csaf.group(1) if csaf else None,
        "sectors": json.dumps(parse_sectors(full_text)),
        "full_text": full_text,
    }


def parse_feed(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse the whole RSS feed into rows, skipping unusable items."""
    root = ET.fromstring(xml_bytes)
    rows = []
    for item in root.iter("item"):
        row = parse_item(item)
        if row:
            rows.append(row)
    return rows


def collect(conn: sqlite3.Connection) -> CollectResult:
    response = http_get(ICS_FEED_URL)  # this feed doesn't support "changed since?"
    rows = parse_feed(response.content)
    now = utc_now()
    for row in rows:
        row["first_seen_at"] = now
        row["last_seen_at"] = now
    new_count = upsert_rows(conn, "ics_advisories", rows, key=["advisory_id"])
    return CollectResult(records=len(rows), new=new_count)


COLLECTOR = Collector(
    name="cisa_ics",
    description="CISA Industrial Control Systems advisories",
    interval=timedelta(hours=1),
    collect=collect,
)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    conn = connect()
    try:
        result = collect(conn)
    finally:
        conn.close()
    print(f"cisa_ics: {result.records} advisories, {result.new} new.")


if __name__ == "__main__":
    main()

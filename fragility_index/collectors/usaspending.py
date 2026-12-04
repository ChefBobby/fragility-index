"""Collector for federal contract awards from USAspending.gov.

Tracks contracts from the agencies that fund and protect critical infrastructure:
Homeland Security (incl. CISA), Energy and Transportation. No API key needed.

Each run asks for every contract with any activity in the last WINDOW_DAYS days.
Agencies often report a few days late, so the overlapping window catches stragglers;
records we already have are simply updated.

Note: "Award Amount" is the contract's total value over its whole life. An old
$40B contract appears here when it gets a small modification, so compare
base_obligation_date (original signing) to tell brand-new awards from old ones.

Run it with:  python -m fragility_index.collectors.usaspending
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Callable
from datetime import date, timedelta
from typing import Any

from fragility_index.collectors.base import CollectResult, Collector, http_post_json
from fragility_index.storage.database import connect, upsert_rows, utc_now

SEARCH_URL = "https://api.usaspending.gov/api/v2/search/spending_by_award/"

AGENCIES = [
    "Department of Homeland Security",
    "Department of Energy",
    "Department of Transportation",
]
CONTRACT_TYPES = ["A", "B", "C", "D"]  # BPA calls, purchase orders, delivery orders, definitive
WINDOW_DAYS = 7
PAGE_SIZE = 100
MAX_PAGES = 30  # safety cap: 3,000 awards per run (a normal week is ~1,000)
PAUSE_SECONDS = 0.5  # be polite between page requests

FIELDS = [
    "Award ID",
    "Recipient Name",
    "Award Amount",
    "Awarding Agency",
    "Awarding Sub Agency",
    "Description",
    "Contract Award Type",
    "NAICS",
    "PSC",
    "Base Obligation Date",
    "Last Modified Date",
]

log = logging.getLogger(__name__)


def build_payload(start: date, end: date, page: int) -> dict[str, Any]:
    return {
        "filters": {
            "award_type_codes": CONTRACT_TYPES,
            "agencies": [{"type": "awarding", "tier": "toptier", "name": a} for a in AGENCIES],
            "time_period": [
                {"start_date": start.isoformat(), "end_date": end.isoformat(), "date_type": "action_date"}
            ],
        },
        "fields": FIELDS,
        "limit": PAGE_SIZE,
        "page": page,
        "sort": "Award Amount",
        "order": "desc",
    }


def fetch_awards(
    start: date,
    end: date,
    post: Callable[[str, dict[str, Any]], Any] = http_post_json,
    pause: float = PAUSE_SECONDS,
) -> tuple[list[dict[str, Any]], bool]:
    """Fetch every page of results. Returns (awards, truncated)."""
    awards: list[dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        data = post(SEARCH_URL, build_payload(start, end, page))
        awards.extend(data.get("results", []))
        if not data.get("page_metadata", {}).get("hasNext"):
            return awards, False
        time.sleep(pause)
    log.warning("USAspending results truncated at %d pages", MAX_PAGES)
    return awards, True


def _code(value: Any, part: str) -> str | None:
    """NAICS/PSC arrive as {"code": ..., "description": ...} or sometimes null."""
    return value.get(part) if isinstance(value, dict) else None


def parse_award(item: dict[str, Any]) -> dict[str, Any] | None:
    key = item.get("generated_internal_id")
    if not key:
        log.warning("Skipping award with no generated_internal_id: %r", item.get("Award ID"))
        return None
    amount = item.get("Award Amount")
    return {
        "award_key": key,
        "award_id": item.get("Award ID"),
        "recipient_name": item.get("Recipient Name"),
        "award_amount": float(amount) if amount is not None else None,
        "awarding_agency": item.get("Awarding Agency"),
        "awarding_sub_agency": item.get("Awarding Sub Agency"),
        "description": item.get("Description"),
        "contract_type": item.get("Contract Award Type"),
        "naics_code": _code(item.get("NAICS"), "code"),
        "naics_description": _code(item.get("NAICS"), "description"),
        "psc_code": _code(item.get("PSC"), "code"),
        "psc_description": _code(item.get("PSC"), "description"),
        "base_obligation_date": item.get("Base Obligation Date"),
        "last_modified_date": item.get("Last Modified Date"),
        "raw_json": json.dumps(item, sort_keys=True),
    }


def collect(conn: sqlite3.Connection) -> CollectResult:
    end = date.today()
    start = end - timedelta(days=WINDOW_DAYS)
    awards, truncated = fetch_awards(start, end)

    now = utc_now()
    rows = []
    for item in awards:
        row = parse_award(item)
        if row:
            rows.append({**row, "first_seen_at": now, "last_seen_at": now})
    # The same award can appear on two pages if data shifts mid-fetch; keep one copy.
    rows = list({r["award_key"]: r for r in rows}.values())

    new_count = upsert_rows(conn, "contract_awards", rows, key=["award_key"])
    signed_recently = sum(
        1 for r in rows if r["base_obligation_date"] and r["base_obligation_date"] >= start.isoformat()
    )
    note = f"{signed_recently} newly signed since {start}"
    if truncated:
        note += f"; TRUNCATED at {MAX_PAGES} pages"
    return CollectResult(records=len(rows), new=new_count, note=note)


COLLECTOR = Collector(
    name="usaspending",
    description="Federal contracts from DHS, Energy and Transportation",
    interval=timedelta(hours=6),
    collect=collect,
)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    conn = connect()
    try:
        result = collect(conn)
    finally:
        conn.close()
    print(f"usaspending: {result.records} awards, {result.new} new. {result.note}")


if __name__ == "__main__":
    main()

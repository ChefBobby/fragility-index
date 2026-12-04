"""Collector for hourly US electricity demand from the EIA (Energy Information Administration).

For every grid operator ("balancing authority", e.g. ERCO = Texas, PJM = Mid-Atlantic)
we save actual demand (D) and the day-ahead forecast (DF). A large gap between the
two is a sign of grid stress, which the scoring agents can look for later.

Needs a free API key in .env:  EIA_API_KEY=...
Until one is set, runs are recorded as "skipped" instead of failing.

Run it with:  python -m fragility_index.collectors.eia_grid
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from fragility_index.collectors.base import CollectResult, Collector, SkipRun, http_get
from fragility_index.config import get_secret
from fragility_index.storage.database import connect, upsert_rows, utc_now

DATA_URL = "https://api.eia.gov/v2/electricity/rto/region-data/data/"
SERIES_TYPES = ["D", "DF"]  # actual demand, day-ahead demand forecast
LOOKBACK_HOURS = 48  # re-fetch recent hours too, since EIA revises late-reported data
PAGE_SIZE = 5000  # EIA's maximum rows per request
MAX_PAGES = 10

log = logging.getLogger(__name__)


class EiaError(RuntimeError):
    """An EIA request failed. The message never contains the API key."""


def redact(text: str, secret: str) -> str:
    """Replace every copy of the secret in text with ***, so it can't leak into logs."""
    return text.replace(secret, "***") if secret else text


def build_params(api_key: str, start: str, offset: int) -> list[tuple[str, Any]]:
    # A list of pairs (not a dict) because EIA repeats some names, like facets[type][].
    params: list[tuple[str, Any]] = [
        ("api_key", api_key),
        ("frequency", "hourly"),
        ("data[0]", "value"),
        ("start", start),
        ("sort[0][column]", "period"),
        ("sort[0][direction]", "desc"),
        ("offset", offset),
        ("length", PAGE_SIZE),
    ]
    params += [("facets[type][]", t) for t in SERIES_TYPES]
    return params


def _get_json(api_key: str, params: list[tuple[str, Any]]) -> dict[str, Any]:
    """Make one EIA request. Any error is re-raised with the key blanked out."""
    try:
        response = http_get(DATA_URL, params=params)
        body = response.json()
    except (requests.RequestException, ValueError) as exc:
        # "from None" drops the original error, whose message includes the full URL + key.
        raise EiaError(redact(f"{type(exc).__name__}: {exc}", api_key)) from None
    if "error" in body:
        raise EiaError(redact(str(body["error"]), api_key))
    return body


def fetch_rows(
    api_key: str,
    start: str,
    get_json: Callable[[str, list[tuple[str, Any]]], dict[str, Any]] = _get_json,
) -> list[dict[str, Any]]:
    """Fetch every page of hourly data since `start` (format YYYY-MM-DDTHH, UTC)."""
    rows: list[dict[str, Any]] = []
    for page in range(MAX_PAGES):
        body = get_json(api_key, build_params(api_key, start, offset=page * PAGE_SIZE))
        data = body.get("response", {}).get("data", [])
        rows.extend(data)
        total = int(body.get("response", {}).get("total", 0))
        if not data or len(rows) >= total:
            return rows
    log.warning("EIA results truncated at %d pages", MAX_PAGES)
    return rows


def _to_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_row(item: dict[str, Any]) -> dict[str, Any] | None:
    if not (item.get("period") and item.get("respondent") and item.get("type")):
        return None
    value = _to_float(item.get("value"))
    # Negative demand is impossible, so it is recorded as unknown. A reported 0 is
    # kept: usually it means the operator hasn't reported the hour yet, but it could
    # be a real collapse. In the newest (provisional) hours a 0 raises a flag; in
    # confirmed hours the scoring math treats it as a reporting gap.
    if value is not None and value < 0:
        value = None
    return {
        "period": item["period"],
        "respondent": item["respondent"],
        "series_type": item["type"],
        "respondent_name": item.get("respondent-name"),
        "type_name": item.get("type-name"),
        "value": value,
        "units": item.get("value-units"),
    }


def collect(conn: sqlite3.Connection) -> CollectResult:
    api_key = get_secret("EIA_API_KEY")
    if not api_key:
        raise SkipRun("EIA_API_KEY is not set in .env (free key: eia.gov/opendata/register.php)")

    start = (datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)).strftime("%Y-%m-%dT%H")
    now = utc_now()
    rows = []
    for item in fetch_rows(api_key, start):
        row = parse_row(item)
        if row:
            rows.append({**row, "first_seen_at": now, "last_seen_at": now})

    new_count = upsert_rows(
        conn, "eia_grid_hourly", rows, key=["period", "respondent", "series_type"]
    )
    operators = len({r["respondent"] for r in rows})
    latest = max((r["period"] for r in rows if r["series_type"] == "D"), default="none")
    return CollectResult(
        records=len(rows),
        new=new_count,
        note=f"{operators} grid operators; latest actual-demand hour {latest} UTC",
    )


COLLECTOR = Collector(
    name="eia_grid",
    description="EIA hourly electricity demand vs forecast by grid operator",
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
    print(f"eia_grid: {result.records} rows, {result.new} new. {result.note}")


if __name__ == "__main__":
    main()

"""Provisional energy data: EIA's newest hours, which are often revised.

The newest EIA_PROVISIONAL_HOURS hours are used, but marked provisional. A drop in
them never moves the energy meter on its own. Instead it is flagged at once (stored,
logged, shown on the dashboard as "flagged, not scored") and checked against the
confirmation layer: independent sources such as outage trackers or Cloudflare Radar.

A flag ends one of these ways:
  confirmed     a confirmation source agrees; the drop counts in the meter right away
  revised_away  EIA's later numbers no longer show the drop
  persisted     the hour is no longer provisional and still shows the drop, so it is
                now confirmed data and counts through the meter's normal rules
  expired       a reported zero that stayed zero for 24 hours without confirmation
                (normal rules treat zeros as reporting gaps, so it never counted)

No confirmation sources exist yet: CONFIRMERS is empty, so for now flags are only
shown, never scored. Adding a source means adding one function to CONFIRMERS.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from fragility_index.collectors.base import CollectResult, Collector
from fragility_index.config import get_float_setting
from fragility_index.storage.database import utc_now

log = logging.getLogger(__name__)

CONFIRMED_WINDOW_HOURS = 6  # complete hours the meter is judged on
ZERO_FLAG_MAX_AGE = timedelta(hours=24)

# Confirmation layer. Each function receives an open flag (a database row) and
# returns {"source": "...", "details": {...}} if an independent source confirms the
# drop, otherwise None. Empty until outage trackers / Cloudflare Radar are built.
Confirmer = Callable[[sqlite3.Connection, sqlite3.Row], dict[str, Any] | None]
CONFIRMERS: list[Confirmer] = []


def provisional_hours() -> int:
    return int(get_float_setting("EIA_PROVISIONAL_HOURS", 2))


def national_drop_pct() -> float:
    return get_float_setting("PROVISIONAL_NATIONAL_DROP_PCT", 2.5)


def operator_drop_pct() -> float:
    return get_float_setting("PROVISIONAL_OPERATOR_DROP_PCT", 20.0)


# --- Reading EIA hours -------------------------------------------------------------------


def split_periods(conn: sqlite3.Connection) -> tuple[list[str], list[str]]:
    """(provisional hours, confirmed hours), newest first."""
    n = provisional_hours()
    periods = [
        r[0] for r in conn.execute(
            "SELECT DISTINCT period FROM eia_grid_hourly WHERE series_type = 'D' ORDER BY period DESC LIMIT ?",
            (n + CONFIRMED_WINDOW_HOURS,),
        )
    ]
    return periods[:n], periods[n:]


def hour_figures(conn: sqlite3.Connection, period: str) -> dict[str, dict[str, Any]]:
    """Each operator's actual and forecast demand for one hour."""
    return {
        r["respondent"]: dict(r)
        for r in conn.execute(
            """
            SELECT d.respondent, d.respondent_name AS name, d.value AS actual, f.value AS forecast
            FROM eia_grid_hourly d
            JOIN eia_grid_hourly f ON f.period = d.period AND f.respondent = d.respondent AND f.series_type = 'DF'
            WHERE d.series_type = 'D' AND d.period = ? AND f.value > 0
            """,
            (period,),
        )
    }


def pct(actual: float, forecast: float) -> float:
    return round(100 * (actual - forecast) / forecast, 1)


def national_pct(figures: dict[str, dict[str, Any]]) -> float | None:
    """National demand vs. forecast, over operators that reported a real value."""
    reported = [f for f in figures.values() if f["actual"]]  # skips missing and zero
    forecast = sum(f["forecast"] for f in reported)
    return pct(sum(f["actual"] for f in reported), forecast) if forecast else None


def confirmed_operator_pcts(conn: sqlite3.Connection, window: list[str]) -> dict[str, float]:
    if not window:
        return {}
    marks = ", ".join("?" for _ in window)
    return {
        r[0]: pct(r[1], r[2])
        for r in conn.execute(
            f"""
            SELECT d.respondent, SUM(d.value), SUM(f.value)
            FROM eia_grid_hourly d
            JOIN eia_grid_hourly f ON f.period = d.period AND f.respondent = d.respondent AND f.series_type = 'DF'
            WHERE d.series_type = 'D' AND d.period IN ({marks}) AND d.value > 0 AND f.value > 0
            GROUP BY d.respondent
            """,
            window,
        )
    }


def confirmed_national_pct(conn: sqlite3.Connection, window: list[str]) -> float | None:
    if not window:
        return None
    marks = ", ".join("?" for _ in window)
    row = conn.execute(
        f"""
        SELECT SUM(d.value), SUM(f.value) FROM eia_grid_hourly d
        JOIN eia_grid_hourly f ON f.period = d.period AND f.respondent = d.respondent AND f.series_type = 'DF'
        WHERE d.series_type = 'D' AND d.period IN ({marks}) AND d.value > 0 AND f.value > 0
        """,
        window,
    ).fetchone()
    return pct(row[0], row[1]) if row[1] else None


# --- Detecting drops ---------------------------------------------------------------------


def detect_drops(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Drops in the provisional hours, as flags ready to store."""
    provisional, confirmed = split_periods(conn)
    if not confirmed:
        return []
    baseline_ops = confirmed_operator_pcts(conn, confirmed)
    baseline_national = confirmed_national_pct(conn, confirmed)
    nat_limit, op_limit = national_drop_pct(), operator_drop_pct()
    flags = []
    for period in provisional:
        figures = hour_figures(conn, period)
        national = national_pct(figures)
        if (national is not None and national <= -nat_limit
                and (baseline_national is None or national < baseline_national)):
            flags.append({
                "flag_key": f"national_drop:{period}", "flag_type": "national_drop", "period": period,
                "respondent": None,
                "title": f"Provisional national demand drop: {national:+.1f}% vs forecast at {period} UTC",
                "details": {"pct_vs_forecast": national, "confirmed_hours_pct": baseline_national},
            })
        for code, f in figures.items():
            # Only operators that reported normally in the confirmed hours: chronic
            # odd reporters (6-11 operators are always 15%+ off) don't flag.
            if code not in baseline_ops:
                continue
            if f["actual"] == 0:
                flags.append({
                    "flag_key": f"reported_zero:{code}:{period}", "flag_type": "reported_zero",
                    "period": period, "respondent": code,
                    "title": f"Provisional: {f['name']} reported zero demand at {period} UTC",
                    "details": {"operator": f["name"], "forecast_mwh": round(f["forecast"])},
                })
            elif f["actual"]:
                op_pct = pct(f["actual"], f["forecast"])
                if op_pct <= -op_limit and baseline_ops[code] > -op_limit:
                    flags.append({
                        "flag_key": f"operator_drop:{code}:{period}", "flag_type": "operator_drop",
                        "period": period, "respondent": code,
                        "title": f"Provisional drop: {f['name']} {op_pct:+.1f}% vs forecast at {period} UTC",
                        "details": {"operator": f["name"], "pct_vs_forecast": op_pct,
                                    "confirmed_hours_pct": baseline_ops[code]},
                    })
    return flags


def drop_still_present(conn: sqlite3.Connection, flag: sqlite3.Row) -> bool:
    """Do EIA's current numbers for that hour still show the drop?"""
    figures = hour_figures(conn, flag["period"])
    if flag["flag_type"] == "national_drop":
        national = national_pct(figures)
        return national is not None and national <= -national_drop_pct()
    f = figures.get(flag["respondent"])
    if f is None or f["actual"] is None:
        return False
    if flag["flag_type"] == "reported_zero":
        return f["actual"] == 0
    return f["actual"] > 0 and pct(f["actual"], f["forecast"]) <= -operator_drop_pct()


# --- The job -----------------------------------------------------------------------------


def _resolve(conn: sqlite3.Connection, flag_id: int, status: str, dashboard: int,
             confirmed_by: str | None = None, extra: dict[str, Any] | None = None) -> None:
    with conn:
        if extra:
            row = conn.execute("SELECT details_json FROM provisional_flags WHERE id = ?", (flag_id,)).fetchone()
            conn.execute("UPDATE provisional_flags SET details_json = ? WHERE id = ?",
                         (json.dumps({**json.loads(row[0]), **extra}, sort_keys=True), flag_id))
        conn.execute(
            "UPDATE provisional_flags SET status = ?, dashboard = ?, confirmed_by = COALESCE(?, confirmed_by), "
            "resolved_at = ? WHERE id = ?",
            (status, dashboard, confirmed_by, utc_now(), flag_id),
        )


def run_provisional(conn: sqlite3.Connection, now: datetime | None = None) -> CollectResult:
    now = now or datetime.now(timezone.utc)
    provisional, _ = split_periods(conn)

    # 1. New drops: flagged immediately.
    new = 0
    for flag in detect_drops(conn):
        with conn:
            cur = conn.execute(
                "INSERT INTO provisional_flags (flag_key, sector, flag_type, period, respondent, title, "
                "details_json, detected_at, status, dashboard) VALUES (?, 'energy', ?, ?, ?, ?, ?, ?, 'flagged', 1) "
                "ON CONFLICT (flag_key) DO NOTHING",
                (flag["flag_key"], flag["flag_type"], flag["period"], flag["respondent"], flag["title"],
                 json.dumps(flag["details"], sort_keys=True), now.isoformat(timespec="seconds")),
            )
        if cur.rowcount == 1:
            new += 1
            log.warning("PROVISIONAL FLAG [%s] %s (flagged, not scored)", flag["flag_type"], flag["title"])

    # 2. Open flags: ask the confirmation layer, then settle hours EIA has finished revising.
    outcomes: dict[str, int] = {}
    for flag in conn.execute("SELECT * FROM provisional_flags WHERE status = 'flagged'").fetchall():
        status = None
        for confirmer in CONFIRMERS:
            confirmation = confirmer(conn, flag)
            if confirmation:
                _resolve(conn, flag["id"], "confirmed", 1, confirmation["source"],
                         {"confirmation": confirmation.get("details", {})})
                log.warning("PROVISIONAL FLAG CONFIRMED by %s: %s (now counts in the meter)",
                            confirmation["source"], flag["title"])
                status = "confirmed"
                break
        if status is None and flag["period"] not in provisional:
            present = drop_still_present(conn, flag)
            if not present:
                status = "revised_away"
                _resolve(conn, flag["id"], status, 0)
            elif flag["flag_type"] != "reported_zero":
                status = "persisted"  # now confirmed data, judged by the normal rules
                _resolve(conn, flag["id"], status, 0)
            elif now - datetime.fromisoformat(flag["detected_at"]) >= ZERO_FLAG_MAX_AGE:
                status = "expired"
                _resolve(conn, flag["id"], status, 0)
            if status:
                log.info("Provisional flag %s: %s", status, flag["title"])
        if status:
            outcomes[status] = outcomes.get(status, 0) + 1

    still_open = conn.execute("SELECT COUNT(*) FROM provisional_flags WHERE status = 'flagged'").fetchone()[0]
    settled = ", ".join(f"{n} {s}" for s, n in sorted(outcomes.items())) or "none settled"
    return CollectResult(records=still_open, new=new, note=f"{new} new flags, {still_open} open; {settled}")


PROVISIONAL_JOB = Collector(
    name="provisional",
    description="Flags drops in EIA's newest (provisional) hours; no AI model",
    interval=timedelta(minutes=15),
    collect=run_provisional,
)

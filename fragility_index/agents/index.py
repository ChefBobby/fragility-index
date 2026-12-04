"""The overall Fragility Index: combines the sector meters with a fixed, visible formula.

No AI here on purpose: the headline number should be easy to check by hand.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from fragility_index.agents.assessment import level_for
from fragility_index.agents.evidence import BUILDERS
from fragility_index.storage.database import latest_score

MAX_AGE_HOURS = 12  # sector scores older than this are reported as stale, not counted


def combine(scores: list[int]) -> int:
    """Half the average plus half the worst sector.

    One severe sector raises the index noticeably without being able to max it out alone;
    broad stress across all sectors pushes it highest.
    """
    return round(0.5 * (sum(scores) / len(scores)) + 0.5 * max(scores))


def compute_index(conn: sqlite3.Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=MAX_AGE_HOURS)
    sectors, stale, missing = {}, [], []
    for sector in BUILDERS:
        row = latest_score(conn, sector)
        if row is None:
            missing.append(sector)
        elif datetime.fromisoformat(row["scored_at"]) < cutoff:
            stale.append(sector)
        else:
            sectors[sector] = {"score": row["score"], "level": row["level"], "scored_at": row["scored_at"]}

    if not sectors:
        return {"score": None, "level": None, "sectors": {}, "stale": stale, "missing": missing}
    score = combine([s["score"] for s in sectors.values()])
    return {"score": score, "level": level_for(score), "sectors": sectors, "stale": stale, "missing": missing}

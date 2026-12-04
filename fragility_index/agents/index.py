"""The overall Fragility Index: combines the sector meters with a fixed, visible formula.

No AI here on purpose: the headline number should be easy to check by hand.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any

from fragility_index.agents.assessment import level_for
from fragility_index.agents.evidence import SECTOR_SOURCES, SECTORS
from fragility_index.storage.database import latest_score

STALE_AFTER_INTERVALS = 3  # a source is stale after missing this many scheduled checks


def combine(scores: list[int]) -> int:
    """Half the average plus half the worst sector.

    One severe sector raises the index noticeably without being able to max it out alone;
    broad stress across all sectors pushes it highest.
    """
    return round(0.5 * (sum(scores) / len(scores)) + 0.5 * max(scores))


def stale_sources(conn: sqlite3.Connection, sector: str, now: datetime) -> list[str]:
    """Sources of this sector that have stopped updating.

    Scores are only refreshed when new evidence arrives, so a quiet meter can keep the
    same score for days and still be current. What makes a meter stale is its data:
    a source that hasn't completed a check in 3 of its intervals (or ever).
    """
    from fragility_index.collectors.registry import get_collector  # avoids a cycle

    stale = []
    for name in SECTOR_SOURCES[sector]:
        row = conn.execute(
            "SELECT MAX(started_at) FROM collector_runs WHERE collector = ? "
            "AND status IN ('success', 'not_modified')",
            (name,),
        ).fetchone()
        limit = get_collector(name).interval * STALE_AFTER_INTERVALS
        if row[0] is None or now - datetime.fromisoformat(row[0]) > limit:
            stale.append(name)
    return stale


def compute_index(conn: sqlite3.Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    sectors, stale, missing = {}, {}, []
    for sector in SECTORS:
        row = latest_score(conn, sector)
        if row is None:
            missing.append(sector)
            continue
        stopped = stale_sources(conn, sector, now)
        if stopped:
            stale[sector] = stopped
        else:
            sectors[sector] = {"score": row["score"], "level": row["level"],
                               "scored_at": row["scored_at"], "scored_by": row["scored_by"]}

    if not sectors:
        return {"score": None, "level": None, "sectors": {}, "stale": stale, "missing": missing}
    score = combine([s["score"] for s in sectors.values()])
    return {"score": score, "level": level_for(score), "sectors": sectors, "stale": stale, "missing": missing}

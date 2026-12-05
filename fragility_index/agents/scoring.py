"""Scoring agents: Claude reads what's new for a sector and returns a 0-100 meter reading.

Each sector is a scheduled job that checks every 15 minutes. One run (the steps are
nodes of a LangGraph graph in agents/graph.py; this module keeps the settings,
helpers and the scheduler jobs):
  1. builds a snapshot of the sector in plain code and compares it with the
     meter's bookmark (what it saw at its last score)                  (free)
  2. nothing meaningful changed: maybe apply quiet-day decay, then stop  (free)
  3. skips if no Anthropic credentials are configured                    (free)
  4. skips if today's spending cap is reached                            (free)
  5. asks Claude about the new items only, with the fixed instructions
     cached and a server-side fallback in case of a refusal
  6. checks the answer, saves it with its cost, and moves the bookmark

Settings (in .env, all optional): SCORING_MODEL, SCORING_EFFORT,
SCORING_DAILY_BUDGET_USD, DECAY_QUIET_HOURS, DECAY_FRACTION, DECAY_RESTING_SCORE.

Run one by hand:  python -m fragility_index.scheduler --only score_cyber
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fragility_index.agents.assessment import change_line, level_for
from fragility_index.agents.evidence import SECTORS, Snapshot
from fragility_index.agents.prompts import SYSTEM_PROMPT, SYSTEM_PROMPT_WITH_MEMORY
from fragility_index.collectors.base import CollectResult, Collector
from fragility_index.config import get_float_setting, get_setting
from fragility_index.storage.database import save_score

log = logging.getLogger(__name__)

# If a safety filter declines a request (our cyber data is lists of exploitable flaws,
# which can trip one), the API re-runs it on a model Anthropic picks for that case.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TOKENS = 16000
CHECK_EVERY = timedelta(minutes=15)  # a free check; the model is only called on a change

# The fixed instructions, marked for caching. A cached prefix is reused by any call
# that starts within 5 minutes of the last one (meters scored in the same tick).
CACHED_SYSTEM = [{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}]
# With memory in the prompt (MEMORY_IN_PROMPT): the same prefix plus the memory guide.
CACHED_SYSTEM_WITH_MEMORY = [
    {"type": "text", "text": SYSTEM_PROMPT_WITH_MEMORY, "cache_control": {"type": "ephemeral"}}
]


@dataclass(frozen=True)
class ScoringSettings:
    model: str
    effort: str
    daily_budget_usd: float
    decay_quiet_hours: float = 24.0
    decay_fraction: float = 0.25
    decay_resting_score: int = 10

    @classmethod
    def from_env(cls) -> ScoringSettings:
        return cls(
            model=get_setting("SCORING_MODEL", "claude-sonnet-5-5"),
            effort=get_setting("SCORING_EFFORT", "medium"),
            daily_budget_usd=get_float_setting("SCORING_DAILY_BUDGET_USD", 3.00),
            decay_quiet_hours=get_float_setting("DECAY_QUIET_HOURS", 24.0),
            decay_fraction=get_float_setting("DECAY_FRACTION", 0.25),
            decay_resting_score=int(get_float_setting("DECAY_RESTING_SCORE", 10)),
        )


def has_credentials() -> bool:
    """True if an API key, auth token, or `ant auth login` sign-in is available.

    For the sign-in we only check that its folder exists; we never open the file.
    """
    if os.environ.get("ANTHROPIC_API_KEY", "").strip() or os.environ.get(
        "ANTHROPIC_AUTH_TOKEN", ""
    ).strip():
        return True
    config_dir = Path(os.environ.get("ANTHROPIC_CONFIG_DIR", Path.home() / ".config" / "anthropic"))
    credentials = config_dir / "credentials"
    return credentials.is_dir() and any(credentials.iterdir())


def fallback_details(response: Any) -> dict[str, Any] | None:
    """If a fallback model produced this answer, describe the handoff. Otherwise None.

    The API marks each handoff with a `fallback` content block: `from_` (the model
    that declined), `to` (the model that took over) and `trigger` (type "refusal"
    plus a policy category, which may be empty). The primary model's explanation
    text is NOT included on this path; it only exists when the whole request is
    refused. So refusal_message is stored empty rather than invented.

    The API's documented signal that a fallback served the answer is a
    "fallback_message" entry in usage.iterations, so we check that too: a fallback
    is never missed even if no block is present.
    """
    blocks = [b for b in getattr(response, "content", None) or [] if getattr(b, "type", None) == "fallback"]
    iterations = getattr(getattr(response, "usage", None), "iterations", None) or []
    served_by_fallback = any(getattr(i, "type", None) == "fallback_message" for i in iterations)
    if not blocks and not served_by_fallback:
        return None

    first_trigger = getattr(blocks[0], "trigger", None) if blocks else None
    return {
        "primary_model": getattr(getattr(blocks[0], "from_", None), "model", None) if blocks else None,
        # The last hop's `to` is the model whose answer we received.
        "fallback_model": (
            getattr(getattr(blocks[-1], "to", None), "model", None) if blocks
            else getattr(response, "model", None)
        ),
        "refusal_stop_reason": getattr(first_trigger, "type", None) or "refusal",
        "refusal_category": getattr(first_trigger, "category", None),
        "refusal_message": None,  # not provided by the API when a fallback succeeds
    }


def decayed_score(score: int, settings: ScoringSettings) -> int:
    """Ease a score part of the way back toward the resting level."""
    rest = settings.decay_resting_score
    if score <= rest:
        return score
    eased = round(score - settings.decay_fraction * (score - rest))
    # Always move at least one point, or rounding would leave e.g. 12 stuck at 12.
    return max(rest, min(score - 1, eased))


def maybe_decay(
    conn: sqlite3.Connection,
    snapshot: Snapshot,
    previous: sqlite3.Row | None,
    settings: ScoringSettings,
    now: datetime,
) -> tuple[CollectResult | None, str]:
    """On a quiet day, ease the score toward normal in plain code. Returns (result, reason)."""
    if previous is None:
        return None, "no score yet"
    quiet = now - datetime.fromisoformat(previous["scored_at"])
    if quiet < timedelta(hours=settings.decay_quiet_hours):
        return None, "quiet for less than a day"
    if snapshot.ongoing:
        return None, "condition still ongoing, so no decay"
    new_score = decayed_score(previous["score"], settings)
    if new_score == previous["score"]:
        return None, "already at resting level"

    level = level_for(new_score)
    hours = quiet.total_seconds() / 3600
    save_score(conn, {
        "sector": snapshot.sector,
        "scored_at": now.isoformat(timespec="seconds"),
        "score": new_score,
        "level": level,
        "headline": f"Quiet for {hours:.0f} hours: easing toward normal",
        "change_text": change_line(new_score, previous["score"]) + " (quiet-day decay)",
        "explanation": (
            f"No new evidence for {hours:.0f} hours and no ongoing condition, so the score eased "
            f"{settings.decay_fraction:.0%} of the way from {previous['score']} toward the resting level of "
            f"{settings.decay_resting_score}. Previous assessment: {previous['headline']}"
        ),
        "confidence": previous["confidence"],
        "drivers_json": "[]",
        "data_gaps_json": "[]",
        "warnings_json": "[]",
        "evidence_json": json.dumps({"decay_from": previous["score"], "recent_activity": snapshot.summary}),
        "evidence_hash": previous["evidence_hash"],
        "model": "none",
        "input_tokens": 0,
        "output_tokens": 0,
        "cost_usd": 0.0,
        "scored_by": "decay",
    })
    log.info("score_%s: quiet-day decay %d -> %d (no model call)", snapshot.sector, previous["score"], new_score)
    note = f"decayed {previous['score']} -> {new_score} ({level}) after {hours:.0f}h quiet, no model call"
    return CollectResult(records=1, new=1, note=note), "decayed"


def score_sector(
    conn: sqlite3.Connection,
    sector: str,
    *,
    client: Any = None,
    settings: ScoringSettings | None = None,
    now: datetime | None = None,
    rescore: bool = False,
) -> CollectResult:
    """Score one sector if its evidence changed. rescore=True re-judges it from scratch
    (all current items count as new), e.g. after the scoring instructions change.

    The steps run as a LangGraph graph: see agents/graph.py."""
    from fragility_index.agents.graph import run_scoring  # graph.py imports this module

    state = run_scoring(
        conn, sector,
        client=client,
        settings=settings or ScoringSettings.from_env(),
        now=now or datetime.now(timezone.utc),
        rescore=rescore,
    )
    return state["result"]


def make_rescorer(sector: str) -> Collector:
    """A one-off job that re-judges a meter from scratch (scheduler --rescore)."""
    return Collector(
        name=f"score_{sector}",
        description=f"Rescore the {sector.replace('_', ' ')} meter from scratch",
        interval=CHECK_EVERY,
        collect=lambda conn: score_sector(conn, sector, rescore=True),
    )


def make_scorer(sector: str) -> Collector:
    return Collector(
        name=f"score_{sector}",
        description=f"AI scoring agent for the {sector.replace('_', ' ')} meter (runs on new evidence)",
        interval=CHECK_EVERY,
        collect=lambda conn: score_sector(conn, sector),
    )


ALL_SCORERS: list[Collector] = [make_scorer(sector) for sector in SECTORS]

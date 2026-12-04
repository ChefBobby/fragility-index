"""Scoring agents: Claude reads what's new for a sector and returns a 0-100 meter reading.

Each sector is a scheduled job that checks every 15 minutes. One run:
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
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import anthropic

from fragility_index.agents.assessment import MeterAssessment, change_line, check_assessment, level_for
from fragility_index.agents.evidence import (
    SECTORS,
    Snapshot,
    build_evidence,
    build_snapshot,
    collect_refs,
    diff,
    evidence_hash,
)
from fragility_index.agents.pricing import estimate_cost_usd
from fragility_index.agents.prompts import SYSTEM_PROMPT, build_user_message
from fragility_index.collectors.base import CollectResult, Collector, SkipRun
from fragility_index.config import get_float_setting, get_setting
from fragility_index.storage.database import (
    get_state,
    latest_score,
    save_score,
    save_state,
    spend_today_usd,
    utc_now,
)

log = logging.getLogger(__name__)

# If a safety filter declines a request (our cyber data is lists of exploitable flaws,
# which can trip one), the API re-runs it on a model Anthropic picks for that case.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TOKENS = 16000
CHECK_EVERY = timedelta(minutes=15)  # a free check; the model is only called on a change

# The fixed instructions, marked for caching. A cached prefix is reused by any call
# that starts within 5 minutes of the last one (meters scored in the same tick).
CACHED_SYSTEM = [{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}]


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
    (all current items count as new), e.g. after the scoring instructions change."""
    settings = settings or ScoringSettings.from_env()
    now = now or datetime.now(timezone.utc)
    today: date = now.date()

    snapshot = build_snapshot(conn, sector, today)
    state = get_state(conn, f"meter:{sector}")
    bookmark = set(state["keys"]) if state else None
    changes = diff(snapshot, None if rescore else bookmark, today)
    previous = latest_score(conn, sector)

    if not changes.any:
        decayed, reason = maybe_decay(conn, snapshot, previous, settings, now)
        if decayed:
            return decayed
        return CollectResult(records=0, new=0, note=f"no new evidence ({reason})", not_modified=True)

    if client is None and not has_credentials():
        raise SkipRun("no Anthropic credentials (set ANTHROPIC_API_KEY in .env or run `ant auth login`)")

    spent = spend_today_usd(conn)
    if spent >= settings.daily_budget_usd:
        raise SkipRun(f"daily budget reached (${spent:.2f} of ${settings.daily_budget_usd:.2f})")

    evidence = build_evidence(conn, snapshot, changes, today)
    if rescore:
        evidence["rescore_after_instruction_change"] = True
    client = client or anthropic.Anthropic()
    try:
        response = client.beta.messages.parse(
            model=settings.model,
            max_tokens=MAX_TOKENS,
            system=CACHED_SYSTEM,
            messages=[{
                "role": "user",
                "content": build_user_message(sector, evidence, dict(previous) if previous else None,
                                              rescore=rescore),
            }],
            output_format=MeterAssessment,
            output_config={"effort": settings.effort},
            betas=[FALLBACK_BETA],
            fallbacks="default",
        )
    except anthropic.AuthenticationError:
        raise RuntimeError("Anthropic rejected the credentials; check the key or sign in again") from None
    except anthropic.PermissionDeniedError as exc:
        raise RuntimeError(f"Anthropic denied the request: {exc.message}") from None

    if response.stop_reason == "refusal":
        category = getattr(getattr(response, "stop_details", None), "category", None)
        raise RuntimeError(f"Claude declined to score {sector} even after fallback (category: {category})")
    if response.stop_reason == "max_tokens":
        raise RuntimeError("answer was cut off at max_tokens")
    assessment: MeterAssessment | None = response.parsed_output
    if assessment is None:
        raise RuntimeError("response contained no structured answer")

    previous_score = previous["score"] if previous else None
    warnings = check_assessment(assessment, collect_refs(evidence), previous_score)
    change = change_line(assessment.score, previous_score)
    fallback = fallback_details(response)
    served_model = (fallback and fallback["fallback_model"]) or getattr(response, "model", None) or settings.model
    # If a fallback ran, price everything at the more expensive of the two models.
    cost = max(
        estimate_cost_usd(settings.model, response.usage),
        estimate_cost_usd(served_model, response.usage),
    )
    usage = response.usage
    input_tokens = getattr(usage, "input_tokens", 0) or 0
    output_tokens = getattr(usage, "output_tokens", 0) or 0
    cache_read = getattr(usage, "cache_read_input_tokens", 0) or 0
    cache_write = getattr(usage, "cache_creation_input_tokens", 0) or 0
    level = level_for(assessment.score)

    save_score(conn, {
        "sector": sector,
        "scored_at": utc_now(),
        "score": assessment.score,
        "level": level,
        "headline": assessment.headline,
        "explanation": assessment.explanation,
        "change_text": change,
        "confidence": assessment.confidence,
        "drivers_json": json.dumps([d.model_dump() for d in assessment.drivers]),
        "data_gaps_json": json.dumps(assessment.data_gaps),
        "warnings_json": json.dumps(warnings),
        "evidence_json": json.dumps(evidence, sort_keys=True),
        "evidence_hash": evidence_hash(evidence),
        "model": served_model,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_tokens": cache_read,
        "cache_write_tokens": cache_write,
        "cost_usd": cost,
        # A fallback score counts at full weight; it is labeled, never discounted.
        "scored_by": "fallback" if fallback else "primary",
        "fallback_model": fallback["fallback_model"] if fallback else None,
        "refusal_stop_reason": fallback["refusal_stop_reason"] if fallback else None,
        "refusal_category": fallback["refusal_category"] if fallback else None,
        "refusal_message": fallback["refusal_message"] if fallback else None,
    })
    # Move the bookmark only after a score is saved, so a failed call is retried.
    save_state(conn, f"meter:{sector}", {"keys": sorted(snapshot.items)})

    log.info(
        "score_%s: cost $%.4f (model %s; tokens: %d input, %d output, %d cache read, %d cache write; "
        "%d new, %d ended)",
        sector, cost, served_model, input_tokens, output_tokens, cache_read, cache_write,
        len(changes.added), len(changes.removed),
    )
    if fallback:
        log.warning(
            "score_%s: primary %s refused (stop reason: %s, category: %s); scored by fallback %s",
            sector,
            fallback["primary_model"] or settings.model,
            fallback["refusal_stop_reason"],
            fallback["refusal_category"] or "none given",
            fallback["fallback_model"],
        )
    for warning in warnings:
        log.warning("score_%s: %s", sector, warning)

    note = (f"{assessment.score} ({level}, {assessment.confidence} confidence; {change}): "
            f"{assessment.headline} [~${cost:.3f}")
    note += f", scored by fallback {fallback['fallback_model']}]" if fallback else "]"
    return CollectResult(records=1, new=1, note=note)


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

"""Scoring agents: Claude reads a sector's evidence and returns a 0-100 meter reading.

Each sector is a scheduled job, like a collector. One run:
  1. builds the evidence and its fingerprint
  2. stops if the evidence hasn't changed since the last score    (free)
  3. skips if no Anthropic credentials are configured             (free)
  4. skips if today's spending cap is reached                     (free)
  5. asks Claude, with a server-side fallback in case of a refusal
  6. checks the answer against the evidence, then saves it

Settings (in .env, all optional): SCORING_MODEL, SCORING_EFFORT,
SCORING_INTERVAL_HOURS, SCORING_DAILY_BUDGET_USD.

Run one by hand:  python -m fragility_index.scheduler --only score_cyber
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import anthropic

from fragility_index.agents.assessment import MeterAssessment, check_assessment, level_for
from fragility_index.agents.evidence import BUILDERS, build_evidence, collect_refs, evidence_hash
from fragility_index.agents.pricing import estimate_cost_usd
from fragility_index.agents.prompts import SYSTEM_PROMPT, build_user_message
from fragility_index.collectors.base import CollectResult, Collector, SkipRun
from fragility_index.config import get_float_setting, get_setting
from fragility_index.storage.database import latest_score, save_score, spend_today_usd, utc_now

log = logging.getLogger(__name__)

# If a safety filter declines a request (our cyber data is lists of exploitable flaws,
# which can trip one), the API re-runs it on a model Anthropic picks for that case.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TOKENS = 16000


@dataclass(frozen=True)
class ScoringSettings:
    model: str
    effort: str
    interval_hours: float
    daily_budget_usd: float

    @classmethod
    def from_env(cls) -> ScoringSettings:
        return cls(
            model=get_setting("SCORING_MODEL", "claude-opus-5-5"),
            effort=get_setting("SCORING_EFFORT", "medium"),
            interval_hours=get_float_setting("SCORING_INTERVAL_HOURS", 3.0),
            daily_budget_usd=get_float_setting("SCORING_DAILY_BUDGET_USD", 3.00),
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


def score_sector(
    conn: sqlite3.Connection,
    sector: str,
    *,
    client: Any = None,
    settings: ScoringSettings | None = None,
) -> CollectResult:
    settings = settings or ScoringSettings.from_env()
    evidence = build_evidence(conn, sector)
    fingerprint = evidence_hash(evidence)

    previous = latest_score(conn, sector)
    if previous is not None and previous["evidence_hash"] == fingerprint:
        return CollectResult(records=0, new=0, note="evidence unchanged", not_modified=True)

    if client is None and not has_credentials():
        raise SkipRun("no Anthropic credentials (set ANTHROPIC_API_KEY in .env or run `ant auth login`)")

    spent = spend_today_usd(conn)
    if spent >= settings.daily_budget_usd:
        raise SkipRun(f"daily budget reached (${spent:.2f} of ${settings.daily_budget_usd:.2f})")

    client = client or anthropic.Anthropic()
    try:
        response = client.beta.messages.parse(
            model=settings.model,
            max_tokens=MAX_TOKENS,
            system=SYSTEM_PROMPT,
            messages=[{
                "role": "user",
                "content": build_user_message(sector, evidence, dict(previous) if previous else None),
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

    warnings = check_assessment(assessment, collect_refs(evidence))
    fallback = fallback_details(response)
    served_model = (fallback and fallback["fallback_model"]) or getattr(response, "model", None) or settings.model
    # If a fallback ran, price everything at the more expensive of the two models.
    cost = max(
        estimate_cost_usd(settings.model, response.usage),
        estimate_cost_usd(served_model, response.usage),
    )
    level = level_for(assessment.score)

    save_score(conn, {
        "sector": sector,
        "scored_at": utc_now(),
        "score": assessment.score,
        "level": level,
        "headline": assessment.headline,
        "explanation": assessment.explanation,
        "confidence": assessment.confidence,
        "drivers_json": json.dumps([d.model_dump() for d in assessment.drivers]),
        "data_gaps_json": json.dumps(assessment.data_gaps),
        "warnings_json": json.dumps(warnings),
        "evidence_json": json.dumps(evidence, sort_keys=True),
        "evidence_hash": fingerprint,
        "model": served_model,
        "input_tokens": getattr(response.usage, "input_tokens", None),
        "output_tokens": getattr(response.usage, "output_tokens", None),
        "cost_usd": cost,
        # A fallback score counts at full weight; it is labeled, never discounted.
        "scored_by": "fallback" if fallback else "primary",
        "fallback_model": fallback["fallback_model"] if fallback else None,
        "refusal_stop_reason": fallback["refusal_stop_reason"] if fallback else None,
        "refusal_category": fallback["refusal_category"] if fallback else None,
        "refusal_message": fallback["refusal_message"] if fallback else None,
    })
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

    note = f"{assessment.score} ({level}, {assessment.confidence} confidence): {assessment.headline} [~${cost:.3f}"
    note += f", scored by fallback {fallback['fallback_model']}]" if fallback else "]"
    return CollectResult(records=1, new=1, note=note)


def make_scorer(sector: str) -> Collector:
    settings = ScoringSettings.from_env()
    return Collector(
        name=f"score_{sector}",
        description=f"AI scoring agent for the {sector.replace('_', ' ')} meter",
        interval=timedelta(hours=settings.interval_hours),
        collect=lambda conn: score_sector(conn, sector),
    )


ALL_SCORERS: list[Collector] = [make_scorer(sector) for sector in BUILDERS]

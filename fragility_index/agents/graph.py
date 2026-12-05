"""The scoring pipeline as a LangGraph graph (spec section 9.4).

How it fits together, in plain words:
  - State (MeterState) is the shared notebook for one meter's run. Each node reads it
    and returns only the fields it filled in; LangGraph merges them in.
  - Runtime context (ScoringContext) holds the fixed tools for the run: database
    connection, Anthropic client, settings. Nodes use them but never change them.
  - Edges say what runs next. Conditional edges are the decision points.

    START -> tagger --(nothing new)--> decay -> END
               |
               +--(something new)--> context --(credentials and budget ok)--> analyst
                                                                               |
                                    END <- save <- guardrail <-----------------+

  tagger     snapshot, diff against the bookmark, labels (code rules, no model)
  decay      quiet-day decay or stop (code, $0)
  context    new items, previous score, baselines, other meters' state (code), and
             memory: similar past items for each new item. Always logged. Sent to
             the model only with MEMORY_IN_PROMPT on: past records as citable
             `memory:` refs, prior assessments in their own uncitable block. The
             saved evidence (and its hash and the bookmark) never includes memory.
  analyst    the Claude call: cached prompt, server-side fallback, structured output
  guardrail  citation, wording and claim checks; code writes the change line
  save       store the score and its cost, log, move the bookmark

The cluster watcher (later) goes between the budget check and the analyst; see
build_scoring_graph.

See the graph:  python -m fragility_index.agents.graph   (prints a Mermaid diagram)
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Any, TypedDict

import anthropic
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime

from fragility_index.agents import scoring
from fragility_index.agents.assessment import MeterAssessment, change_line, check_assessment, level_for
from fragility_index.agents.evidence import (
    SECTORS,
    Changes,
    Snapshot,
    build_evidence,
    build_snapshot,
    collect_refs,
    diff,
    evidence_hash,
)
from fragility_index.agents.guardrails import check_claims, check_memory_claims
from fragility_index.agents.pricing import estimate_cost_usd
from fragility_index.agents.prompts import build_user_message
from fragility_index.agents.tagger import tag_items
from fragility_index.collectors.base import CollectResult, SkipRun
from fragility_index.memory.retrieve import MemorySettings, memory_for_prompt, shadow_retrieve
from fragility_index.storage.database import (
    get_state,
    latest_score,
    save_score,
    save_state,
    spend_today_usd,
    utc_now,
)

# Same logger name as before the graph existed, so log output and filters are unchanged.
log = logging.getLogger("fragility_index.agents.scoring")


@dataclass
class ScoringContext:
    """Fixed for one run; nodes read these but never change them."""

    conn: sqlite3.Connection
    settings: scoring.ScoringSettings
    client: Any = None  # None: create a real Anthropic client when the analyst runs
    embedder: Any = None  # None: the local embedding model, loaded only if needed


class MeterState(TypedDict, total=False):
    # Input
    sector: str
    now: datetime
    rescore: bool
    # tagger
    snapshot: Snapshot
    changes: Changes
    tags: dict[str, dict[str, Any]]  # item key -> {sector, severity, location, ...}
    untagged: list[str]  # keys the rules couldn't place (a cheap model goes here later)
    # context
    previous: sqlite3.Row | None
    other_meters: dict[str, dict[str, Any]]  # collected, NOT sent to the model yet
    evidence: dict[str, Any]
    memory: dict[str, Any] | None  # retrieval summary (always logged)
    memory_on: bool  # MEMORY_IN_PROMPT: memory guide in the system prompt, memory in the message
    memory_prompt: dict[str, Any] | None  # what the model is sent: past_items, prior_assessments
    # analyst
    response: Any
    assessment: MeterAssessment
    fallback: dict[str, Any] | None
    # guardrail
    warnings: list[str]
    change_text: str
    needs_review: bool  # for the review queue, once it exists
    # decay / save
    result: CollectResult


# --- Nodes ---------------------------------------------------------------------------


def tagger(state: MeterState, runtime: Runtime[ScoringContext]) -> dict[str, Any]:
    """What's in the sector now, what changed since the bookmark, and labels for the new items."""
    conn = runtime.context.conn
    sector = state["sector"]
    today = state["now"].date()
    snapshot = build_snapshot(conn, sector, today)
    saved = get_state(conn, f"meter:{sector}")
    bookmark = set(saved["keys"]) if saved else None
    changes = diff(snapshot, None if state.get("rescore") else bookmark, today)
    tags, untagged = tag_items(snapshot, changes.added)
    return {"snapshot": snapshot, "changes": changes, "tags": tags, "untagged": untagged}


def decay(state: MeterState, runtime: Runtime[ScoringContext]) -> dict[str, Any]:
    """Nothing meaningful changed: ease toward normal after a quiet day, or just stop."""
    conn = runtime.context.conn
    previous = latest_score(conn, state["sector"])
    decayed, reason = scoring.maybe_decay(conn, state["snapshot"], previous, runtime.context.settings, state["now"])
    if decayed:
        return {"result": decayed}
    return {"result": CollectResult(records=0, new=0, note=f"no new evidence ({reason})", not_modified=True)}


def context(state: MeterState, runtime: Runtime[ScoringContext]) -> dict[str, Any]:
    """Gather what the analyst needs: the new items with baselines, and the previous score."""
    conn = runtime.context.conn
    sector = state["sector"]
    evidence = build_evidence(conn, state["snapshot"], state["changes"], state["now"].date())
    if state.get("rescore"):
        evidence["rescore_after_instruction_change"] = True
    others = {}
    for other in SECTORS:
        row = latest_score(conn, other) if other != sector else None
        if row is not None:
            others[other] = {"score": row["score"], "level": row["level"], "scored_at": row["scored_at"]}
    previous = latest_score(conn, sector)
    wanted = MemorySettings.from_env().in_prompt
    memory = _shadow_memory(state, runtime, evidence, previous, sent=wanted)
    # On only if retrieval actually ran: with no index, or after a failure, the meter is
    # scored exactly as it was before memory existed (old prompt, no memory guide).
    memory_on = wanted and memory is not None
    memory_prompt = memory_for_prompt(memory["match_list"]) if memory_on else None
    return {"previous": previous, "evidence": evidence, "other_meters": others,
            "memory": memory, "memory_on": memory_on, "memory_prompt": memory_prompt}


def _shadow_memory(state: MeterState, runtime: Runtime[ScoringContext], evidence: dict[str, Any],
                   previous: sqlite3.Row | None, sent: bool = False) -> dict[str, Any] | None:
    """Memory in shadow mode: look up and log similar past items. Reads the evidence,
    never changes it. Optional: any failure is logged and scoring carries on."""
    try:
        all_new = [state["snapshot"].items[k] for k in state["changes"].added if k in state["snapshot"].items]
        return shadow_retrieve(runtime.context.conn, state["sector"], evidence, all_new,
                               previous["id"] if previous is not None else None,
                               embedder=runtime.context.embedder, now=state["now"], sent=sent)
    except Exception as exc:  # memory must never stop a score
        logging.getLogger("fragility_index.memory").warning(
            "memory_%s: shadow retrieval failed (%s: %s); scoring unaffected",
            state["sector"], type(exc).__name__, exc)
        return None


def analyst(state: MeterState, runtime: Runtime[ScoringContext]) -> dict[str, Any]:
    """Ask Claude for the meter reading. All model-specific code stays in this node."""
    settings = runtime.context.settings
    sector = state["sector"]
    previous = state["previous"]
    client = runtime.context.client or anthropic.Anthropic()
    try:
        response = client.beta.messages.parse(
            model=settings.model,
            max_tokens=scoring.MAX_TOKENS,
            system=scoring.CACHED_SYSTEM_WITH_MEMORY if state.get("memory_on") else scoring.CACHED_SYSTEM,
            messages=[{
                "role": "user",
                "content": build_user_message(sector, state["evidence"], dict(previous) if previous else None,
                                              rescore=bool(state.get("rescore")),
                                              memory=state.get("memory_prompt") if state.get("memory_on") else None),
            }],
            output_format=MeterAssessment,
            output_config={"effort": settings.effort},
            betas=[scoring.FALLBACK_BETA],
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
    return {"response": response, "assessment": assessment, "fallback": scoring.fallback_details(response)}


def guardrail(state: MeterState, runtime: Runtime[ScoringContext]) -> dict[str, Any]:
    """Check the answer in code. Warnings never block the score; they mark it for review."""
    assessment = state["assessment"]
    evidence = state["evidence"]
    memory = state.get("memory_prompt") if state.get("memory_on") else None
    if memory and memory.get("past_items"):  # past records are citable too
        evidence = {**evidence, "memory_past_items": {"items": memory["past_items"]}}
    previous_score = state["previous"]["score"] if state["previous"] else None
    warnings = check_assessment(assessment, collect_refs(evidence), previous_score)
    warnings += check_claims(assessment, evidence)
    if state.get("memory_on"):
        warnings += check_memory_claims(assessment)
    return {
        "warnings": warnings,
        "change_text": change_line(assessment.score, previous_score),
        "needs_review": bool(warnings),
    }


def save(state: MeterState, runtime: Runtime[ScoringContext]) -> dict[str, Any]:
    """Store the score with its cost, then move the bookmark."""
    conn = runtime.context.conn
    settings = runtime.context.settings
    sector = state["sector"]
    assessment = state["assessment"]
    response = state["response"]
    fallback = state["fallback"]
    evidence = state["evidence"]
    warnings = state["warnings"]
    change = state["change_text"]
    changes = state["changes"]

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
        "memory_json": json.dumps(state["memory_prompt"], sort_keys=True)
        if state.get("memory_on") and state.get("memory_prompt") else None,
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
    save_state(conn, f"meter:{sector}", {"keys": sorted(state["snapshot"].items)})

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
    if state.get("needs_review"):
        log.info("score_%s: marked for review (%d warnings)", sector, len(warnings))

    note = (f"{assessment.score} ({level}, {assessment.confidence} confidence; {change}): "
            f"{assessment.headline} [~${cost:.3f}")
    note += f", scored by fallback {fallback['fallback_model']}]" if fallback else "]"
    return {"result": CollectResult(records=1, new=1, note=note)}


# --- Decisions (conditional edges) ---------------------------------------------------


def after_tagger(state: MeterState) -> str:
    """Only spend on the model when the evidence meaningfully changed."""
    return "context" if state["changes"].any else "decay"


def budget_gate(state: MeterState, runtime: Runtime[ScoringContext]) -> str:
    """Stop before the paid call if there are no credentials or today's cap is reached.
    Raises SkipRun, which the scheduler records as a skipped run (as before)."""
    if runtime.context.client is None and not scoring.has_credentials():
        raise SkipRun("no Anthropic credentials (set ANTHROPIC_API_KEY in .env or run `ant auth login`)")
    settings = runtime.context.settings
    spent = spend_today_usd(runtime.context.conn)
    if spent >= settings.daily_budget_usd:
        raise SkipRun(f"daily budget reached (${spent:.2f} of ${settings.daily_budget_usd:.2f})")
    return "analyst"


# --- Wiring --------------------------------------------------------------------------


def build_scoring_graph():
    graph = StateGraph(MeterState, context_schema=ScoringContext)
    graph.add_node("tagger", tagger)
    graph.add_node("decay", decay)
    graph.add_node("context", context)
    graph.add_node("analyst", analyst)
    graph.add_node("guardrail", guardrail)
    graph.add_node("save", save)

    graph.add_edge(START, "tagger")
    graph.add_conditional_edges("tagger", after_tagger, ["context", "decay"])
    graph.add_edge("decay", END)
    # Cluster watcher (later): add the node, point the gate at it, and edge it to "analyst".
    graph.add_conditional_edges("context", budget_gate, ["analyst"])
    graph.add_edge("analyst", "guardrail")
    graph.add_edge("guardrail", "save")
    graph.add_edge("save", END)
    return graph.compile()


SCORING_GRAPH = build_scoring_graph()


def run_scoring(conn: sqlite3.Connection, sector: str, *, client: Any, settings: scoring.ScoringSettings,
                now: datetime, rescore: bool, embedder: Any = None) -> MeterState:
    """Run the graph for one meter and return its final state."""
    return SCORING_GRAPH.invoke(
        {"sector": sector, "now": now, "rescore": rescore},
        context=ScoringContext(conn=conn, settings=settings, client=client, embedder=embedder),
    )


if __name__ == "__main__":
    print(SCORING_GRAPH.get_graph().draw_mermaid())

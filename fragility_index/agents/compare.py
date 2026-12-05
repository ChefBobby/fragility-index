"""With/without-memory comparison (scheduler --compare-memory). Paid, run by hand.

For each meter, the evidence is built once, the way a rescore builds it (all current
items count as new). Then Claude is asked RUNS times WITHOUT memory (today's live setup:
the old system prompt, no memory) and RUNS times WITH it (memory guide in the system
prompt, past records and prior assessments in the message). Two runs of each separate a
memory effect from ordinary run-to-run variation.

The graph's own nodes do the work (tagger, context, analyst, guardrail), but the save
node never runs: results go to memory_comparisons only. No meter moves, no bookmark
moves. Costs count toward the daily budget, and the budget is checked before each call.

Calls are ordered without-run-1 for every meter, then without-run-2, then the same
with memory, so each system prompt's cache entry is reused within its 5 minutes.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

from fragility_index.agents import scoring
from fragility_index.agents.assessment import level_for
from fragility_index.agents.graph import ScoringContext, analyst, context, guardrail, tagger
from fragility_index.agents.pricing import estimate_cost_usd
from fragility_index.collectors.base import SkipRun
from fragility_index.memory.retrieve import MEMORY_REF_PREFIX, memory_for_prompt
from fragility_index.storage.database import spend_today_usd, utc_now

log = logging.getLogger("fragility_index.agents.compare")

VARIANTS = ("without", "with")


def compare_memory(conn: sqlite3.Connection, sectors: list[str], *, client: Any = None,
                   settings: scoring.ScoringSettings | None = None, runs: int = 2, embedder: Any = None,
                   now: datetime | None = None) -> str:
    """Run the comparison and return its batch id (for print_comparison)."""
    settings = settings or scoring.ScoringSettings.from_env()
    if client is None and not scoring.has_credentials():
        raise SkipRun("no Anthropic credentials")
    now = now or datetime.now(timezone.utc)
    batch = utc_now()
    runtime = SimpleNamespace(context=ScoringContext(conn=conn, settings=settings, client=client, embedder=embedder))

    prepared: dict[str, dict[str, Any]] = {}
    for sector in sectors:
        state: dict[str, Any] = {"sector": sector, "now": now, "rescore": True}
        state.update(tagger(state, runtime))
        state.update(context(state, runtime))
        matches = state["memory"]["match_list"] if state.get("memory") else []
        state["memory_prompt_for_compare"] = memory_for_prompt(matches)
        prepared[sector] = state

    for variant in VARIANTS:
        for run in range(1, runs + 1):
            for sector in sectors:
                spent = spend_today_usd(conn)
                if spent >= settings.daily_budget_usd:
                    raise SkipRun(f"daily budget reached (${spent:.2f} of ${settings.daily_budget_usd:.2f}); "
                                  f"comparison {batch} is incomplete")
                base = prepared[sector]
                state = {**base, "memory_on": variant == "with",
                         "memory_prompt": base["memory_prompt_for_compare"] if variant == "with" else None}
                state.update(analyst(state, runtime))
                state.update(guardrail(state, runtime))
                _save(conn, batch, sector, variant, run, state, settings)
    return batch


def _save(conn: sqlite3.Connection, batch: str, sector: str, variant: str, run: int,
          state: dict[str, Any], settings: scoring.ScoringSettings) -> None:
    a, response, fallback = state["assessment"], state["response"], state["fallback"]
    served = (fallback and fallback["fallback_model"]) or getattr(response, "model", None) or settings.model
    usage = response.usage
    cost = max(estimate_cost_usd(settings.model, usage), estimate_cost_usd(served, usage))
    cited = sum(r.startswith(MEMORY_REF_PREFIX) for d in a.drivers for r in d.evidence_refs)
    with conn:
        conn.execute(
            "INSERT INTO memory_comparisons (batch, sector, variant, run, scored_at, score, level, confidence, "
            "headline, explanation, drivers_json, warnings_json, memory_json, memory_refs_cited, model, "
            "input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, cost_usd) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (batch, sector, variant, run, utc_now(), a.score, level_for(a.score), a.confidence, a.headline,
             a.explanation, json.dumps([d.model_dump() for d in a.drivers]), json.dumps(state["warnings"]),
             json.dumps(state["memory_prompt"], sort_keys=True) if state["memory_prompt"] else None, cited, served,
             getattr(usage, "input_tokens", 0) or 0, getattr(usage, "output_tokens", 0) or 0,
             getattr(usage, "cache_read_input_tokens", 0) or 0, getattr(usage, "cache_creation_input_tokens", 0) or 0,
             cost),
        )
    log.info("compare %s %s run %d: %d (%s) [~$%.4f]", sector, variant, run, a.score, a.confidence, cost)


def comparison_lines(conn: sqlite3.Connection, batch: str | None = None) -> list[str]:
    """The comparison as a table, then each run's headline and any warnings."""
    batch = batch or conn.execute("SELECT MAX(batch) FROM memory_comparisons").fetchone()[0]
    if batch is None:
        return ["No comparison run yet: python -m fragility_index.scheduler --compare-memory"]
    rows = conn.execute("SELECT * FROM memory_comparisons WHERE batch = ? ORDER BY sector, variant DESC, run",
                        (batch,)).fetchall()
    by_sector: dict[str, dict[str, list[sqlite3.Row]]] = {}
    for r in rows:
        by_sector.setdefault(r["sector"], {}).setdefault(r["variant"], []).append(r)

    lines = [f"MEMORY COMPARISON {batch}  (nothing here is a live score)", "",
             f"{'METER':<17} {'WITHOUT':>11} {'WITH':>11}  {'MEMORY SENT':<22} {'CITED':>5} {'WARN w/o':>8} "
             f"{'WARN with':>9}"]
    for sector, variants in by_sector.items():
        wo, wi = variants.get("without", []), variants.get("with", [])
        sent = json.loads(wi[0]["memory_json"]) if wi and wi[0]["memory_json"] else {}
        past, prior = len(sent.get("past_items", [])), len(sent.get("prior_assessments", []))
        lines.append(
            f"{sector:<17} {' / '.join(str(r['score']) for r in wo):>11} {' / '.join(str(r['score']) for r in wi):>11}"
            f"  {f'{past} past, {prior} prior':<22} {sum(r['memory_refs_cited'] for r in wi):>5} "
            f"{sum(len(json.loads(r['warnings_json'])) for r in wo):>8} "
            f"{sum(len(json.loads(r['warnings_json'])) for r in wi):>9}")
    total = sum(r["cost_usd"] or 0 for r in rows)
    lines += ["", f"{len(rows)} calls, ~${total:.3f}. Scores are run 1 / run 2.", ""]
    for sector, variants in by_sector.items():
        lines.append(sector.upper())
        for variant in ("without", "with"):
            for r in variants.get(variant, []):
                lines.append(f"  {variant:<7} {r['run']}: {r['score']:>3} ({r['confidence']}) {r['headline']}")
                for w in json.loads(r["warnings_json"]):
                    lines.append(f"             warning: {w}")
        lines.append("")
    return lines

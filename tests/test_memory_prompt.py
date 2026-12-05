"""Memory in the prompt (MEMORY_IN_PROMPT): what the model is sent, the prior-assessment
rule, the history-alone limit, and the with/without comparison. All free."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from helpers import SETTINGS, TODAY, FakeClient, FakeEmbedder, add_kev, mark_sources_fresh

from fragility_index.agents import scoring
from fragility_index.agents.assessment import Driver, MeterAssessment
from fragility_index.agents.compare import compare_memory, comparison_lines
from fragility_index.agents.graph import run_scoring
from fragility_index.agents.guardrails import check_memory_claims
from fragility_index.agents.prompts import PRIOR_ASSESSMENTS_NOTE, SYSTEM_PROMPT, build_user_message
from fragility_index.memory.indexer import index_memory
from fragility_index.storage.database import connect, get_state, save_score, spend_today_usd


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


@pytest.fixture
def emb():
    return FakeEmbedder()


@pytest.fixture
def memory_on(monkeypatch):
    monkeypatch.setenv("MEMORY_IN_PROMPT", "1")


def old_assessment(conn, scored_at="2020-01-02T00:00:00+00:00"):
    return save_score(conn, {
        "sector": "cyber", "scored_at": scored_at, "score": 35, "level": "guarded",
        "headline": "Siemens SIMATIC flaw CVE-2099-0200 under attack", "explanation": "CVE-2099-0200 exploited.",
        "confidence": "medium", "drivers_json": json.dumps([{"finding": "f", "evidence_refs": [], "effect": "raises"}]),
        "data_gaps_json": "[]", "warnings_json": "[]", "evidence_json": "{}", "evidence_hash": "x", "model": "m",
        "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0,
    })


def setup_cyber(conn, emb):
    """An old Siemens SIMATIC KEV entry (same product), an old assessment that names the
    new CVE, a later score (the meter's latest, never offered), and one new KEV entry."""
    mark_sources_fresh(conn)
    add_kev(conn, "CVE-2099-0100", vendor="Siemens", product="SIMATIC", added="2020-01-01")
    prior = old_assessment(conn)
    old_assessment(conn, scored_at="2020-01-03T00:00:00+00:00")  # latest score: excluded
    add_kev(conn, "CVE-2099-0200", vendor="Siemens", product="SIMATIC", added=TODAY)
    index_memory(conn, emb)
    return prior


def run(conn, emb, client=None, rescore=False):
    client = client or FakeClient()
    state = run_scoring(conn, "cyber", client=client, settings=SETTINGS, now=datetime.now(timezone.utc),
                        rescore=rescore, embedder=emb)
    return state, client


def answer(refs, effect="raises", headline="Siemens flaw under attack", finding="A Siemens flaw is exploited."):
    return MeterAssessment(score=30, headline=headline, explanation="Explanation.",
                           drivers=[Driver(finding=finding, evidence_refs=refs, effect=effect)],
                           confidence="medium", data_gaps=[])


# --- Switch ------------------------------------------------------------------------------


def test_memory_is_on_by_default():
    from fragility_index.memory.retrieve import MemorySettings
    assert MemorySettings().in_prompt is True


def test_without_an_index_the_meter_scores_exactly_as_before(conn, emb):
    mark_sources_fresh(conn)
    add_kev(conn, "CVE-2099-0200", added=TODAY)  # memory never indexed
    state, client = run(conn, emb)
    assert state["memory_on"] is False
    assert client.requests[0]["system"] == scoring.CACHED_SYSTEM


def test_shadow_mode_sends_nothing(conn, emb, monkeypatch):
    monkeypatch.setenv("MEMORY_IN_PROMPT", "0")
    setup_cyber(conn, emb)
    state, client = run(conn, emb)
    request = client.requests[0]
    assert request["system"] == scoring.CACHED_SYSTEM
    assert "memory" not in request["messages"][0]["content"]
    assert state["memory"]["matches"] >= 1  # still found and logged (shadow)
    row = conn.execute("SELECT memory_json FROM meter_scores ORDER BY id DESC LIMIT 1").fetchone()
    assert row["memory_json"] is None


def test_without_memory_the_message_is_exactly_as_before():
    evidence = {"sector": "cyber", "new_since_last_score": []}
    assert build_user_message("cyber", evidence, None) == build_user_message("cyber", evidence, None, memory=None)
    assert "<prior_assessments>" not in build_user_message("cyber", evidence, None)


# --- On -----------------------------------------------------------------------------------


def test_past_records_go_in_the_evidence_and_prior_assessments_after_it(conn, emb, memory_on):
    setup_cyber(conn, emb)
    state, client = run(conn, emb)
    request = client.requests[0]
    assert request["system"] == scoring.CACHED_SYSTEM_WITH_MEMORY
    assert request["system"][0]["text"].startswith(SYSTEM_PROMPT)  # same guide, plus the memory section

    content = request["messages"][0]["content"]
    evidence = client.evidence()
    refs = [i["ref"] for i in evidence["memory_past_items"]["items"]]
    assert refs == ["memory:kev:CVE-2099-0100"]
    assert evidence["memory_past_items"]["items"][0]["match"] == "same product"

    after = content.split("</evidence>")[1]
    assert "<prior_assessments>" in after and PRIOR_ASSESSMENTS_NOTE in after
    assert "Siemens SIMATIC flaw CVE-2099-0200 under attack" in after
    assert "assessment:" not in content  # prior assessments carry no ref to cite


def test_saved_evidence_stays_the_same_and_memory_is_recorded_separately(conn, emb, memory_on):
    setup_cyber(conn, emb)
    state, _ = run(conn, emb)
    row = conn.execute("SELECT evidence_json, memory_json FROM meter_scores ORDER BY id DESC LIMIT 1").fetchone()
    assert "memory" not in row["evidence_json"]  # hash and bookmark unaffected
    sent = json.loads(row["memory_json"])
    assert len(sent["past_items"]) == 1 and len(sent["prior_assessments"]) == 1


def test_citing_a_past_record_is_allowed(conn, emb, memory_on):
    setup_cyber(conn, emb)
    client = FakeClient(result=answer(["kev:CVE-2099-0200", "memory:kev:CVE-2099-0100"]))
    state, _ = run(conn, emb, client)
    assert not any("not in the evidence" in w for w in state["warnings"])
    assert not any("history alone" in w for w in state["warnings"])


def test_citing_a_prior_assessment_warns_and_marks_for_review(conn, emb, memory_on):
    prior = setup_cyber(conn, emb)
    client = FakeClient(result=answer(["kev:CVE-2099-0200", f"memory:assessment:{prior}"]))
    state, _ = run(conn, emb, client)
    assert any("cites a prior assessment" in w for w in state["warnings"])
    assert state["needs_review"]
    assert conn.execute("SELECT COUNT(*) FROM meter_scores").fetchone()[0] == 3  # still saved (warn, not reject)


def test_raising_the_score_on_history_alone_warns(conn, emb, memory_on):
    setup_cyber(conn, emb)
    state, _ = run(conn, emb, FakeClient(result=answer(["memory:kev:CVE-2099-0100"])))
    assert any("history alone" in w for w in state["warnings"])


def test_history_that_lowers_the_score_is_fine():
    assert check_memory_claims(answer(["memory:kev:CVE-2099-0100"], effect="lowers")) == []


@pytest.mark.parametrize("text, warns", [
    ("As previously assessed, the flaw is serious.", True),
    ("This is consistent with our earlier assessment.", True),
    ("Past judgments called this routine.", True),
    ("We are not relying on past judgments here.", False),
    ("The flaw was previously exploited in 2022, per a past record.", False),
])
def test_relying_on_a_prior_assessment_in_words_warns(text, warns):
    found = check_memory_claims(answer(["kev:CVE-2099-0200"], finding=text))
    assert bool(found) is warns


def test_memory_checks_only_run_when_memory_is_sent(conn, emb, monkeypatch):
    monkeypatch.setenv("MEMORY_IN_PROMPT", "0")
    setup_cyber(conn, emb)
    state, _ = run(conn, emb, FakeClient(result=answer(["kev:CVE-2099-0200"], finding="As previously assessed, x.")))
    assert not any("prior assessment" in w for w in state["warnings"])


# --- Comparison ---------------------------------------------------------------------------


def test_comparison_runs_both_variants_twice_and_changes_no_live_score(conn, emb):
    setup_cyber(conn, emb)
    client = FakeClient()
    scores_before = conn.execute("SELECT COUNT(*) FROM meter_scores").fetchone()[0]
    batch = compare_memory(conn, ["cyber"], client=client, settings=SETTINGS, runs=2, embedder=emb)

    assert client.calls == 4
    systems = [r["system"] for r in client.requests]
    assert systems == [scoring.CACHED_SYSTEM] * 2 + [scoring.CACHED_SYSTEM_WITH_MEMORY] * 2
    assert all("memory_past_items" not in r["messages"][0]["content"] for r in client.requests[:2])
    assert all("memory_past_items" in r["messages"][0]["content"] for r in client.requests[2:])
    # Every run sees the same evidence (memory aside).
    bodies = {json.dumps({k: v for k, v in client.evidence(n).items() if k != "memory_past_items"}, sort_keys=True)
              for n in range(4)}
    assert len(bodies) == 1

    rows = conn.execute("SELECT variant, run FROM memory_comparisons WHERE batch = ?", (batch,)).fetchall()
    assert sorted((r[0], r[1]) for r in rows) == [("with", 1), ("with", 2), ("without", 1), ("without", 2)]
    assert conn.execute("SELECT COUNT(*) FROM meter_scores").fetchone()[0] == scores_before
    assert get_state(conn, "meter:cyber") is None  # bookmark untouched
    assert "cyber" in "\n".join(comparison_lines(conn, batch))


def test_comparison_costs_count_toward_the_daily_budget(conn, emb):
    setup_cyber(conn, emb)
    before = spend_today_usd(conn)
    compare_memory(conn, ["cyber"], client=FakeClient(), settings=SETTINGS, runs=1, embedder=emb)
    assert spend_today_usd(conn) > before


def test_comparison_stops_at_the_daily_budget(conn, emb):
    setup_cyber(conn, emb)
    broke = scoring.ScoringSettings(model=SETTINGS.model, effort="medium", daily_budget_usd=0.0)
    from fragility_index.collectors.base import SkipRun
    with pytest.raises(SkipRun):
        compare_memory(conn, ["cyber"], client=FakeClient(), settings=broke, runs=1, embedder=emb)

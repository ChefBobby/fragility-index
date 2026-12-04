"""The scoring pipeline as a LangGraph graph: shape, routes, tagger labels, and
proof that restructuring didn't change what the model is sent."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from helpers import SETTINGS, FakeClient, add_ics, add_kev, faa_snapshot, mark_sources_fresh

from fragility_index.agents import scoring
from fragility_index.agents.assessment import Driver, MeterAssessment
from fragility_index.agents.graph import SCORING_GRAPH, run_scoring
from fragility_index.agents.prompts import build_user_message
from fragility_index.agents.scoring import score_sector
from fragility_index.collectors.base import SkipRun
from fragility_index.storage.database import connect, latest_score, save_score


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


def run(conn, sector, client=None, **kwargs):
    return run_scoring(conn, sector, client=client or FakeClient(), settings=SETTINGS,
                       now=datetime.now(timezone.utc), rescore=kwargs.get("rescore", False))


def saved_row(sector, score, scored_at=None):
    return {
        "sector": sector, "scored_at": scored_at or datetime.now(timezone.utc).isoformat(), "score": score,
        "level": "guarded", "headline": f"{sector} headline", "explanation": "e", "confidence": "low",
        "drivers_json": "[]", "data_gaps_json": "[]", "warnings_json": "[]",
        "evidence_json": "{}", "evidence_hash": "x", "model": "m",
        "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0,
    }


# --- Shape -----------------------------------------------------------------------------


def test_graph_has_the_six_nodes_wired_in_order():
    g = SCORING_GRAPH.get_graph()
    assert set(g.nodes) == {"__start__", "tagger", "decay", "context", "analyst", "guardrail", "save", "__end__"}
    edges = {(e.source, e.target) for e in g.edges}
    assert edges == {
        ("__start__", "tagger"),
        ("tagger", "context"), ("tagger", "decay"),  # the "anything new?" decision
        ("decay", "__end__"),
        ("context", "analyst"),  # through the credentials and budget check
        ("analyst", "guardrail"), ("guardrail", "save"), ("save", "__end__"),
    }


def test_graph_can_be_drawn():
    diagram = SCORING_GRAPH.get_graph().draw_mermaid()
    for node in ("tagger", "decay", "context", "analyst", "guardrail", "save"):
        assert node in diagram


# --- Routes ----------------------------------------------------------------------------


def test_new_evidence_runs_the_full_path(conn):
    add_kev(conn, "CVE-2099-0001")
    mark_sources_fresh(conn)
    client = FakeClient()
    state = run(conn, "cyber", client)
    assert client.calls == 1
    assert state["result"].new == 1
    assert isinstance(state["warnings"], list)  # filled by the guardrail
    assert "needs_review" in state and "change_text" in state
    assert latest_score(conn, "cyber") is not None


def test_nothing_new_goes_to_decay_and_never_calls_the_model(conn):
    add_kev(conn, "CVE-2099-0001")
    mark_sources_fresh(conn)
    run(conn, "cyber")  # first score sets the bookmark
    client = FakeClient()
    state = run(conn, "cyber", client)
    assert client.calls == 0
    assert "assessment" not in state and "evidence" not in state
    assert state["result"].not_modified


def test_quiet_day_decay_runs_in_the_decay_node(conn):
    add_kev(conn, "CVE-2099-0001", added="2000-01-01")  # outside every window: no items at all
    mark_sources_fresh(conn)
    run(conn, "cyber")  # first score sets an empty bookmark
    old = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat(timespec="seconds")
    conn.execute("UPDATE meter_scores SET scored_at = ?, score = 40", (old,))
    conn.commit()
    state = run(conn, "cyber")
    # 40 eased 25% of the way toward 10 is 32.5, which rounds to 32.
    assert "decayed 40 -> 32" in state["result"].note
    assert latest_score(conn, "cyber")["scored_by"] == "decay"


def test_budget_gate_stops_before_the_analyst(conn):
    add_kev(conn, "CVE-2099-0001")
    row = saved_row("energy", 10)
    row["cost_usd"] = 5.0
    save_score(conn, row)
    client = FakeClient()
    with pytest.raises(SkipRun, match="daily budget reached"):
        run(conn, "cyber", client)
    assert client.calls == 0


def test_credentials_check_still_uses_the_scoring_module(conn, monkeypatch):
    add_kev(conn, "CVE-2099-0001")
    monkeypatch.setattr(scoring, "has_credentials", lambda: False)
    with pytest.raises(SkipRun, match="no Anthropic credentials"):
        score_sector(conn, "cyber", settings=SETTINGS)


# --- Unchanged behavior ----------------------------------------------------------------


def test_request_to_claude_is_built_exactly_as_before(conn):
    add_kev(conn, "CVE-2099-0001")
    mark_sources_fresh(conn)
    client = FakeClient()
    state = run(conn, "cyber", client)
    request = client.requests[0]
    assert request["system"] == scoring.CACHED_SYSTEM
    assert request["model"] == SETTINGS.model and request["max_tokens"] == scoring.MAX_TOKENS
    assert request["output_format"] is MeterAssessment
    assert request["output_config"] == {"effort": SETTINGS.effort}
    assert request["betas"] == [scoring.FALLBACK_BETA] and request["fallbacks"] == "default"
    assert request["messages"] == [
        {"role": "user", "content": build_user_message("cyber", state["evidence"], None, rescore=False)}
    ]


def test_other_meters_are_collected_but_not_sent_to_the_model(conn):
    save_score(conn, saved_row("energy", 33))
    save_score(conn, saved_row("transportation", 12))
    add_kev(conn, "CVE-2099-0001")
    mark_sources_fresh(conn)
    client = FakeClient()
    state = run(conn, "cyber", client)
    assert state["other_meters"]["energy"]["score"] == 33
    assert set(state["other_meters"]) == {"energy", "transportation"}
    sent = client.requests[0]["messages"][0]["content"]
    assert "other_meters" not in sent and "energy headline" not in sent
    assert "other_meters" not in client.evidence()


def test_tags_are_not_sent_to_the_model(conn):
    add_kev(conn, "CVE-2099-0001", ransomware="Known")
    mark_sources_fresh(conn)
    client = FakeClient()
    run(conn, "cyber", client)
    sent = client.requests[0]["messages"][0]["content"]
    assert "kev_ransomware" not in sent
    for item in client.evidence()["new_since_last_score"]:
        assert not {"severity", "location", "region", "sector"} & set(item)


def test_claim_warnings_are_saved_and_mark_the_score_for_review(conn):
    add_kev(conn, "CVE-2099-0001")
    mark_sources_fresh(conn)
    answer = MeterAssessment(
        score=30, headline="A coordinated attack on utilities", explanation="Exploitation is up.",
        drivers=[Driver(finding="New exploited flaw.", evidence_refs=["kev:CVE-2099-0001"], effect="raises")],
        confidence="medium", data_gaps=[],
    )
    state = run(conn, "cyber", FakeClient(result=answer))
    assert state["needs_review"] is True
    warnings = json.loads(latest_score(conn, "cyber")["warnings_json"])
    assert warnings == ["calls events coordinated, which no source can show: headline"]


def test_clean_answer_is_not_marked_for_review(conn):
    add_kev(conn, "CVE-2099-0001")
    mark_sources_fresh(conn)
    answer = MeterAssessment(
        score=30, headline="One new exploited flaw", explanation="CISA confirms active exploitation.",
        drivers=[Driver(finding="CISA added one flaw.", evidence_refs=["kev:CVE-2099-0001"], effect="raises")],
        confidence="medium", data_gaps=[],
    )
    state = run(conn, "cyber", FakeClient(result=answer))
    assert state["warnings"] == [] and state["needs_review"] is False


# --- Tagger ----------------------------------------------------------------------------


def test_tagger_labels_cyber_items_with_the_existing_severity_tiers(conn):
    add_kev(conn, "CVE-2099-0001", ransomware="Known")
    add_kev(conn, "CVE-2099-0002")
    add_ics(conn, "ICSA-99-001", cvss=9.8, cves=("CVE-2099-0002",))  # its CVE is exploited
    add_ics(conn, "ICSA-99-002", cvss=9.1, cves=("CVE-2099-0099",))
    add_ics(conn, "ICSA-99-003", cvss=7.2, cves=("CVE-2099-0098",))
    mark_sources_fresh(conn)
    tags = run(conn, "cyber")["tags"]
    assert tags["kev:CVE-2099-0001"]["severity"] == "kev_ransomware"
    assert tags["kev:CVE-2099-0002"]["severity"] == "kev"
    assert tags["ics:ICSA-99-001"]["severity"] == "ics_exploited"
    assert tags["ics:ICSA-99-002"]["severity"] == "ics_critical"
    assert tags["ics:ICSA-99-003"]["severity"] == "ics_high"
    assert tags["ics:ICSA-99-001"]["infrastructure"] == ["Energy"]
    assert all(t["sector"] == "cyber" and t["location"] is None for t in tags.values())


def test_tagger_places_airports_and_lists_unmapped_ones(conn):
    faa_snapshot(conn, [("Ground Stop", "ATL", "thunderstorms", None),
                        ("Ground Delay Programs", "ZZZ", "wind", 75)])
    mark_sources_fresh(conn)
    state = run(conn, "transportation")
    by_airport = {t["location"]: t for t in state["tags"].values()}
    assert by_airport["ATL"]["severity"] == "ground_stop" and by_airport["ATL"]["region"] == "Southern"
    assert by_airport["ZZZ"]["region"] is None and by_airport["ZZZ"]["severity"].startswith("delay ")
    assert [k for k in state["untagged"] if "ZZZ" in k] and not [k for k in state["untagged"] if "ATL" in k]


def test_tagger_marks_flagged_contracts(conn):
    from helpers import add_award
    add_award(conn, "A1", amount=5_000_000)
    mark_sources_fresh(conn)
    tags = run(conn, "federal_response")["tags"]
    assert tags and all(t["severity"] in {"flagged", "routine"} for t in tags.values())

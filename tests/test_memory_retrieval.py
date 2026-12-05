"""Memory retrieval in shadow mode: ranking and caps, prior assessments marked and never
echoed, nothing repeated from the evidence, and proof that the model's request is
unchanged. All free: a fake embedder stands in for the local model."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from helpers import SETTINGS, TODAY, FakeClient, FakeEmbedder, add_flag, add_ics, add_kev, mark_sources_fresh

from fragility_index.agents.graph import run_scoring
from fragility_index.memory import retrieve
from fragility_index.memory.indexer import index_memory
from fragility_index.memory.retrieve import MemorySettings, excluded_doc_ids, shadow_retrieve
from fragility_index.storage.database import connect, save_score


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


@pytest.fixture
def emb():
    return FakeEmbedder()


def add_score(conn, sector="cyber", score=30, refs=(), scored_at=None, scored_by="primary",
              headline="Cyber activity slightly elevated", explanation="Explanation."):
    return save_score(conn, {
        "sector": sector, "scored_at": scored_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "score": score, "level": "guarded", "headline": headline, "explanation": explanation,
        "confidence": "medium",
        "drivers_json": json.dumps([{"finding": "f", "evidence_refs": list(refs), "effect": "raises"}]),
        "data_gaps_json": "[]", "warnings_json": "[]", "evidence_json": "{}", "evidence_hash": "x",
        "model": "m", "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, "scored_by": scored_by,
    })


def ids(matches):
    return [m.doc_id for m in matches]


# --- Retrieval -----------------------------------------------------------------------------


def run_retrieve(conn, emb, items, settings=None, latest=None):
    exclude = excluded_doc_ids(conn, items, latest)
    return retrieve.retrieve(conn, items, emb, settings or MemorySettings(), exclude=exclude)


def kev_item(cve, vendor="Acme"):
    return {"ref": f"kev:{cve}", "vendor": vendor, "product": "Widget", "name": "n"}


def test_same_cve_ranks_first_and_the_item_never_matches_itself(conn, emb):
    add_kev(conn, "CVE-2099-0001", vendor="Siemens")
    add_ics(conn, "ICSA-99-001-01", cves=("CVE-2099-0001",), title="Siemens SIMATIC")
    add_kev(conn, "CVE-2099-0002", vendor="Siemens")
    index_memory(conn, emb)
    matches = run_retrieve(conn, emb, [kev_item("CVE-2099-0001", "Siemens")])
    assert "kev:CVE-2099-0001" not in ids(matches)
    assert matches[0].doc_id == "ics:ICSA-99-001-01" and matches[0].reason == "same_cve"
    assert matches[1].doc_id == "kev:CVE-2099-0002" and matches[1].reason == "same_product"  # both "Widget"


# Vendor rule: same CVE always counts; same vendor + same product counts; same vendor
# alone must also pass the vendor similarity floor.
STRICT_VENDOR = MemorySettings(vendor_min_similarity=0.999, min_similarity=0.999)


def test_same_cve_counts_however_different_the_text(conn, emb):
    add_ics(conn, "ICSA-99-001-01", cves=("CVE-2099-0001",), title="Totally different words here")
    index_memory(conn, emb)
    item = {"ref": "kev:CVE-2099-0001", "vendor": "Acme", "product": "Gizmo", "name": "Overflow"}
    assert [m.reason for m in run_retrieve(conn, emb, [item], STRICT_VENDOR)] == ["same_cve"]


def test_same_vendor_and_product_counts_however_different_the_text(conn, emb):
    add_kev(conn, "CVE-2099-0001", vendor="Microsoft", product="Exchange Server")
    index_memory(conn, emb)
    item = {"ref": "kev:CVE-2098-0001", "vendor": "Microsoft Corporation", "product": "Exchange Server",
            "name": "Deserialization flaw"}
    assert [m.reason for m in run_retrieve(conn, emb, [item], STRICT_VENDOR)] == ["same_product"]


def test_same_vendor_alone_needs_the_vendor_similarity_floor(conn, emb):
    add_kev(conn, "CVE-2099-0001", vendor="Microsoft", product="Office")
    index_memory(conn, emb)
    item = {"ref": "kev:CVE-2098-0001", "vendor": "Microsoft", "product": "Azure API Management", "name": "n"}
    assert run_retrieve(conn, emb, [item], STRICT_VENDOR) == []
    loose = MemorySettings(vendor_min_similarity=0.0)
    assert [m.reason for m in run_retrieve(conn, emb, [item], loose)] == ["same_vendor"]


def test_product_names_match_with_or_without_the_vendor_in_front(conn, emb):
    add_kev(conn, "CVE-2099-0001", vendor="Acronis", product="Backup")
    index_memory(conn, emb)
    item = {"ref": "kev:CVE-2098-0001", "vendor": "Acronis", "product": "Acronis Backup", "name": "n"}
    assert [m.reason for m in run_retrieve(conn, emb, [item], STRICT_VENDOR)] == ["same_product"]


def test_ics_title_product_matches_a_kev_product(conn, emb):
    add_kev(conn, "CVE-2099-0001", vendor="Siemens", product="SIMATIC WinCC")
    index_memory(conn, emb)
    item = {"ref": "ics:ICSA-98-001-01", "title": "Siemens SIMATIC WinCC", "cves": []}
    assert [m.reason for m in run_retrieve(conn, emb, [item], STRICT_VENDOR)] == ["same_product"]


def test_alerts_about_the_new_item_are_not_offered_back(conn, emb):
    add_ics(conn, "ICSA-99-001-01", cves=("CVE-2099-0001",), title="Siemens SIMATIC")
    with conn:
        conn.execute("INSERT INTO alerts (alert_key, rule, sector, title, details_json, detected_at, status, "
                     "dashboard) VALUES ('ics_critical:ICSA-99-001-01', 'ics_critical', 'cyber', 'Critical: Siemens "
                     "SIMATIC', ?, 'x', 'new', 1)",
                     (json.dumps({"advisory": "ICSA-99-001-01", "cves": ["CVE-2099-0001"]}),))
    index_memory(conn, emb)
    item = {"ref": "ics:ICSA-99-001-01", "title": "Siemens SIMATIC", "cves": ["CVE-2099-0001"]}
    assert run_retrieve(conn, emb, [item]) == []


def test_caps_per_item_per_run_and_snippet_length(conn, emb):
    for n in range(10):
        add_kev(conn, f"CVE-2099-{n:04d}", vendor="Acme", added=f"2099-01-{n + 1:02d}")
    index_memory(conn, emb)
    items = [kev_item(f"CVE-2098-{n:04d}") for n in range(6)]
    settings = MemorySettings(per_item=3, per_run=8, snippet_chars=40)
    matches = run_retrieve(conn, emb, items, settings)
    assert len(matches) == 8
    assert max(sum(m.item_ref == i["ref"] for m in matches) for i in items) <= 3
    # Round-robin: every item gets its best match before any gets a third.
    assert {m.item_ref for m in matches if m.rank == 1} == {i["ref"] for i in items}
    assert all(len(m.snippet) <= 40 for m in matches)


def test_similar_text_needs_the_similarity_floor(conn, emb):
    add_kev(conn, "CVE-2099-0001", vendor="Other", product="Pipeline controller")
    index_memory(conn, emb)
    item = {"ref": "kev:CVE-2098-0001", "vendor": "Unrelated", "product": "Pipeline controller", "name": "n"}
    strict = run_retrieve(conn, emb, [item], MemorySettings(min_similarity=0.99))
    loose = run_retrieve(conn, emb, [item], MemorySettings(min_similarity=0.1))
    assert strict == []
    assert [m.reason for m in loose] == ["similar_text"]


def test_anything_already_in_the_evidence_is_excluded(conn, emb, monkeypatch):
    add_flag(conn, "operator_drop:AZPS:open", status="flagged")
    add_flag(conn, "operator_drop:AZPS:old", status="revised_away", period="2098-12-31T05")
    index_memory(conn, emb)
    item = {"ref": "eia:operators:x", "largest": [{"ref": "eia:AZPS:x", "operator": "Arizona", "pct_vs_forecast": -40}]}
    evidence = {"new_since_last_score": [item],
                "provisional_hours": {"open_flags": [{"ref": "flag:operator_drop:AZPS:open"}]}}
    summary = shadow_retrieve(conn, "energy", evidence, [item], None, embedder=emb)
    found = [m["doc_id"] for m in summary["match_list"]]
    assert found == ["flag:operator_drop:AZPS:old"]  # the open flag is already in the evidence


def test_prior_assessments_are_marked_and_never_echo_the_item_they_judged(conn, emb):
    add_kev(conn, "CVE-2099-0001", added="2099-01-05")
    earlier = add_score(conn, refs=["kev:CVE-2099-0001"], scored_at="2099-01-02T10:00:00+00:00",
                        explanation="Exploitation of CVE-2099-0001 seen again.")
    echo = add_score(conn, refs=["kev:CVE-2099-0001"], scored_at="2099-01-05T10:00:00+00:00")
    index_memory(conn, emb)
    matches = run_retrieve(conn, emb, [kev_item("CVE-2099-0001")])
    found = {m.doc_id: m for m in matches}
    assert f"assessment:{echo}" not in found  # written after the item appeared: it judged this item
    assert found[f"assessment:{earlier}"].prior_assessment is True
    assert found[f"assessment:{earlier}"].reason == "same_cve"


def test_the_meters_latest_score_is_not_offered_as_memory(conn, emb):
    latest = add_score(conn, refs=["kev:CVE-2099-0001"], scored_at="2099-01-01T00:00:00+00:00",
                       explanation="CVE-2099-0001")
    index_memory(conn, emb)
    items = [kev_item("CVE-2099-0001")]
    assert run_retrieve(conn, emb, items, latest=latest) == []


# --- Shadow mode in the scoring graph ------------------------------------------------------


def build_cyber_db(path):
    c = connect(path)
    mark_sources_fresh(c, datetime(2099, 1, 1, tzinfo=timezone.utc))
    add_kev(c, "CVE-2099-0100", vendor="Siemens", added="2020-01-01")  # old: memory only
    add_ics(c, "ICSA-20-001-01", cves=("CVE-2099-0100",), title="Siemens SIMATIC", published="2020-01-01")
    add_kev(c, "CVE-2099-0200", vendor="Siemens", added=TODAY)  # new
    return c


def test_shadow_retrieval_never_changes_the_request_to_claude(tmp_path, emb, monkeypatch):
    monkeypatch.setenv("MEMORY_IN_PROMPT", "0")  # shadow mode
    now = datetime.now(timezone.utc)
    plain, with_memory = build_cyber_db(tmp_path / "a.db"), build_cyber_db(tmp_path / "b.db")
    index_memory(with_memory, emb)
    a, b = FakeClient(), FakeClient()
    state_a = run_scoring(plain, "cyber", client=a, settings=SETTINGS, now=now, rescore=False, embedder=emb)
    state_b = run_scoring(with_memory, "cyber", client=b, settings=SETTINGS, now=now, rescore=False, embedder=emb)
    assert state_a["memory"] is None  # no memory indexed: retrieval skipped
    assert state_b["memory"]["matches"] >= 1  # memory found something...
    assert a.requests == b.requests  # ...and the model was sent exactly the same request
    assert "memory" not in json.dumps(b.evidence())


def test_shadow_retrieval_is_logged_with_prior_assessments_counted(conn, emb):
    mark_sources_fresh(conn)
    add_kev(conn, "CVE-2099-0100", vendor="Siemens", added="2020-01-01")
    old = add_score(conn, refs=["kev:CVE-2099-0100"], scored_at="2020-01-02T00:00:00+00:00",
                    explanation="Siemens flaw CVE-2099-0200 exploited.")
    add_score(conn, sector="cyber", scored_at="2020-01-03T00:00:00+00:00")  # latest: excluded
    add_kev(conn, "CVE-2099-0200", vendor="Siemens", added=TODAY)
    index_memory(conn, emb)
    state = run_scoring(conn, "cyber", client=FakeClient(), settings=SETTINGS, now=datetime.now(timezone.utc),
                        rescore=False, embedder=emb)
    run = conn.execute("SELECT * FROM memory_retrievals").fetchone()
    assert run["sector"] == "cyber" and run["matches"] == state["memory"]["matches"]
    assert run["prior_assessments"] == 1
    logged = conn.execute("SELECT * FROM retrieval_log WHERE prior_assessment = 1").fetchall()
    assert [r["match_doc_id"] for r in logged] == [f"assessment:{old}"]


def test_a_memory_failure_never_stops_a_score(conn, emb, monkeypatch):
    mark_sources_fresh(conn)
    add_kev(conn, "CVE-2099-0200", added=TODAY)
    index_memory(conn, emb)

    def broken(*args, **kwargs):
        raise RuntimeError("vector store exploded")

    monkeypatch.setattr("fragility_index.agents.graph.shadow_retrieve", broken)
    client = FakeClient()
    state = run_scoring(conn, "cyber", client=client, settings=SETTINGS, now=datetime.now(timezone.utc),
                        rescore=False, embedder=emb)
    assert client.calls == 1 and state["memory"] is None
    assert conn.execute("SELECT COUNT(*) FROM meter_scores").fetchone()[0] == 1


def test_memory_can_be_switched_off(conn, emb, monkeypatch):
    add_kev(conn, "CVE-2099-0001")
    index_memory(conn, emb)
    monkeypatch.setenv("MEMORY_ENABLED", "0")
    evidence = {"new_since_last_score": [kev_item("CVE-2099-0002")]}
    assert shadow_retrieve(conn, "cyber", evidence, [], None, embedder=emb) is None

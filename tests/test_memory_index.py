"""Memory (RAG) storage: building memory items from every source and indexing only
what's new. All free: a fake embedder stands in for the local model."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from helpers import FakeEmbedder, add_award, add_flag, add_ics, add_kev, faa_snapshot

from fragility_index.collectors.base import SkipRun
from fragility_index.collectors.registry import all_jobs
from fragility_index.memory import indexer
from fragility_index.memory.documents import (
    all_documents,
    faa_episode_docs,
    normalize_name,
    vendor_from_title,
    vendor_keys,
)
from fragility_index.memory.indexer import index_memory
from fragility_index.memory.store import load_vec
from fragility_index.storage.database import connect, save_score


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


@pytest.fixture
def emb():
    return FakeEmbedder()


def docs_by_id(conn):
    return {d.doc_id: d for d in all_documents(conn)}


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


# --- Name normalization ------------------------------------------------------------------


@pytest.mark.parametrize("raw, expected", [
    ("QNAP Systems", "qnap"), ("QNAP Systems, Inc.", "qnap"), ("Meta Platforms", "meta"),
    ("Hewlett Packard (HP)", "hewlett packard"), ("PHP Group", "php"), ("AMENTUM SERVICES, INC.", "amentum services"),
    ("Siemens AG", "siemens"), ("", None), (None, None),
])
def test_names_normalize_so_variants_match(raw, expected):
    assert normalize_name(raw) == expected


@pytest.mark.parametrize("vendor, product, expected", [
    ("acronis", "Acronis Backup", "backup"), ("acronis", "Backup", "backup"),
    ("typo3", "TYPO3 CMS", "cms"), ("unrealircd", "UnrealIRCd", "unrealircd"), ("php", "PHP", "php"),
])
def test_product_names_drop_the_vendor_in_front(vendor, product, expected):
    from fragility_index.memory.documents import product_name
    assert product_name(vendor, product) == expected


def test_one_vendor_field_can_name_two_companies():
    assert vendor_keys("D-Link and TRENDnet") == {"d-link", "trendnet"}


def test_ics_vendor_comes_from_the_start_of_the_title():
    known = {"siemens", "hitachi", "hitachi energy", "schneider electric"}
    assert vendor_from_title("Siemens SIMATIC WinCC", known) == "siemens"
    assert vendor_from_title("Hitachi Energy CoreTec Product", known) == "hitachi energy"  # longest wins
    assert vendor_from_title("Schneider Electric EcoStruxure", known) == "schneider electric"
    assert vendor_from_title("WAGO OS Linux", known) == "wago"  # unknown: first word


# --- Memory items --------------------------------------------------------------------------


def test_kev_and_ics_items_carry_cve_and_vendor_keys(conn):
    add_kev(conn, "CVE-2099-1111", vendor="Siemens", product="SIMATIC")
    add_ics(conn, "ICSA-99-001-01", cves=("CVE-2099-1111", "CVE-2099-2222"), title="Siemens SIMATIC S7")
    docs = docs_by_id(conn)
    kev, ics = docs["kev:CVE-2099-1111"], docs["ics:ICSA-99-001-01"]
    assert {("ref", "kev:CVE-2099-1111"), ("cve", "CVE-2099-1111"), ("vendor", "siemens"),
            ("product", "siemens|simatic")} <= kev.keys
    assert {("cve", "CVE-2099-1111"), ("cve", "CVE-2099-2222"), ("vendor", "siemens"),
            ("product", "siemens|simatic s7")} <= ics.keys
    assert "full text" not in ics.text  # title, sectors, severity, summary only


def test_only_contracts_that_pass_the_filters_are_remembered(conn):
    add_award(conn, "BIG", amount=5_000_000)
    add_award(conn, "SMALL", amount=10_000)
    assert "award:BIG" in docs_by_id(conn)
    assert "award:SMALL" not in docs_by_id(conn)


def test_faa_snapshots_group_into_episodes(conn):
    t0 = datetime(2099, 1, 1, 12, tzinfo=timezone.utc)
    stop = ("Ground Stop Programs", "ATL", "WX:Thunderstorms", None)
    restricted = ("Airport Closures", "LAX", "!LAX AD AP CLSD TO NON SKED TRANSIENT GA", None)
    for n, events in enumerate([[stop, restricted], [stop], [], [stop]]):
        faa_snapshot(conn, events, fetched_at=(t0 + timedelta(minutes=15 * n)).isoformat())
    episodes = list(faa_episode_docs(conn))
    assert len(episodes) == 2  # ATL twice, with a gap; the restricted LAX closure is skipped
    first, second = sorted(episodes, key=lambda d: d.occurred_at)
    assert ("episode_open", "ATL|Ground Stop Programs") not in first.keys  # ended
    assert ("episode_open", "ATL|Ground Stop Programs") in second.keys  # still going on
    assert "12:15" not in first.text and "to 2099-01-01 12:30" in first.snippet  # times only in the snippet


def test_flags_alerts_and_assessments_become_items(conn):
    add_flag(conn, "operator_drop:AZPS:2099-01-01T05")
    with conn:
        conn.execute("INSERT INTO alerts (alert_key, rule, sector, title, details_json, detected_at, status, "
                     "dashboard) VALUES ('ics_critical:ICSA-99-1', 'ics_critical', 'cyber', "
                     "'Critical industrial advisory (CVSS 9.8): Siemens SIMATIC', ?, 'x', 'new', 1)",
                     (json.dumps({"advisory": "ICSA-99-1", "cves": ["CVE-2099-3333"]}),))
    primary = add_score(conn, refs=["kev:CVE-2099-4444"])
    add_score(conn, scored_by="decay")
    docs = docs_by_id(conn)
    assert ("operator", "AZPS") in docs["flag:operator_drop:AZPS:2099-01-01T05"].keys
    assert {("about", "ics:ICSA-99-1"), ("cve", "CVE-2099-3333")} <= docs["alert:ics_critical:ICSA-99-1"].keys
    assessment = docs[f"assessment:{primary}"]
    assert assessment.kind == "assessment"
    assert {("cited", "kev:CVE-2099-4444"), ("cve", "CVE-2099-4444")} <= assessment.keys
    assert sum(d.kind == "assessment" for d in docs.values()) == 1  # decays are not assessments


# --- Indexing: only what's new -------------------------------------------------------------


def test_first_run_embeds_everything_then_nothing_until_something_changes(conn, emb):
    add_kev(conn, "CVE-2099-0001")
    add_kev(conn, "CVE-2099-0002")
    first = index_memory(conn, emb)
    assert first.new == 2 and emb.texts == 2

    calls = emb.calls
    second = index_memory(conn, emb)
    assert second.new == 0 and second.not_modified
    assert emb.calls == calls  # the model is never asked when nothing is new

    add_kev(conn, "CVE-2099-0003")
    third = index_memory(conn, emb)
    assert third.new == 1 and emb.texts == 3


def test_an_ongoing_episode_updates_its_snippet_without_re_embedding(conn, emb):
    t0 = datetime(2099, 1, 1, 12, tzinfo=timezone.utc)
    stop = ("Ground Stop Programs", "ATL", "WX:Thunderstorms", 45)
    faa_snapshot(conn, [stop], fetched_at=t0.isoformat())
    index_memory(conn, emb)
    texts = emb.texts
    faa_snapshot(conn, [], fetched_at=(t0 + timedelta(minutes=15)).isoformat())  # the stop ends
    result = index_memory(conn, emb)
    assert result.new == 0 and emb.texts == texts
    row = conn.execute("SELECT snippet FROM memory_docs WHERE kind = 'faa_episode'").fetchone()
    assert "ongoing" not in row["snippet"]
    keys = conn.execute("SELECT key_type FROM memory_keys WHERE key_type = 'episode_open'").fetchall()
    assert keys == []


def test_changing_the_embedding_model_re_embeds_everything(conn, emb):
    add_kev(conn, "CVE-2099-0001")
    index_memory(conn, emb)
    other = FakeEmbedder(name="other-model", dim=32)
    assert index_memory(conn, other).new == 1
    assert conn.execute("SELECT model FROM memory_docs").fetchone()[0] == "other-model"


def test_indexer_skips_cleanly_without_sqlite_vec(conn, emb, monkeypatch):
    monkeypatch.setattr(indexer, "load_vec", lambda c: False)
    with pytest.raises(SkipRun):
        index_memory(conn, emb)


def test_memory_index_runs_after_flags_and_before_the_scorers():
    names = [job.name for job in all_jobs()]
    assert names.index("provisional") < names.index("memory_index") < names.index("score_cyber")


def test_sqlite_vec_loads_in_this_environment(conn):
    assert load_vec(conn)

"""Tests for how a refusal fallback is recorded. A fake Claude client: no cost, no network."""

import logging
import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from helpers import mark_sources_fresh

from fragility_index import scheduler
from fragility_index.agents.assessment import Driver, MeterAssessment
from fragility_index.agents.index import compute_index
from fragility_index.agents.scoring import ScoringSettings, fallback_details, score_sector
from fragility_index.storage.database import connect, fallback_counts, latest_score

SETTINGS = ScoringSettings(model="claude-opus-5-5", effort="medium", daily_budget_usd=3.0)


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


def fallback_block(category="cyber", primary="claude-opus-5-5", fallback="claude-opus-4-8"):
    """The content block the API inserts where one model hands over to another."""
    return SimpleNamespace(
        type="fallback",
        from_=SimpleNamespace(model=primary),
        to=SimpleNamespace(model=fallback),
        trigger=SimpleNamespace(type="refusal", category=category),
    )


class FakeClient:
    def __init__(self, score=50, content=None, model="claude-opus-5-5", iterations=None):
        self.calls = 0
        self._response = SimpleNamespace(
            stop_reason="end_turn",
            stop_details=None,
            parsed_output=MeterAssessment(
                score=score, headline="Test headline", explanation="Test.",
                drivers=[Driver(finding="x", evidence_refs=[], effect="raises")],
                confidence="medium", data_gaps=[],
            ),
            usage=SimpleNamespace(input_tokens=3000, output_tokens=1000, iterations=iterations),
            model=model,
            content=content or [],
        )
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self._parse))

    def _parse(self, **kwargs):
        self.calls += 1
        return self._response


def fallback_client(score=50, category="cyber"):
    return FakeClient(score=score, content=[fallback_block(category)], model="claude-opus-4-8")


# --- Primary path ------------------------------------------------------------------


def test_primary_score_is_labeled_primary_with_no_refusal_details(conn, caplog):
    with caplog.at_level(logging.WARNING):
        score_sector(conn, "cyber", client=FakeClient(), settings=SETTINGS)
    row = latest_score(conn, "cyber")
    assert row["scored_by"] == "primary"
    assert row["model"] == "claude-opus-5-5"
    assert (row["fallback_model"], row["refusal_stop_reason"],
            row["refusal_category"], row["refusal_message"]) == (None, None, None, None)
    assert "scored by fallback" not in caplog.text


# --- Fallback path -----------------------------------------------------------------


def test_fallback_score_is_labeled_with_refusal_details(conn):
    score_sector(conn, "cyber", client=fallback_client(), settings=SETTINGS)
    row = latest_score(conn, "cyber")
    assert row["scored_by"] == "fallback"
    assert row["model"] == "claude-opus-4-8"
    assert row["fallback_model"] == "claude-opus-4-8"
    assert row["refusal_stop_reason"] == "refusal"
    assert row["refusal_category"] == "cyber"
    # The API doesn't send the primary model's explanation when a fallback succeeds.
    assert row["refusal_message"] is None


def test_uncategorized_refusal_is_saved_with_empty_category(conn):
    score_sector(conn, "cyber", client=fallback_client(category=None), settings=SETTINGS)
    row = latest_score(conn, "cyber")
    assert (row["scored_by"], row["refusal_category"]) == ("fallback", None)


def test_fallback_is_written_to_the_log(conn, caplog):
    with caplog.at_level(logging.WARNING, logger="fragility_index.agents.scoring"):
        score_sector(conn, "cyber", client=fallback_client(), settings=SETTINGS)
    assert (
        "score_cyber: primary claude-opus-5-5 refused (stop reason: refusal, category: cyber); "
        "scored by fallback claude-opus-4-8"
    ) in caplog.text


def test_fallback_detected_from_usage_iterations_alone(conn):
    """The API's documented signal is a fallback_message entry in usage.iterations."""
    client = FakeClient(
        model="claude-opus-4-8",
        iterations=[SimpleNamespace(type="message"), SimpleNamespace(type="fallback_message")],
    )
    score_sector(conn, "cyber", client=client, settings=SETTINGS)
    row = latest_score(conn, "cyber")
    assert (row["scored_by"], row["fallback_model"], row["refusal_stop_reason"]) == (
        "fallback", "claude-opus-4-8", "refusal"
    )


def test_multi_hop_fallback_records_the_model_that_finally_answered():
    response = SimpleNamespace(
        content=[
            fallback_block(primary="claude-opus-5-5", fallback="claude-opus-5"),
            fallback_block(primary="claude-opus-5", fallback="claude-opus-4-8"),
        ],
        usage=SimpleNamespace(iterations=None),
        model="claude-opus-4-8",
    )
    details = fallback_details(response)
    assert details["primary_model"] == "claude-opus-5-5"
    assert details["fallback_model"] == "claude-opus-4-8"


def test_no_fallback_means_no_details():
    response = SimpleNamespace(content=[], usage=SimpleNamespace(iterations=None), model="m")
    assert fallback_details(response) is None


# --- Full weight -------------------------------------------------------------------


def test_fallback_score_counts_at_full_weight_in_the_index(conn):
    score_sector(conn, "cyber", client=fallback_client(score=70), settings=SETTINGS)
    mark_sources_fresh(conn)
    index = compute_index(conn, now=datetime.now(timezone.utc))
    assert index["sectors"]["cyber"]["score"] == 70
    assert index["score"] == 70  # the only scored sector, counted in full


def test_fallback_and_primary_scores_weigh_the_same(conn):
    score_sector(conn, "cyber", client=fallback_client(score=60), settings=SETTINGS)
    score_sector(conn, "energy", client=FakeClient(score=60), settings=SETTINGS)
    mark_sources_fresh(conn)
    assert compute_index(conn)["score"] == 60


# --- Status output -----------------------------------------------------------------


def test_status_counts_fallbacks_per_meter(conn, monkeypatch, capsys):
    score_sector(conn, "cyber", client=fallback_client(), settings=SETTINGS)
    score_sector(conn, "energy", client=FakeClient(), settings=SETTINGS)
    assert fallback_counts(conn) == {"cyber": 1}

    scheduler.print_status(conn)
    lines = {line.split()[0]: line for line in capsys.readouterr().out.splitlines() if line.strip()}
    assert "FALLBACKS" in lines["JOB"]
    columns = lambda job: lines[job].split()  # noqa: E731
    # Never-run jobs show: name, every, never, -, -, FALLBACKS, due, now
    assert columns("score_cyber")[5] == "1"
    assert columns("score_energy")[5] == "0"
    assert columns("faa_status")[5] == "-"  # collectors have no fallbacks


# --- Migration ---------------------------------------------------------------------


def test_older_database_gains_new_columns_without_losing_data(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute(
        "CREATE TABLE meter_scores (id INTEGER PRIMARY KEY AUTOINCREMENT, sector TEXT NOT NULL, "
        "scored_at TEXT NOT NULL, score INTEGER NOT NULL, level TEXT NOT NULL, headline TEXT NOT NULL, "
        "explanation TEXT NOT NULL, confidence TEXT NOT NULL, drivers_json TEXT NOT NULL, "
        "data_gaps_json TEXT NOT NULL, warnings_json TEXT NOT NULL, evidence_json TEXT NOT NULL, "
        "evidence_hash TEXT NOT NULL, model TEXT NOT NULL, input_tokens INTEGER, "
        "output_tokens INTEGER, cost_usd REAL)"
    )
    old.execute(
        "INSERT INTO meter_scores (sector, scored_at, score, level, headline, explanation, confidence, "
        "drivers_json, data_gaps_json, warnings_json, evidence_json, evidence_hash, model) "
        "VALUES ('cyber', '2026-12-01T00:00:00+00:00', 30, 'guarded', 'h', 'e', 'low', "
        "'[]', '[]', '[]', '{}', 'x', 'claude-opus-5-5')"
    )
    old.commit()
    old.close()

    upgraded = connect(path)
    row = latest_score(upgraded, "cyber")
    assert row["score"] == 30  # existing data kept
    assert row["scored_by"] == "primary"  # sensible default for old rows
    assert row["refusal_category"] is None
    upgraded.close()

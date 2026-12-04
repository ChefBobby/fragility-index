"""The change-from-previous line is written by code; the model must not describe it."""

import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from helpers import SETTINGS, FakeClient, add_kev

from fragility_index.agents.assessment import (
    Driver,
    MeterAssessment,
    change_line,
    check_assessment,
    mentions_previous_score,
)
from fragility_index.agents.prompts import SYSTEM_PROMPT
from fragility_index.agents.scoring import score_sector
from fragility_index.storage.database import connect, latest_score


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


@pytest.mark.parametrize("score, previous, line", [
    (18, 32, "down 14 from 32"), (40, 25, "up 15 from 25"), (18, 18, "unchanged at 18"), (30, None, "first score"),
])
def test_change_line(score, previous, line):
    assert change_line(score, previous) == line


@pytest.mark.parametrize("text, previous", [
    ("The score sits a little above the guarded previous score of 32.", 32),   # the real slip
    ("Down from 32 because the storms cleared.", 32),
    ("Risk is lower than 32 suggested.", 32),
    ("Unchanged from 18: nothing new arrived.", 18),
    ("This is the first assessment, so there is no baseline.", None),
    ("No prior reading to compare against.", None),
    ("Compared with the last assessment, activity eased.", 20),
])
def test_comparisons_are_caught(text, previous):
    assert mentions_previous_score(text, previous)


@pytest.mark.parametrize("text, previous", [
    ("6 of 63 operators were 15% or more off forecast.", 63),
    ("Atlanta has delays above 32 minutes.", 32),
    ("Ground stops at 32 airports across four regions.", 32),
    ("Demand fell 3% below forecast.", 3),
    ("Seattle delays come from heavy traffic volume.", None),
    ("Six exploited flaws were added this week, below the usual nine.", 9),
])
def test_ordinary_text_is_not_flagged(text, previous):
    assert not mentions_previous_score(text, previous)


def answer(explanation="Storms are confined to two airports.", headline="Routine weather", gaps=()):
    return MeterAssessment(score=18, headline=headline, explanation=explanation,
                           drivers=[Driver(finding="Atlanta ground stop.", evidence_refs=["faa:1"], effect="raises")],
                           confidence="medium", data_gaps=list(gaps))


def test_check_names_every_field_that_compares():
    warnings = check_assessment(
        answer(explanation="Down from 32 overall.", gaps=["First assessment, so no history."]), {"faa:1"}, 32)
    assert warnings == ["mentions the previous score (code writes that line): explanation, data gap 1"]
    assert check_assessment(answer(), {"faa:1"}, 32) == []


def test_instructions_forbid_describing_the_comparison():
    text = " ".join(SYSTEM_PROMPT.split())
    assert "Do not compare the new score with the previous one anywhere in your answer" in text
    assert "Code adds that line automatically" in text
    assert "Weather delays at up to about 5 airports still count as \"a few\"" in text


# --- In the scorer ---------------------------------------------------------------------


def test_scorer_saves_the_change_line_and_shows_it(conn):
    score_sector(conn, "cyber", client=FakeClient(score=32), settings=SETTINGS)
    assert latest_score(conn, "cyber")["change_text"] == "first score"
    add_kev(conn, "CVE-2099-0001")
    result = score_sector(conn, "cyber", client=FakeClient(score=18), settings=SETTINGS)
    assert latest_score(conn, "cyber")["change_text"] == "down 14 from 32"
    assert "down 14 from 32" in result.note


def test_scorer_flags_and_logs_a_comparison_in_the_answer(conn, caplog):
    score_sector(conn, "cyber", client=FakeClient(score=32), settings=SETTINGS)
    add_kev(conn, "CVE-2099-0002")
    slip = MeterAssessment(score=18, headline="Quieter week", confidence="medium", data_gaps=[],
                           explanation="The score is a little above the guarded previous score of 32.",
                           drivers=[Driver(finding="New flaw.", evidence_refs=["kev:CVE-2099-0002"], effect="raises")])
    with caplog.at_level(logging.WARNING):
        score_sector(conn, "cyber", client=FakeClient(result=slip), settings=SETTINGS)
    row = latest_score(conn, "cyber")
    assert json.loads(row["warnings_json"]) == ["mentions the previous score (code writes that line): explanation"]
    assert row["score"] == 18  # flagged, still saved
    assert "score_cyber: mentions the previous score" in caplog.text


def test_decay_gets_a_change_line_too(conn):
    score_sector(conn, "federal_response", client=FakeClient(score=50), settings=SETTINGS)
    score_sector(conn, "federal_response", client=FakeClient(), settings=SETTINGS,
                 now=datetime.now(timezone.utc) + timedelta(hours=25))
    assert latest_score(conn, "federal_response")["change_text"] == "down 10 from 50 (quiet-day decay)"

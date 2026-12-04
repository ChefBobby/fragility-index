"""Quiet-day decay (plain code, no model) and the cost summary in `--status`."""

from datetime import datetime, timedelta, timezone

import pytest
from helpers import SETTINGS, FakeClient, add_eia_hours, add_ics, add_kev, faa_snapshot

from fragility_index import scheduler
from fragility_index.agents.evidence import build_snapshot
from fragility_index.agents.scoring import decayed_score, score_sector
from fragility_index.storage.database import connect, cost_summary, latest_score


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


def later(hours):
    return datetime.now(timezone.utc) + timedelta(hours=hours)


@pytest.mark.parametrize("score, expected", [(50, 40), (90, 70), (12, 11), (11, 10), (10, 10), (5, 5)])
def test_decay_eases_a_quarter_of_the_way_to_10(score, expected):
    assert decayed_score(score, SETTINGS) == expected


def test_quiet_day_decays_without_a_model_call(conn):
    client = FakeClient(score=50)
    score_sector(conn, "federal_response", client=client, settings=SETTINGS)
    result = score_sector(conn, "federal_response", client=client, settings=SETTINGS, now=later(25))
    row = latest_score(conn, "federal_response")
    assert (row["score"], row["scored_by"], row["model"], row["cost_usd"]) == (40, "decay", "none", 0.0)
    assert "decayed 50 -> 40" in result.note
    assert client.calls == 1


def test_no_decay_before_a_full_quiet_day(conn):
    client = FakeClient(score=50)
    score_sector(conn, "federal_response", client=client, settings=SETTINGS)
    result = score_sector(conn, "federal_response", client=client, settings=SETTINGS, now=later(20))
    assert result.not_modified and latest_score(conn, "federal_response")["score"] == 50


def test_ongoing_ground_stop_does_not_decay(conn):
    client = FakeClient(score=70)
    faa_snapshot(conn, [("Ground Stop", "ATL", "equipment outage", None)])
    score_sector(conn, "transportation", client=client, settings=SETTINGS)
    faa_snapshot(conn, [("Ground Stop", "ATL", "equipment outage", None)])  # still going
    result = score_sector(conn, "transportation", client=client, settings=SETTINGS, now=later(30))
    assert "condition still ongoing" in result.note
    assert latest_score(conn, "transportation")["score"] == 70


def test_routine_short_delays_are_not_an_ongoing_condition(conn):
    client = FakeClient(score=30)
    faa_snapshot(conn, [("General Arrival/Departure Delay Info", "SEA", "weather", 20)])
    score_sector(conn, "transportation", client=client, settings=SETTINGS)
    score_sector(conn, "transportation", client=client, settings=SETTINGS, now=later(25))
    assert latest_score(conn, "transportation")["scored_by"] == "decay"


def test_new_evidence_is_scored_instead_of_decayed(conn):
    client = FakeClient(score=50)
    score_sector(conn, "cyber", client=client, settings=SETTINGS)
    add_kev(conn, "CVE-2099-0100")
    score_sector(conn, "cyber", client=client, settings=SETTINGS, now=later(25))
    assert latest_score(conn, "cyber")["scored_by"] == "primary"
    assert client.calls == 2


def test_decay_repeats_once_per_quiet_day(conn):
    client = FakeClient(score=50)
    score_sector(conn, "federal_response", client=client, settings=SETTINGS)
    score_sector(conn, "federal_response", client=client, settings=SETTINGS, now=later(25))
    # The decay row is dated now, so another one waits for 24 more quiet hours.
    assert score_sector(conn, "federal_response", client=client, settings=SETTINGS, now=later(26)).not_modified
    assert latest_score(conn, "federal_response")["score"] == 40


def test_decay_does_not_count_against_the_budget_or_call_count(conn):
    client = FakeClient(score=50)
    score_sector(conn, "federal_response", client=client, settings=SETTINGS)
    score_sector(conn, "federal_response", client=client, settings=SETTINGS, now=later(25))
    s = cost_summary(conn)["federal_response"]
    assert (s["week_calls"], s["week_decays"]) == (1, 1)
    assert s["week_usd"] == pytest.approx(0.032)


def test_status_shows_cost_per_meter_and_budget(conn, capsys):
    score_sector(conn, "cyber", client=FakeClient(cache_read=900), settings=SETTINGS)
    score_sector(conn, "energy", client=FakeClient(), settings=SETTINGS)
    scheduler.print_status(conn)
    out = capsys.readouterr().out
    lines = {line.split()[0]: line.split() for line in out.splitlines() if line.strip()}
    assert "SCORING" in lines
    assert lines["cyber"][1] == "$0.03" and lines["cyber"][2] == "1"
    assert lines["transportation"][2] == "0"
    assert lines["total"][2] == "2"
    assert "Today's budget: $0.06 of $3.00 used" in out
    assert "Prompt caching saved ~$0.003" in out


def test_scorers_check_every_15_minutes():
    from fragility_index.agents.scoring import ALL_SCORERS
    assert {s.interval for s in ALL_SCORERS} == {timedelta(minutes=15)}


def test_cyber_is_ongoing_only_for_recently_published_exploited_ics_flaws(conn):
    from datetime import date
    add_kev(conn, "CVE-2099-0200", added=(date.today() - timedelta(days=40)).isoformat())
    add_ics(conn, "ICSA-99-010-01", cves=("CVE-2099-0200",),
            published=(date.today() - timedelta(days=20)).isoformat())
    assert build_snapshot(conn, "cyber").ongoing is False  # 20 days old: no longer blocks decay
    add_ics(conn, "ICSA-99-011-01", cves=("CVE-2099-0200",))
    assert build_snapshot(conn, "cyber").ongoing is True


def test_normal_background_of_odd_operators_is_not_a_condition(conn):
    ops = [f"OP{i}" for i in range(40)]
    add_eia_hours(conn, operators=ops[:8], actual=130.0, forecast=100.0)   # 8 odd operators (normal: 6-11)
    add_eia_hours(conn, operators=ops[8:], actual=94.0, forecast=100.0)    # the rest slightly under
    snap = build_snapshot(conn, "energy")
    assert "operators_off_band:0" in snap.items  # below the first band (12)
    assert snap.items["operators_off_band:0"]["operators_15pct_off_forecast"] == 8
    assert snap.ongoing is False  # national: (8*130 + 32*94) / 4000 = +1.2%, inside ±2.5%

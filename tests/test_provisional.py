"""Provisional EIA hours: included and labeled, drops flagged (not scored), then settled."""

import logging
from datetime import date, datetime, timedelta, timezone

import pytest
from helpers import SETTINGS, FakeClient, add_award

from fragility_index import scheduler
from fragility_index.agents import provisional
from fragility_index.agents.evidence import build_evidence, build_snapshot, diff
from fragility_index.agents.provisional import run_provisional
from fragility_index.agents.scoring import score_sector
from fragility_index.collectors import usaspending
from fragility_index.storage.database import connect, dashboard_flags, flag_counts, latest_score

OPERATORS = [f"OP{i}" for i in range(40)]  # one operator's drop barely moves national


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    hours(connection, range(8))  # T00-T05 confirmed, T06-T07 provisional
    yield connection
    connection.close()


def set_hour(conn, h, op, actual, forecast=100.0):
    period = f"2099-01-01T{h:02d}"
    with conn:
        for series, value in (("D", actual), ("DF", forecast)):
            conn.execute("INSERT OR REPLACE INTO eia_grid_hourly VALUES (?, ?, ?, ?, 't', ?, 'MWh', 'x', 'x')",
                         (period, op, series, f"{op} Grid", value))


def hours(conn, rng, actual=100.0):
    for h in rng:
        for op in OPERATORS:
            set_hour(conn, h, op, actual)


def flags(conn):
    return {r["flag_key"]: r for r in conn.execute("SELECT * FROM provisional_flags")}


def later(h):
    return datetime.now(timezone.utc) + timedelta(hours=h)


# --- Included and labeled ------------------------------------------------------------


def test_newest_hours_are_included_and_labeled_provisional(conn):
    snap = build_snapshot(conn, "energy")
    block = snap.context["provisional_hours"]
    assert [h["hour_utc"] for h in block["hours"]] == ["2099-01-01T07", "2099-01-01T06"]
    assert block["status"].startswith("PROVISIONAL")
    assert "Provisional newest hour (2099-01-01T07 UTC, may be revised)" in snap.summary[1]
    evidence = build_evidence(conn, snap, diff(snap, None, date.today()))
    assert evidence["provisional_hours"] == block  # sent to the model, clearly labeled


def test_provisional_hours_do_not_move_the_meter_bands(conn):
    hours(conn, [6, 7], actual=50.0)  # newest hours collapse
    snap = build_snapshot(conn, "energy")
    assert "national_band:0" in snap.items  # judged on confirmed hours only
    assert snap.context["provisional_hours"]["hours"][0]["national_pct_vs_forecast"] == -50.0


def test_zeros_in_confirmed_hours_are_reporting_gaps(conn):
    set_hour(conn, 3, "OP1", 0.0)
    national = build_snapshot(conn, "energy").items["national_band:0"]
    assert national["national_pct_vs_forecast"] == 0.0


# --- Flagging -------------------------------------------------------------------------


def test_operator_drop_is_flagged_immediately_and_logged(conn, caplog):
    set_hour(conn, 7, "OP1", 70.0)  # -30%; normal in confirmed hours
    with caplog.at_level(logging.WARNING):
        result = run_provisional(conn)
    [flag] = flags(conn).values()
    assert (flag["flag_type"], flag["status"], flag["dashboard"]) == ("operator_drop", "flagged", 1)
    assert result.new == 1
    assert "PROVISIONAL FLAG [operator_drop]" in caplog.text and "flagged, not scored" in caplog.text
    run_provisional(conn)
    assert len(flags(conn)) == 1  # not duplicated


def test_national_drop_is_flagged(conn):
    hours(conn, [7], actual=96.0)  # -4%, no single operator past -20%
    assert set(flags_after_run(conn)) == {"national_drop:2099-01-01T07"}


def test_small_moves_do_not_flag(conn):
    hours(conn, [7], actual=98.0)  # -2%
    set_hour(conn, 7, "OP2", 85.0)  # -15%
    assert flags_after_run(conn) == {}


def test_chronic_odd_operator_does_not_flag(conn):
    for h in range(8):
        set_hour(conn, h, "OP3", 70.0)  # always 30% under: a reporting quirk
    assert flags_after_run(conn) == {}


def test_reported_zero_is_flagged_not_dropped(conn):
    set_hour(conn, 7, "OP4", 0.0)
    assert set(flags_after_run(conn)) == {"reported_zero:OP4:2099-01-01T07"}
    # ...and doesn't fake a national drop: zeros are left out of the national figure
    assert build_snapshot(conn, "energy").context["provisional_hours"]["hours"][0]["national_pct_vs_forecast"] == 0.0


def flags_after_run(conn):
    run_provisional(conn)
    return flags(conn)


def test_provisional_drop_does_not_trigger_a_call_or_move_the_score(conn):
    client = FakeClient(score=15)
    score_sector(conn, "energy", client=client, settings=SETTINGS)
    set_hour(conn, 7, "OP1", 60.0)
    run_provisional(conn)
    assert score_sector(conn, "energy", client=client, settings=SETTINGS).not_modified
    assert client.calls == 1 and latest_score(conn, "energy")["score"] == 15


def test_open_flag_pauses_decay(conn):
    client = FakeClient(score=50)
    score_sector(conn, "energy", client=client, settings=SETTINGS)
    set_hour(conn, 7, "OP1", 60.0)
    run_provisional(conn)
    result = score_sector(conn, "energy", client=client, settings=SETTINGS, now=later(25))
    assert "condition still ongoing" in result.note


# --- Settling -------------------------------------------------------------------------


def advance_two_hours(conn):
    hours(conn, [8, 9])  # T07 is no longer provisional


def test_drop_that_eia_revises_away_is_cleared(conn):
    set_hour(conn, 7, "OP1", 60.0)
    run_provisional(conn)
    set_hour(conn, 7, "OP1", 99.0)  # EIA's revision
    advance_two_hours(conn)
    run_provisional(conn)
    flag = flags(conn)["operator_drop:OP1:2099-01-01T07"]
    assert (flag["status"], flag["dashboard"]) == ("revised_away", 0)


def test_drop_that_survives_revision_persists_as_confirmed_data(conn):
    set_hour(conn, 7, "OP1", 60.0)
    run_provisional(conn)
    advance_two_hours(conn)
    run_provisional(conn)
    assert flags(conn)["operator_drop:OP1:2099-01-01T07"]["status"] == "persisted"


def test_persistent_zero_stays_flagged_then_expires(conn):
    set_hour(conn, 7, "OP4", 0.0)
    run_provisional(conn)
    advance_two_hours(conn)
    run_provisional(conn)
    assert flags(conn)["reported_zero:OP4:2099-01-01T07"]["status"] == "flagged"  # still shown
    run_provisional(conn, now=later(25))
    assert flags(conn)["reported_zero:OP4:2099-01-01T07"]["status"] == "expired"


def test_confirmed_drop_counts_right_away(conn, monkeypatch):
    client = FakeClient(score=15)
    score_sector(conn, "energy", client=client, settings=SETTINGS)
    set_hour(conn, 7, "OP1", 40.0)
    monkeypatch.setattr(provisional, "CONFIRMERS",
                        [lambda c, flag: {"source": "Cloudflare Radar", "details": {"traffic_drop_pct": -35}}])
    run_provisional(conn)
    flag = flags(conn)["operator_drop:OP1:2099-01-01T07"]
    assert (flag["status"], flag["confirmed_by"], flag["dashboard"]) == ("confirmed", "Cloudflare Radar", 1)
    score_sector(conn, "energy", client=client, settings=SETTINGS)  # a new item: the model is called
    assert client.calls == 2
    [item] = client.evidence()["new_since_last_score"]
    assert item["status"] == "CONFIRMED by Cloudflare Radar (counts fully)"


def test_without_confirmation_sources_flags_are_shown_not_scored(conn):
    assert provisional.CONFIRMERS == []
    set_hour(conn, 7, "OP1", 40.0)
    run_provisional(conn)
    assert [f["status"] for f in dashboard_flags(conn)] == ["flagged"]


# --- Counting, for tuning --------------------------------------------------------------


def test_flag_counts_per_type_appear_in_status(conn, capsys):
    set_hour(conn, 7, "OP1", 60.0)
    set_hour(conn, 7, "OP4", 0.0)
    run_provisional(conn)
    assert flag_counts(conn)["operator_drop"]["flagged"] == 1
    scheduler.print_status(conn)
    lines = {line.split()[0]: line.split() for line in capsys.readouterr().out.splitlines() if line.strip()}
    assert lines["operator_drop"][1:3] == ["1", "1"]  # fired, open
    assert lines["reported_zero"][1] == "1" and lines["national_drop"][1] == "0"


# --- Federal fixes ----------------------------------------------------------------------


def test_more_than_20_new_awards_flagged_first_then_newest(conn):
    today = date.today()
    for i in range(3):
        add_award(conn, f"fresh{i}", amount=50_000_000, signed=today.isoformat())
    for i in range(19):
        add_award(conn, f"older{i:02d}", amount=90_000_000, signed=(today - timedelta(days=4)).isoformat())
    add_award(conn, "nobid", amount=300_000, signed=(today - timedelta(days=6)).isoformat(), is_noncompetitive=1)
    add_award(conn, "emergency", amount=20_000, signed=(today - timedelta(days=5)).isoformat(), is_def_emergency=1)
    snap = build_snapshot(conn, "federal_response")
    evidence = build_evidence(conn, snap, diff(snap, None, today))
    refs = [i["ref"] for i in evidence["new_since_last_score"]]
    assert evidence["new_since_last_score_total"] == 24
    assert refs[:2] == ["award:emergency", "award:nobid"]  # flagged first, newest of them first
    assert set(refs[2:5]) == {"award:fresh0", "award:fresh1", "award:fresh2"}  # then newest
    assert len(refs) == 20  # 4 of the older, larger awards are left out


def test_detail_pages_are_read_newest_first(conn, monkeypatch):
    monkeypatch.setattr(usaspending, "MAX_DETAILS_PER_RUN", 1)
    today = date.today()
    add_award(conn, "older", amount=1_000, signed=(today - timedelta(days=5)).isoformat())
    add_award(conn, "newest", amount=1_000, signed=today.isoformat())
    asked = []
    usaspending.enrich_small_awards(conn, today - timedelta(days=7), pause=0,
                                    get_json=lambda url: asked.append(url) or {})
    assert asked == ["https://api.usaspending.gov/api/v2/awards/newest/"]

"""Tests for the FAA airport status collector. No internet needed."""

import json
from pathlib import Path

import pytest

from fragility_index.collectors.faa_status import (
    FaaSnapshot,
    parse_duration_minutes,
    parse_status,
    save_snapshot,
)
from fragility_index.storage.database import connect

FIXTURE = Path(__file__).parent / "fixtures" / "faa_sample.xml"


@pytest.fixture
def snapshot():
    return parse_status(FIXTURE.read_bytes())


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


def by_airport(snapshot, code):
    return [e for e in snapshot.events if e["airport"] == code]


@pytest.mark.parametrize(
    "text, minutes",
    [
        ("57 minutes", 57),
        ("1 hour and 48 minutes", 108),
        ("2 hours", 120),
        ("1 hour", 60),
        ("", None),
        ("unknown", None),
    ],
)
def test_parse_duration_minutes(text, minutes):
    assert parse_duration_minutes(text) == minutes


def test_update_time_is_iso_utc(snapshot):
    assert snapshot.update_time == "2099-01-01T12:00:00+00:00"


def test_every_event_is_captured(snapshot):
    # 1 ground delay + 1 ground stop + 2 general (arrival+departure) + 2 closures + 1 airspace
    assert len(snapshot.events) == 7


def test_ground_delay_minutes(snapshot):
    [event] = by_airport(snapshot, "AAA")
    assert event["avg_delay_minutes"] == 57
    assert event["max_delay_minutes"] == 108


def test_arrival_and_departure_become_separate_events(snapshot):
    events = {e["direction"]: e for e in by_airport(snapshot, "CCC")}
    assert events["Arrival"]["max_delay_minutes"] == 30
    assert events["Arrival"]["trend"] == "Increasing"
    assert events["Departure"]["min_delay_minutes"] == 120
    assert events["Departure"]["reason"] == "WX:Thunderstorms"  # inherited from the record


def test_repeated_closure_blocks_are_both_read(snapshot):
    closures = [e["airport"] for e in snapshot.events if e["event_type"] == "Airport Closures"]
    assert closures == ["DDD", "EEE"]


def test_unknown_shapes_keep_all_details(snapshot):
    [flow] = [e for e in snapshot.events if e["event_type"] == "Airspace Flow Programs"]
    assert flow["airport"] is None
    assert json.loads(flow["details_json"])["CTL_Element"] == "FCAXX"
    stop = by_airport(snapshot, "BBB")[0]
    assert json.loads(stop["details_json"])["End_Time"] == "8:30 pm EST"


def test_snapshot_saved_once_per_faa_update(conn, snapshot):
    assert save_snapshot(conn, snapshot) is True
    assert save_snapshot(conn, snapshot) is False  # same FAA update time: nothing new
    assert conn.execute("SELECT COUNT(*) FROM faa_snapshots").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM faa_events").fetchone()[0] == 7


def test_all_clear_snapshot_is_still_recorded(conn):
    empty = FaaSnapshot(update_time="2099-01-01T13:00:00+00:00", events=[])
    assert save_snapshot(conn, empty) is True
    row = conn.execute("SELECT event_count FROM faa_snapshots").fetchone()
    assert row["event_count"] == 0

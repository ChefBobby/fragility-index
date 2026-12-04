"""Tests for the CISA KEV collector and its storage. No internet needed."""

import json
from datetime import date
from pathlib import Path

import pytest

from fragility_index.collectors.cisa_kev import parse_feed
from fragility_index.storage.database import connect, upsert_kev_entries

FIXTURE = Path(__file__).parent / "fixtures" / "kev_sample.json"


@pytest.fixture
def feed():
    """The fake sample feed, loaded fresh for each test."""
    return json.loads(FIXTURE.read_text())


@pytest.fixture
def conn(tmp_path):
    """A throwaway database in a temporary folder, deleted after each test."""
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


# --- Parsing ---------------------------------------------------------------


def test_parses_valid_records_and_skips_broken_one(feed):
    entries = parse_feed(feed)
    assert [e.cve_id for e in entries] == ["CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"]


def test_complete_record_fields(feed):
    first = parse_feed(feed)[0]
    assert first.vendor_project == "ExampleCorp"
    assert first.date_added == date(2099, 1, 1)
    assert first.due_date == date(2099, 1, 15)
    assert first.known_ransomware_use == "Unknown"


def test_missing_due_date_becomes_none(feed):
    second = parse_feed(feed)[1]
    assert second.due_date is None


def test_unknown_fields_are_kept_in_raw(feed):
    second = parse_feed(feed)[1]
    assert second.raw["brandNewField"] == "CISA might add fields like this one day"


def test_malformed_date_becomes_none(feed):
    third = parse_feed(feed)[2]
    assert third.date_added is None
    assert third.known_ransomware_use == "Known"


def test_feed_without_vulnerabilities_list_raises():
    with pytest.raises(ValueError):
        parse_feed({"title": "something else entirely"})


# --- Storage ---------------------------------------------------------------


def test_first_save_reports_all_as_new(conn, feed):
    assert upsert_kev_entries(conn, parse_feed(feed)) == 3
    assert conn.execute("SELECT COUNT(*) FROM kev_vulnerabilities").fetchone()[0] == 3


def test_saving_twice_creates_no_duplicates(conn, feed):
    entries = parse_feed(feed)
    upsert_kev_entries(conn, entries)
    assert upsert_kev_entries(conn, entries) == 0
    assert conn.execute("SELECT COUNT(*) FROM kev_vulnerabilities").fetchone()[0] == 3


def test_changed_record_is_updated_but_first_seen_is_kept(conn, feed):
    upsert_kev_entries(conn, parse_feed(feed))
    first_seen = conn.execute(
        "SELECT first_seen_at FROM kev_vulnerabilities WHERE cve_id = 'CVE-0000-0001'"
    ).fetchone()[0]

    feed["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Known"
    upsert_kev_entries(conn, parse_feed(feed))

    row = conn.execute(
        "SELECT known_ransomware_use, first_seen_at FROM kev_vulnerabilities "
        "WHERE cve_id = 'CVE-0000-0001'"
    ).fetchone()
    assert row["known_ransomware_use"] == "Known"
    assert row["first_seen_at"] == first_seen


def test_raw_json_is_stored(conn, feed):
    upsert_kev_entries(conn, parse_feed(feed))
    raw = conn.execute(
        "SELECT raw_json FROM kev_vulnerabilities WHERE cve_id = 'CVE-0000-0002'"
    ).fetchone()[0]
    assert json.loads(raw)["brandNewField"].startswith("CISA might")

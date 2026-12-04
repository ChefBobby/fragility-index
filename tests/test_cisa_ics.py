"""Tests for the CISA ICS advisories collector. No internet needed."""

import json
from pathlib import Path

import pytest

from fragility_index.collectors.cisa_ics import html_to_text, max_cvss, parse_feed, parse_sectors
from fragility_index.storage.database import connect, upsert_rows

FIXTURE = Path(__file__).parent / "fixtures" / "ics_sample.xml"


@pytest.fixture
def rows():
    return parse_feed(FIXTURE.read_bytes())


def test_skips_item_without_link(rows):
    assert [r["advisory_id"] for r in rows] == ["ICSA-99-001-01", "ICSMA-99-002-01"]


def test_extracts_summary_and_decodes_entities(rows):
    assert rows[0]["summary"] == (
        "Successful exploitation could allow an attacker to stop the pump & alter set points."
    )


def test_cve_ids_are_unique_and_sorted(rows):
    assert json.loads(rows[0]["cve_ids"]) == ["CVE-0000-1001", "CVE-0000-1002"]


def test_max_cvss_takes_highest_score(rows):
    assert rows[0]["max_cvss"] == 9.3


def test_csaf_link_and_date(rows):
    assert rows[0]["csaf_url"] == "https://example.com/csaf/icsa-99-001-01.json"
    assert rows[0]["published_at"] == "2026-12-01T12:00:00+00:00"


def test_missing_pieces_become_empty_not_errors(rows):
    sparse = rows[1]
    assert sparse["summary"] is None
    assert sparse["published_at"] is None
    assert json.loads(sparse["cve_ids"]) == []
    assert sparse["max_cvss"] is None


def test_html_to_text():
    assert html_to_text("<p>a &lt;b&gt;\n\n  <strong>c</strong></p>") == "a <b> c"


def test_saving_twice_creates_no_duplicates(tmp_path, rows):
    conn = connect(tmp_path / "test.db")
    for r in rows:
        r["first_seen_at"] = r["last_seen_at"] = "2026-12-01T00:00:00+00:00"
    assert upsert_rows(conn, "ics_advisories", rows, key=["advisory_id"]) == 2
    assert upsert_rows(conn, "ics_advisories", rows, key=["advisory_id"]) == 0
    conn.close()


@pytest.mark.parametrize(
    "text, expected",
    [
        ("CVSS Vendor Equipment v3 8.8 WAGO", 8.8),
        ("CVSS Vendor Equipment v3 9 Subnet Solutions", 9.0),  # whole-number score
        ("Base Score Base Severity 3.1 9 CRITICAL CVSS:3.1/AV:A 4.0 9.4 CRITICAL", 9.4),
        ("v3 7.5 and later 4.0 6.1 MEDIUM", 7.5),
        ("v3 42 is not a real score", None),  # out of range, ignored
        ("no scores here", None),
    ],
)
def test_max_cvss_formats(text, expected):
    assert max_cvss(text) == expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("CRITICAL INFRASTRUCTURE SECTORS: Energy, Water and Wastewater Systems Countries/Areas Deployed: Worldwide",
         ["Energy", "Water and Wastewater Systems"]),
        ("Critical Infrastructure Sector: Commercial Facilities Company Headquarters Location: Denmark",
         ["Commercial Facilities"]),
        ("no sector line here", []),
    ],
)
def test_parse_sectors(text, expected):
    assert parse_sectors(text) == expected

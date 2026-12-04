"""Tests for the USAspending collector. A fake 'post' function replaces the internet."""

import json
from datetime import date
from pathlib import Path

from fragility_index.collectors import usaspending
from fragility_index.collectors.usaspending import build_payload, fetch_awards, parse_award

FIXTURES = Path(__file__).parent / "fixtures"
PAGES = [
    json.loads((FIXTURES / "usaspending_page1.json").read_text()),
    json.loads((FIXTURES / "usaspending_page2.json").read_text()),
]


def fake_post(pages):
    """Returns a stand-in for http_post_json that serves pages in order."""
    requests_seen = []

    def post(url, payload):
        requests_seen.append(payload)
        return pages[payload["page"] - 1]

    return post, requests_seen


def test_follows_pages_until_has_next_is_false():
    post, seen = fake_post(PAGES)
    awards, truncated = fetch_awards(date(2099, 1, 1), date(2099, 1, 8), post=post, pause=0)
    assert [p["page"] for p in seen] == [1, 2]
    assert len(awards) == 4
    assert truncated is False


def test_stops_at_max_pages_and_reports_truncation(monkeypatch):
    monkeypatch.setattr(usaspending, "MAX_PAGES", 1)
    post, seen = fake_post(PAGES)
    _, truncated = fetch_awards(date(2099, 1, 1), date(2099, 1, 8), post=post, pause=0)
    assert len(seen) == 1
    assert truncated is True


def test_payload_filters_by_agency_and_action_date():
    payload = build_payload(date(2099, 1, 1), date(2099, 1, 8), page=3)
    names = [a["name"] for a in payload["filters"]["agencies"]]
    assert "Department of Energy" in names
    assert payload["filters"]["time_period"][0] == {
        "start_date": "2099-01-01", "end_date": "2099-01-08", "date_type": "action_date"
    }
    assert payload["page"] == 3


def test_parse_award_fields():
    row = parse_award(PAGES[0]["results"][0])
    assert row["award_key"] == "CONT_AWD_SAMPLE0001_TEST"
    assert row["award_amount"] == 1250000.5
    assert row["naics_code"] == "237130"
    assert row["base_obligation_date"] == "2099-01-02"


def test_null_codes_and_amounts_become_none():
    old = parse_award(PAGES[0]["results"][1])
    assert old["naics_code"] is None and old["psc_description"] is None
    no_amount = parse_award(PAGES[1]["results"][0])
    assert no_amount["award_amount"] is None


def test_record_without_id_is_skipped():
    assert parse_award(PAGES[1]["results"][1]) is None

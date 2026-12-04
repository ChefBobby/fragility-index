"""USAspending enrichment: emergency funding codes and award detail pages. No network."""

from datetime import date, timedelta

import pytest
from helpers import add_award

from fragility_index.collectors.usaspending import (
    enrich_small_awards,
    fetch_emergency_codes,
    parse_award,
    parse_detail,
)
from fragility_index.storage.database import connect


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


DEF_CODES = {"codes": [
    {"code": "Q", "title": "Not Designated Nonemergency/Emergency/Disaster/Wildfire Suppression", "disaster": None},
    {"code": "9", "title": "DEFC of '9' Indicates that the data for this row is not related to a COVID-19 ...",
     "disaster": None},
    {"code": "B", "title": "Additional Supplemental Appropriations for Disaster Relief Requirements", "disaster": None},
    {"code": "W", "title": "Emergency Security Supplemental Appropriations Act, 2021", "disaster": None},
    {"code": "Z", "title": "Infrastructure Investment and Jobs Act", "disaster": "infrastructure"},
]}


def test_emergency_codes_come_from_official_titles():
    assert fetch_emergency_codes(lambda url: DEF_CODES) == {"B", "W"}


def test_award_with_emergency_code_is_flagged():
    item = {"generated_internal_id": "k", "def_codes": ["Q", "B"], "Funding Sub Agency": "FEMA"}
    row = parse_award(item, {"B", "W"})
    assert row["is_def_emergency"] == 1 and row["funding_sub_agency"] == "FEMA"
    assert parse_award({**item, "def_codes": ["Q"]}, {"B", "W"})["is_def_emergency"] == 0


@pytest.mark.parametrize("contract, noncompetitive, emergency", [
    ({"extent_competed": "A"}, 0, 0),                                       # full and open
    ({"extent_competed": "C", "other_than_full_and_open": "ONE"}, 1, 0),    # sole source
    ({"extent_competed": "G"}, 1, 0),                                       # not competed (simplified)
    ({"extent_competed": "NDO"}, 1, 0),                                     # non-competitive order
    ({"extent_competed": "C", "other_than_full_and_open": "URG"}, 1, 1),    # urgency
    ({"extent_competed": "A", "national_interest_action": "H25W"}, 0, 1),   # declared disaster response
    ({"extent_competed": "A", "national_interest_action": "NONE"}, 0, 0),
])
def test_detail_page_flags(contract, noncompetitive, emergency):
    facts = parse_detail({"latest_transaction_contract_data": contract,
                          "recipient": {"parent_recipient_name": "PARENT CO"}})
    assert (facts["is_noncompetitive"], facts["is_detail_emergency"]) == (noncompetitive, emergency)
    assert facts["recipient_parent_name"] == "PARENT CO"


def test_only_small_in_scope_awards_get_detail_pages(conn):
    dhs = "Department of Homeland Security"
    add_award(conn, "small_fema", amount=40_000, agency=dhs, sub="Federal Emergency Management Agency")
    add_award(conn, "small_cbp", amount=40_000, agency=dhs, sub="U.S. Customs and Border Protection")
    add_award(conn, "large_doe", amount=9_000_000)  # passes on value alone
    add_award(conn, "old_small", amount=40_000, signed=(date.today() - timedelta(days=40)).isoformat())
    asked = []

    def get_json(url):
        asked.append(url)
        return {"latest_transaction_contract_data": {"extent_competed": "C", "other_than_full_and_open": "ONE"},
                "recipient": {}}

    assert enrich_small_awards(conn, date.today() - timedelta(days=7), get_json=get_json, pause=0) == 1
    assert asked == ["https://api.usaspending.gov/api/v2/awards/small_fema/"]
    row = conn.execute("SELECT * FROM contract_awards WHERE award_key = 'small_fema'").fetchone()
    assert row["is_noncompetitive"] == 1 and row["details_fetched_at"] is not None
    # Already read: not fetched again
    assert enrich_small_awards(conn, date.today() - timedelta(days=7), get_json=get_json, pause=0) == 0


def test_a_failing_detail_page_does_not_stop_the_rest(conn):
    add_award(conn, "a", amount=1_000)
    add_award(conn, "b", amount=1_000)

    def get_json(url):
        if url.endswith("/a/"):
            raise RuntimeError("timeout")
        return {"latest_transaction_contract_data": {}, "recipient": {}}

    assert enrich_small_awards(conn, date.today() - timedelta(days=7), get_json=get_json, pause=0) == 1

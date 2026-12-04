"""Every item sent to the model has a ref it can cite: new items, ended items and
the summary lines. (Real data caught the model citing "ATL" for an ended ground
stop, and citing nothing for a summary line, because neither had a ref.)"""

from __future__ import annotations

import pytest
from helpers import SETTINGS, FakeClient, add_award, add_eia_hours, add_ics, add_kev, faa_snapshot, mark_sources_fresh

from fragility_index.agents.assessment import check_assessment
from fragility_index.agents.evidence import collect_refs, ended_ref
from fragility_index.agents.scoring import score_sector
from fragility_index.storage.database import connect

CITABLE_SECTIONS = ("new_since_last_score", "ended_since_last_score", "recent_activity")


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


def assert_all_citable(evidence):
    refs = []
    for section in CITABLE_SECTIONS:
        for item in evidence.get(section, []):
            assert isinstance(item, dict) and isinstance(item.get("ref"), str) and item["ref"], (section, item)
            refs.append(item["ref"])
    assert len(refs) == len(set(refs)), "duplicate refs"


def seed(conn, sector):
    if sector == "cyber":
        add_kev(conn, "CVE-2099-0001")
        add_ics(conn, "ICSA-99-001")
    elif sector == "transportation":
        faa_snapshot(conn, [("Ground Stop", "ATL", "thunderstorms", None)])
    elif sector == "energy":
        add_eia_hours(conn)
    else:
        add_award(conn, "A1")


@pytest.mark.parametrize("sector", ["cyber", "transportation", "energy", "federal_response"])
def test_every_item_and_summary_line_has_a_ref(conn, sector):
    seed(conn, sector)
    mark_sources_fresh(conn)
    client = FakeClient()
    score_sector(conn, sector, client=client, settings=SETTINGS)
    evidence = client.evidence()
    assert_all_citable(evidence)
    assert [line["ref"] for line in evidence["recent_activity"]] == [
        f"activity:{sector}:1", f"activity:{sector}:2"][: len(evidence["recent_activity"])]


def test_ended_items_have_refs_the_model_can_cite(conn):
    client = FakeClient()
    faa_snapshot(conn, [("Ground Stop", "ATL", "equipment", None), ("Ground Delay Programs", "SFO", "wind", 70)])
    mark_sources_fresh(conn)
    score_sector(conn, "transportation", client=client, settings=SETTINGS)
    faa_snapshot(conn, [])
    score_sector(conn, "transportation", client=client, settings=SETTINGS)
    evidence = client.evidence()
    assert_all_citable(evidence)
    refs = {i["ref"] for i in evidence["ended_since_last_score"]}
    assert refs == {"ended:faa:ATL:ground_stop:active", "ended:faa:SFO:ground_delay_programs:60-119_min"}
    assert refs <= collect_refs(evidence)


def test_score_12s_answer_would_now_pass_the_citation_check(conn):
    """The real answer that exposed the problem, with the refs it can now use."""
    from fragility_index.agents.assessment import Driver, MeterAssessment
    client = FakeClient()
    faa_snapshot(conn, [("Ground Stop Programs", "ATL", "weather", None)])
    mark_sources_fresh(conn)
    score_sector(conn, "transportation", client=client, settings=SETTINGS)
    faa_snapshot(conn, [])
    score_sector(conn, "transportation", client=client, settings=SETTINGS)
    evidence = client.evidence()
    answer = MeterAssessment(
        score=11, headline="A few airports have routine delays", explanation="Atlanta's ground stop cleared.",
        drivers=[
            Driver(finding="The ground stop at Atlanta has ended.",
                   evidence_refs=["ended:faa:ATL:ground_stop_programs:active"], effect="lowers"),
            Driver(finding="Ground stops at 2 airports in the last 24 hours, within routine levels.",
                   evidence_refs=["activity:transportation:1"], effect="raises"),
        ],
        confidence="medium", data_gaps=[],
    )
    assert check_assessment(answer, collect_refs(evidence), 13) == []


@pytest.mark.parametrize("key, ref", [
    ("Ground Stop Programs|ATL|active", "ended:faa:ATL:ground_stop_programs:active"),
    ("Ground Delay Programs|sfo|60-119 min", "ended:faa:SFO:ground_delay_programs:60-119_min"),
    ("national_band:1", "ended:national_band:1"),
    ("operators_off_band:0", "ended:operators_off_band:0"),
])
def test_ended_ref_format(key, ref):
    assert ended_ref(key) == ref

"""Guardrail claim checks (spec 9.4e): 'confirmed' on non-primary items, and events
called linked or coordinated without evidence. Each rule has cases that must warn and
cases that must not, including negations."""

from __future__ import annotations

import pytest
from helpers import assessment as plain_assessment

from fragility_index.agents.assessment import Driver, MeterAssessment
from fragility_index.agents.guardrails import check_claims, non_primary_refs

CONFIRMED_WARNING = "calls provisional (non-primary) items confirmed"
LINKED_WARNING = "calls events linked without shared evidence"
COORDINATED_WARNING = "calls events coordinated"

ENERGY_EVIDENCE = {
    "sector": "energy",
    "new_since_last_score": [
        {"ref": "eia:national:2099-01-01T00/2099-01-01T05", "national_pct_vs_forecast": -1.0},
        {"ref": "flag:operator_drop:BBB:2099-01-01T06", "status": "CONFIRMED by radar (counts fully)"},
    ],
    "provisional_hours": {
        "status": "PROVISIONAL",
        "hours": [{"ref": "eia:provisional:2099-01-01T07"}],
        "open_flags": [{"ref": "flag:operator_drop:AAA:2099-01-01T07", "type": "operator_drop"}],
    },
}

CYBER_EVIDENCE = {
    "sector": "cyber",
    "new_since_last_score": [
        {"ref": "kev:CVE-2099-0001", "vendor": "Siemens", "product": "SIMATIC"},
        {"ref": "kev:CVE-2099-0002", "vendor": "Siemens", "product": "SCALANCE"},
        {"ref": "kev:CVE-2099-0003", "vendor": "Acme", "product": "Widget"},
        {"ref": "ics:ICSA-99-001", "title": "Siemens SIMATIC S7", "cves": ["CVE-2099-0009"]},
        {"ref": "ics:ICSA-99-002", "title": "Rockwell PLC", "cves": ["CVE-2099-0003"]},
        {"ref": "ics:ICSA-99-003", "title": "Moxa switch", "cves": ["CVE-2099-0777"]},
        {"ref": "report:1", "threat_actor": "Volt Typhoon"},
        {"ref": "report:2", "threat_actor": "volt typhoon"},
    ],
}


def answer(headline="Grid demand near normal", explanation="Demand is close to forecast.",
           drivers=(("Demand near forecast.", ["eia:national:2099-01-01T00/2099-01-01T05"]),), data_gaps=()):
    return MeterAssessment(
        score=10, headline=headline, explanation=explanation, confidence="medium", data_gaps=list(data_gaps),
        drivers=[Driver(finding=f, evidence_refs=list(r), effect="raises") for f, r in drivers],
    )


def warns(warnings, prefix):
    return any(w.startswith(prefix) for w in warnings)


def test_non_primary_refs_are_the_provisional_section():
    assert non_primary_refs(ENERGY_EVIDENCE) == {"eia:provisional:2099-01-01T07",
                                                 "flag:operator_drop:AAA:2099-01-01T07"}
    assert non_primary_refs(CYBER_EVIDENCE) == set()


def test_plain_answers_raise_no_claim_warnings():
    assert check_claims(plain_assessment(refs=["kev:CVE-2099-0001"]), CYBER_EVIDENCE) == []
    assert check_claims(answer(), ENERGY_EVIDENCE) == []


# --- "Confirmed" -----------------------------------------------------------------------


@pytest.mark.parametrize("finding, refs", [
    ("Confirmed demand drop at AAA.", ["eia:provisional:2099-01-01T07"]),
    ("A drop at AAA is confirmed.", ["flag:operator_drop:AAA:2099-01-01T07"]),
    ("Newest hour confirms a national dip.", ["eia:provisional:2099-01-01T07", "eia:national:2099-01-01T00/2099-01-01T05"]),
])
def test_confirmed_on_a_provisional_item_warns(finding, refs):
    warnings = check_claims(answer(drivers=((finding, refs),)), ENERGY_EVIDENCE)
    assert warnings == [f"{CONFIRMED_WARNING}: driver 1"]


@pytest.mark.parametrize("finding, refs", [
    ("The AAA drop is not yet confirmed.", ["eia:provisional:2099-01-01T07"]),
    ("An unconfirmed dip at AAA.", ["flag:operator_drop:AAA:2099-01-01T07"]),
    ("The AAA dip stays flagged until confirmed.", ["flag:operator_drop:AAA:2099-01-01T07"]),
    ("A drop at BBB was confirmed by an outage tracker.", ["flag:operator_drop:BBB:2099-01-01T06"]),
    ("Confirmed hours show demand near forecast.", ["eia:national:2099-01-01T00/2099-01-01T05"]),
])
def test_confirmed_without_a_provisional_claim_passes(finding, refs):
    assert check_claims(answer(drivers=((finding, refs),)), ENERGY_EVIDENCE) == []


def test_government_sources_are_primary_for_their_own_facts():
    a = answer(headline="CISA confirms active exploitation of a Siemens flaw",
               explanation="CISA confirmed exploitation, flagged in its catalog.",
               drivers=(("CISA confirms active exploitation.", ["kev:CVE-2099-0001"]),))
    assert check_claims(a, CYBER_EVIDENCE) == []


def test_confirmed_in_uncited_text_about_provisional_data_warns():
    a = answer(explanation="Demand is near forecast. The provisional drop at AAA was confirmed.",
               data_gaps=["Flagged hours are confirmed later."])
    assert check_claims(a, ENERGY_EVIDENCE) == [f"{CONFIRMED_WARNING}: explanation, data gap 1"]


@pytest.mark.parametrize("explanation", [
    "Confirmed hours show normal demand; the provisional hour is flagged, not scored.",
    "The provisional dip is unconfirmed.",
    "A flagged drop at AAA awaits confirmation.",
    "Demand was confirmed near forecast across operators.",  # no provisional item named
])
def test_uncited_text_without_a_provisional_claim_passes(explanation):
    assert check_claims(answer(explanation=explanation), ENERGY_EVIDENCE) == []


# --- "Linked" --------------------------------------------------------------------------


@pytest.mark.parametrize("refs, why", [
    (["ics:ICSA-99-002", "kev:CVE-2099-0003"], "same CVE"),
    (["kev:CVE-2099-0001", "kev:CVE-2099-0002"], "same vendor"),
    (["kev:CVE-2099-0001", "ics:ICSA-99-001"], "vendor named in the advisory title"),
    (["report:1", "report:2"], "same threat actor"),
])
def test_linked_with_shared_evidence_passes(refs, why):
    a = answer(drivers=(("The two items are linked to each other.", refs),))
    assert check_claims(a, CYBER_EVIDENCE) == [], why


@pytest.mark.parametrize("finding", [
    "The two advisories are linked.",
    "These are related incidents.",
    "The flaws appear to be connected to each other.",
])
def test_linked_without_shared_evidence_warns(finding):
    a = answer(drivers=((finding, ["kev:CVE-2099-0003", "ics:ICSA-99-003"]),))
    assert check_claims(a, CYBER_EVIDENCE) == [f"{LINKED_WARNING} (same CVE, vendor or actor): driver 1"]


@pytest.mark.parametrize("text", [
    "Delays at ATL and CLT are linked to thunderstorms.",
    "There is no sign the outages are linked.",
    "Nothing suggests these advisories are related.",
    "One flaw is used in ransomware campaigns.",
])
def test_cause_wording_and_negations_are_not_link_claims(text):
    a = answer(explanation=text, drivers=((text, ["kev:CVE-2099-0003", "ics:ICSA-99-003"]),))
    assert check_claims(a, CYBER_EVIDENCE) == []


def test_linked_in_uncited_text_needs_a_driver_with_shared_evidence():
    unsupported = answer(explanation="The new flaws are linked.",
                         drivers=(("Two new flaws.", ["kev:CVE-2099-0003", "ics:ICSA-99-003"]),))
    supported = answer(explanation="The new flaws are linked.",
                       drivers=(("Same flaw in two lists.", ["ics:ICSA-99-002", "kev:CVE-2099-0003"]),))
    assert check_claims(unsupported, CYBER_EVIDENCE) == [f"{LINKED_WARNING} (same CVE, vendor or actor): explanation"]
    assert check_claims(supported, CYBER_EVIDENCE) == []


# --- "Coordinated" ---------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    "A coordinated attack on water utilities.",
    "The intrusions look orchestrated.",
    "Both flaws were exploited by the same threat actor.",
    "Part of a larger campaign against the grid.",
    "A wave of attacks on industrial equipment.",
])
def test_coordinated_always_warns_even_with_shared_evidence(text):
    a = answer(headline=text, drivers=(("Same flaw in two lists.", ["ics:ICSA-99-002", "kev:CVE-2099-0003"]),))
    assert check_claims(a, CYBER_EVIDENCE) == [f"{COORDINATED_WARNING}, which no source can show: headline"]


@pytest.mark.parametrize("text", [
    "There is no evidence of a coordinated campaign.",
    "Nothing indicates the same actor is involved.",
    "The advisory was published through coordinated vulnerability disclosure.",
    "Times are in Coordinated Universal Time.",
    "The FAA coordinated with airlines on reroutes.",
])
def test_negated_or_unrelated_coordinated_wording_passes(text):
    assert check_claims(answer(explanation=text), CYBER_EVIDENCE) == []


def test_each_rule_reports_every_place_it_fired():
    a = answer(headline="Coordinated outages", explanation="The outages are coordinated.",
               drivers=(("A coordinated drop is confirmed.", ["eia:provisional:2099-01-01T07"]),))
    assert check_claims(a, ENERGY_EVIDENCE) == [
        f"{CONFIRMED_WARNING}: driver 1",
        f"{COORDINATED_WARNING}, which no source can show: driver 1, headline, explanation",
    ]

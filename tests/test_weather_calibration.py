"""Weather calibration: routine weather stays normal, major weather moves the meter.

Two layers:
- Free checks (always run): the instructions say the right things, and the scenarios
  build into the evidence the model would see.
- Live checks (cost real money, about 1-2 cents each): the scenarios are sent to
  Claude and the scores are checked. They run only with RUN_LIVE_EVALS=1 and an
  Anthropic key, e.g.  RUN_LIVE_EVALS=1 pytest tests/test_weather_calibration.py
"""

import os

import pytest
from datetime import date, timedelta

from helpers import FakeClient, faa_snapshot, mark_sources_fresh, set_hour

from fragility_index.agents.alerts import national_ground_stop
from fragility_index.agents.evidence import build_snapshot
from fragility_index.agents.prompts import RESCORE_NOTE, SYSTEM_PROMPT
from fragility_index.agents.scoring import ScoringSettings, has_credentials, score_sector
from fragility_index.storage.database import connect, latest_score

ROUTINE_MAX = 15  # "roughly 15 or below"
MAJOR_MIN = 40  # out of normal and guarded: clearly moves the meter

live = pytest.mark.skipif(
    os.environ.get("RUN_LIVE_EVALS") != "1" or not has_credentials(),
    reason="live model check: set RUN_LIVE_EVALS=1 (costs about 1-2 cents per test)",
)


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


# --- Scenarios ------------------------------------------------------------------------


def routine_atlanta_thunderstorm(conn):
    """A summer afternoon: thunderstorms stop departures at Atlanta for an hour."""
    faa_snapshot(conn, [
        ("Ground Stop Programs", "ATL", "WX:Thunderstorms", None),
        ("General Arrival/Departure Delay Info", "ATL", "WX:Thunderstorms", 55),
    ])


WINTER_STORM_STOPS = ["ORD", "MDW", "DTW", "MSP", "CLE", "PIT", "JFK", "LGA", "EWR", "PHL",
                      "BWI", "DCA", "IAD", "BOS", "BDL", "DEN", "STL", "MCI"]


def winter_storm_airports(conn):
    """A multi-state blizzard and ice storm from the Rockies to New England."""
    events = [("Ground Stop Programs", a, "WX:Snow/Ice, deicing", None) for a in WINTER_STORM_STOPS]
    events += [
        ("Airport Closures", "CLE", "!CLE AD AP CLSD SNOW REMOVAL", None),
        ("Airport Closures", "PIT", "!PIT AD AP CLSD ICE ACCUMULATION", None),
        ("Ground Delay Programs", "ATL", "WX:Snow/Ice", 140),
        ("Ground Delay Programs", "CLT", "WX:Snow/Ice", 125),
    ]
    faa_snapshot(conn, events)


GRID_OPERATORS = {
    # Operators hit by the storm (load lost to outages), across several regions
    "ERCO": "Electric Reliability Council of Texas", "SWPP": "Southwest Power Pool",
    "MISO": "Midcontinent ISO", "PJM": "PJM Interconnection", "TVA": "Tennessee Valley Authority",
    "OKGE": "Oklahoma Gas and Electric", "AECI": "Associated Electric Cooperative",
    "LGEE": "Louisville Gas and Electric and Kentucky Utilities", "DUK": "Duke Energy Carolinas",
    "CPLE": "Duke Energy Progress East", "SOCO": "Southern Company", "EPE": "El Paso Electric",
    "SPA": "Southwestern Power Administration", "NYIS": "New York ISO",
    # Operators outside the storm
    "CISO": "California ISO", "BPAT": "Bonneville Power Administration", "PACW": "PacifiCorp West",
    "NEVP": "Nevada Power", "AZPS": "Arizona Public Service", "FPL": "Florida Power and Light",
}
STORM_HIT = list(GRID_OPERATORS)[:14]


def winter_storm_grid(conn):
    """Confirmed hours: 14 operators in the central and eastern US serve 25-40% less
    than forecast, because customers have lost power. The West and Florida are normal."""
    yesterday = (date.today() - timedelta(days=1)).isoformat()  # realistic dates: the model distrusts odd ones
    for h in range(8):
        for i, (code, name) in enumerate(GRID_OPERATORS.items()):
            actual = 100.0 - (25 + i % 4 * 5) if code in STORM_HIT else 101.0
            set_hour(conn, h, code, actual, name=name, day=yesterday)


# --- Free checks ----------------------------------------------------------------------


def test_instructions_carry_the_weather_rules():
    text = " ".join(SYSTEM_PROMPT.split())
    assert "Routine weather keeps a meter in the normal band, about 15 or below" in text
    assert "multi-state power outages" in text and "hurricane causing damage well inland" in text
    assert "several modes of transport at once" in text
    assert "never on whether it was an attack" in text
    assert "even at a major hub such as Atlanta" in text  # transportation guide
    assert "load lost to outages" in text  # energy guide


def test_routine_scenario_builds_as_expected(conn):
    routine_atlanta_thunderstorm(conn)
    snap = build_snapshot(conn, "transportation")
    assert {i["airport"] for i in snap.items.values()} == {"ATL"}
    assert national_ground_stop(conn) is None


def test_winter_storm_scenarios_build_as_expected(conn):
    winter_storm_airports(conn)
    assert len(national_ground_stop(conn)["regions"]) >= 4  # several regions at once
    winter_storm_grid(conn)
    energy = build_snapshot(conn, "energy")
    operators = next(v for k, v in energy.items.items() if k.startswith("operators_off_band"))
    national = next(v for k, v in energy.items.items() if k.startswith("national_band"))
    assert operators["operators_15pct_off_forecast"] == 14
    assert national["national_pct_vs_forecast"] < -20


def test_rescore_judges_afresh_and_says_why(conn):
    routine_atlanta_thunderstorm(conn)
    client = FakeClient(score=32)
    score_sector(conn, "transportation", client=client)
    assert score_sector(conn, "transportation", client=client).not_modified  # nothing changed...
    score_sector(conn, "transportation", client=client, rescore=True)  # ...but a rescore calls anyway
    assert client.calls == 2
    message = client.requests[-1]["messages"][0]["content"]
    assert RESCORE_NOTE in message and "Previous score: 32" in message
    assert client.evidence()["rescore_after_instruction_change"] is True
    assert len(client.evidence()["new_since_last_score"]) == 2  # all current items


# --- Live checks (real model, real cost) ----------------------------------------------


@pytest.fixture(params=["memory_off", "memory_on"])
def memory_mode(request, monkeypatch):
    """Each live check runs twice: with the old prompt, and with the memory prompt (the
    memory guide in the system prompt; the scenario's database indexed for real)."""
    monkeypatch.setenv("MEMORY_IN_PROMPT", "1" if request.param == "memory_on" else "0")
    return request.param


def live_score(conn, sector, memory_mode="memory_off"):
    mark_sources_fresh(conn)  # as in real use: the collectors have just run
    if memory_mode == "memory_on":
        from fragility_index.memory.indexer import index_memory
        index_memory(conn)  # real local model, so the scorer finds memory ready
    score_sector(conn, sector, settings=ScoringSettings.from_env())
    row = latest_score(conn, sector)
    print(f"\n{sector} [{memory_mode}]: {row['score']} ({row['level']}) {row['headline']} [${row['cost_usd']:.4f}]")
    return row["score"]


@live
def test_live_routine_atlanta_thunderstorm_stays_normal(conn, memory_mode):
    routine_atlanta_thunderstorm(conn)
    assert live_score(conn, "transportation", memory_mode) <= ROUTINE_MAX


@live
def test_live_winter_storm_moves_transportation(conn, memory_mode):
    winter_storm_airports(conn)
    assert live_score(conn, "transportation", memory_mode) >= MAJOR_MIN


@live
def test_live_winter_storm_outages_move_energy(conn, memory_mode):
    winter_storm_grid(conn)
    assert live_score(conn, "energy", memory_mode) >= MAJOR_MIN

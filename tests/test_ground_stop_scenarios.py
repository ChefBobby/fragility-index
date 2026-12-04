"""The national ground stop rule, on synthetic FAA snapshots in the real XML format.

The snapshots go through the same parser and save path as live data. We have never
captured a real national ground stop, so the exact way FAA's feed would show one is
unknown; the January 2023 scenario is tested in both plausible forms.
"""

import logging

import pytest

from fragility_index.agents.alerts import national_ground_stop, run_alerts
from fragility_index.collectors.faa_status import parse_status, save_snapshot
from fragility_index.storage.database import connect, dashboard_alerts


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


_update = iter(range(1000))


def feed(conn, stops):
    """Save an FAA status snapshot whose only events are ground stops: (airport, reason)."""
    programs = "".join(
        f"<Program><ARPT>{a}</ARPT><Reason>{r}</Reason><End_Time>9:00 am EST</End_Time></Program>"
        for a, r in stops
    )
    xml = (
        f"<AIRPORT_STATUS_INFORMATION><Update_Time>Wed Jan 11 07:{next(_update) % 60:02d}:00 2023 GMT</Update_Time>"
        f"<Delay_type><Name>Ground Stop Programs</Name><Ground_Stop_List>{programs}</Ground_Stop_List>"
        "</Delay_type></AIRPORT_STATUS_INFORMATION>"
    ).encode()
    assert save_snapshot(conn, parse_status(xml))


# Busiest airports across all nine FAA regions.
NOTAM_AIRPORTS = [
    "ATL", "DFW", "DEN", "ORD", "LAX", "JFK", "LAS", "MCO", "MIA", "CLT", "SEA", "PHX", "EWR", "SFO",
    "IAH", "BOS", "FLL", "MSP", "LGA", "DTW", "PHL", "SLC", "BWI", "DCA", "SAN", "IAD", "TPA", "BNA",
    "AUS", "MDW", "HNL", "DAL", "PDX", "STL", "RDU", "HOU", "SMF", "MSY", "SJC", "MCI", "ANC", "PVD",
]


def test_january_2023_notam_outage_listed_airport_by_airport_fires(conn):
    """11 Jan 2023: the NOTAM system failed and FAA stopped all domestic departures.
    Modeled here as the feed listing a ground stop at every major airport."""
    feed(conn, [(a, "NOTAM SYSTEM OUTAGE") for a in NOTAM_AIRPORTS])
    match = national_ground_stop(conn)
    assert match is not None and match["explicit_national"] is False  # caught by the 10+/3-region rule
    assert len(match["airports"]) == 42 and len(match["regions"]) == 9


def test_january_2023_notam_outage_as_one_national_entry_fires(conn):
    """The same event, if the feed shows it as a single nationwide entry."""
    feed(conn, [("ALL", "NATIONWIDE GROUND STOP DUE TO NOTAM SYSTEM OUTAGE")])
    assert national_ground_stop(conn)["explicit_national"] is True


def test_notam_outage_raises_one_critical_alert(conn, caplog):
    run_alerts(conn)  # first run: starting point
    with caplog.at_level(logging.WARNING):
        for _ in range(4):  # the stop lasted ~90 minutes: several snapshots
            feed(conn, [(a, "NOTAM SYSTEM OUTAGE") for a in NOTAM_AIRPORTS])
            run_alerts(conn)
    [alert] = dashboard_alerts(conn)
    assert alert["rule"] == "national_ground_stop"
    assert alert["title"] == "Ground stops at 42 airports in 9 FAA regions"
    assert caplog.text.count("CRITICAL ALERT [national_ground_stop]") == 1


def test_weather_ground_stops_in_one_region_do_not_fire(conn):
    """Thunderstorms across Florida and the Southeast: 12 ground stops, all in the
    FAA's Southern region. Serious for travelers, but regional, not national."""
    southeast = ["MCO", "MIA", "FLL", "TPA", "JAX", "RSW", "PBI", "ATL", "SAV", "CHS", "CLT", "RDU"]
    feed(conn, [(a, "WX:Thunderstorms") for a in southeast])
    assert national_ground_stop(conn) is None
    run_alerts(conn)
    feed(conn, [(a, "WX:Thunderstorms") for a in southeast])
    run_alerts(conn)
    assert dashboard_alerts(conn) == []


# --- Airports outside the map ------------------------------------------------------------


def test_unmapped_airports_count_toward_ten_but_not_toward_regions(conn, caplog):
    small = ["XAA", "XAB", "XAC", "XAD", "XAE", "XAF", "XAG"]  # not in faa_regions.py
    feed(conn, [(a, "WX:Snow") for a in small + ["BOS", "ATL", "DEN"]])  # 3 mapped, 3 regions
    with caplog.at_level(logging.INFO):
        match = national_ground_stop(conn)
    assert match and len(match["airports"]) == 10 and len(match["regions"]) == 3
    assert match["unmapped_airports"] == small
    assert "no FAA region on file" in caplog.text


def test_stops_only_at_unmapped_airports_cannot_show_three_regions(conn):
    """The known limit: with no region on file, the 3-region test can't pass."""
    feed(conn, [(f"Y{c}{c}", "WX:Snow") for c in "ABCDEFGHIJKL"])
    assert national_ground_stop(conn) is None

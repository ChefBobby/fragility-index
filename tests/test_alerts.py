"""Rule-based critical alerts. No AI model involved."""

import logging

import pytest
from helpers import add_ics, add_kev, faa_snapshot

from fragility_index.agents.alerts import national_ground_stop, run_alerts
from fragility_index.storage.database import connect, dashboard_alerts


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


@pytest.fixture
def vendors(tmp_path):
    path = tmp_path / "vendors.txt"
    path.write_text("# comment\nSiemens\nSchneider Electric\n")
    return path


def started(conn, vendors):
    """Run once on an empty-ish database so later runs alert normally."""
    run_alerts(conn, vendors)


def test_first_run_records_existing_matches_without_alerting(conn, vendors, caplog):
    add_ics(conn, "ICSA-99-001-01", cvss=9.8)
    with caplog.at_level(logging.WARNING):
        result = run_alerts(conn, vendors)
    assert result.new == 0 and "starting point" in result.note
    assert dashboard_alerts(conn) == []
    assert conn.execute("SELECT status FROM alerts").fetchone()[0] == "baseline"
    assert "CRITICAL ALERT" not in caplog.text


def test_critical_ics_advisory_alerts_once(conn, vendors, caplog):
    started(conn, vendors)
    add_ics(conn, "ICSA-99-002-01", cvss=9.0)
    add_ics(conn, "ICSA-99-003-01", cvss=8.9)  # below the threshold
    with caplog.at_level(logging.WARNING):
        assert run_alerts(conn, vendors).new == 1
    assert run_alerts(conn, vendors).new == 0  # deduplicated
    [alert] = dashboard_alerts(conn)
    assert alert["rule"] == "ics_critical" and "ICSA-99-002-01" in alert["alert_key"]
    assert "CRITICAL ALERT [ics_critical]" in caplog.text


def test_kev_from_listed_vendor_alerts(conn, vendors):
    started(conn, vendors)
    add_kev(conn, "CVE-2099-0001", vendor="Siemens Energy")  # longer name still matches
    add_kev(conn, "CVE-2099-0002", vendor="Microsoft")
    run_alerts(conn, vendors)
    assert [a["alert_key"] for a in dashboard_alerts(conn)] == ["kev_energy_water:CVE-2099-0001"]


def test_kev_from_vendor_named_in_energy_or_water_advisory_alerts(conn, vendors):
    add_ics(conn, "ICSA-99-004-01", cvss=6.0, sectors=("Water and Wastewater Systems",), title="Zentrix Pump HMI")
    add_ics(conn, "ICSA-99-005-01", cvss=6.0, sectors=("Healthcare",), title="Medico Monitor")
    started(conn, vendors)
    add_kev(conn, "CVE-2099-0003", vendor="Zentrix")
    add_kev(conn, "CVE-2099-0004", vendor="Medico")
    run_alerts(conn, vendors)
    assert [a["alert_key"] for a in dashboard_alerts(conn)] == ["kev_energy_water:CVE-2099-0003"]


def test_vendor_match_needs_a_whole_word(conn, vendors):
    started(conn, vendors)
    add_kev(conn, "CVE-2099-0005", vendor="Siemensville Tools")
    run_alerts(conn, vendors)
    assert dashboard_alerts(conn) == []


def stops(airports):
    return [("Ground Stop", a, "weather", None) for a in airports]


def test_explicit_national_ground_stop(conn):
    faa_snapshot(conn, [("Ground Stop", "ALL", "national ground stop: system outage", None)])
    assert national_ground_stop(conn)["explicit_national"] is True


def test_national_wording_in_reason_counts(conn):
    faa_snapshot(conn, [("Ground Stop", "ORD", "Nationwide ground stop due to equipment outage", None)])
    assert national_ground_stop(conn)["explicit_national"] is True


def test_ten_airports_across_three_regions(conn):
    # Eastern: JFK EWR PHL; Southern: ATL CLT MIA; Great Lakes: ORD DTW MSP; New England: BOS
    faa_snapshot(conn, stops(["JFK", "EWR", "PHL", "ATL", "CLT", "MIA", "ORD", "DTW", "MSP", "BOS"]))
    match = national_ground_stop(conn)
    assert match and len(match["airports"]) == 10 and len(match["regions"]) == 4


def test_ten_airports_in_only_two_regions_is_not_national(conn):
    faa_snapshot(conn, stops(["JFK", "LGA", "EWR", "PHL", "BWI", "DCA", "IAD", "ATL", "CLT", "MIA"]))
    assert national_ground_stop(conn) is None


def test_nine_airports_is_not_enough(conn):
    faa_snapshot(conn, stops(["JFK", "EWR", "PHL", "ATL", "CLT", "MIA", "ORD", "DTW", "MSP"]))
    assert national_ground_stop(conn) is None


def test_ground_stop_alerts_once_per_episode(conn, vendors):
    started(conn, vendors)
    for _ in range(3):  # the same national stop seen in three snapshots
        faa_snapshot(conn, [("Ground Stop", "ALL", "national ground stop", None)])
        run_alerts(conn, vendors)
    assert len(dashboard_alerts(conn)) == 1
    faa_snapshot(conn, [])  # ended
    run_alerts(conn, vendors)
    faa_snapshot(conn, [("Ground Stop", "ALL", "national ground stop", None)])  # a new episode
    run_alerts(conn, vendors)
    assert len(dashboard_alerts(conn)) == 2
    assert dashboard_alerts(conn)[0]["sector"] == "transportation"

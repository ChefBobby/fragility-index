"""Tests for the EIA grid collector. Fake responses replace the internet."""

import pytest
import requests

from fragility_index.collectors import eia_grid
from fragility_index.collectors.base import SkipRun
from fragility_index.collectors.eia_grid import EiaError, _get_json, fetch_rows, parse_row
from fragility_index.storage.database import connect

FAKE_KEY = "test-key-1234567890"


def eia_row(period, respondent, series_type, value):
    return {
        "period": period,
        "respondent": respondent,
        "respondent-name": f"{respondent} Sample Grid",
        "type": series_type,
        "type-name": "Demand" if series_type == "D" else "Day-ahead demand forecast",
        "value": value,
        "value-units": "megawatthours",
    }


def test_missing_key_skips_instead_of_failing(tmp_path, monkeypatch):
    monkeypatch.delenv("EIA_API_KEY", raising=False)
    conn = connect(tmp_path / "test.db")
    with pytest.raises(SkipRun):
        eia_grid.collect(conn)
    conn.close()


def test_fetch_follows_offsets_until_total_reached(monkeypatch):
    monkeypatch.setattr(eia_grid, "PAGE_SIZE", 2)
    all_rows = [eia_row("2099-01-01T0%d" % i, "AAA", "D", "100") for i in range(5)]
    offsets = []

    def fake_get(key, params):
        offset = dict(params)["offset"]
        offsets.append(offset)
        return {"response": {"total": "5", "data": all_rows[offset : offset + 2]}}

    rows = fetch_rows(FAKE_KEY, "2099-01-01T00", get_json=fake_get)
    assert len(rows) == 5
    assert offsets == [0, 2, 4]


def test_parse_row_converts_value_and_skips_incomplete():
    row = parse_row(eia_row("2099-01-01T08", "ERCO", "DF", "41250"))
    assert row == {
        "period": "2099-01-01T08",
        "respondent": "ERCO",
        "series_type": "DF",
        "respondent_name": "ERCO Sample Grid",
        "type_name": "Day-ahead demand forecast",
        "value": 41250.0,
        "units": "megawatthours",
    }
    assert parse_row(eia_row("2099-01-01T08", "ERCO", "D", None))["value"] is None
    assert parse_row({"period": "2099-01-01T08"}) is None


def test_collect_saves_rows_and_reruns_update_in_place(tmp_path, monkeypatch):
    monkeypatch.setenv("EIA_API_KEY", FAKE_KEY)
    served = [eia_row("2099-01-01T08", "ERCO", "D", "40000"),
              eia_row("2099-01-01T08", "ERCO", "DF", "41000")]
    monkeypatch.setattr(
        eia_grid, "fetch_rows", lambda key, start: list(served)
    )
    conn = connect(tmp_path / "test.db")
    assert eia_grid.collect(conn).new == 2

    served[0] = eia_row("2099-01-01T08", "ERCO", "D", "40500")  # EIA revised the number
    assert eia_grid.collect(conn).new == 0
    value = conn.execute(
        "SELECT value FROM eia_grid_hourly WHERE series_type = 'D'"
    ).fetchone()[0]
    assert value == 40500.0
    conn.close()


def test_api_key_never_appears_in_error_messages(monkeypatch):
    def failing_get(url, params=None, **kwargs):
        # Real requests errors include the full URL, key and all
        raise requests.HTTPError(f"500 Server Error for url: {url}?api_key={FAKE_KEY}&x=1")

    monkeypatch.setattr(eia_grid, "http_get", failing_get)
    with pytest.raises(EiaError) as caught:
        _get_json(FAKE_KEY, [("api_key", FAKE_KEY)])
    assert FAKE_KEY not in str(caught.value)
    assert "***" in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


@pytest.mark.parametrize("reported", ["-5", -0.1])
def test_negative_demand_means_not_reported(reported):
    assert parse_row(eia_row("2099-01-01T08", "PSCO", "D", reported))["value"] is None


@pytest.mark.parametrize("reported", ["0", 0])
def test_zero_demand_is_kept_so_it_can_be_flagged(reported):
    # Usually "not reported yet", possibly a real collapse: the energy meter decides.
    assert parse_row(eia_row("2099-01-01T08", "PSCO", "D", reported))["value"] == 0.0

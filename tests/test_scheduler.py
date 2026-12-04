"""Tests for the scheduler, using fake collectors so nothing touches the internet."""

from datetime import datetime, timedelta, timezone

import pytest

from fragility_index.collectors.base import CollectResult, Collector, SkipRun
from fragility_index.scheduler import is_due, mark_interrupted_runs, run_due
from fragility_index.storage.database import connect, last_run, start_run


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "test.db")
    yield connection
    connection.close()


def make_collector(name, behavior, interval=timedelta(hours=1)):
    calls = []

    def collect(conn):
        calls.append(1)
        return behavior()

    return Collector(name=name, description=name, interval=interval, collect=collect), calls


def ok():
    return CollectResult(records=5, new=2, note="fine")


def boom():
    raise RuntimeError("source is down")


def skip():
    raise SkipRun("no API key yet")


def test_never_run_collector_is_due(conn):
    collector, _ = make_collector("a", ok)
    assert is_due(conn, collector, datetime.now(timezone.utc))


def test_collector_not_due_until_interval_passes(conn):
    collector, calls = make_collector("a", ok)
    t0 = datetime.now(timezone.utc)
    run_due(conn, [collector], now=t0)
    run_due(conn, [collector], now=t0 + timedelta(minutes=30))
    assert len(calls) == 1  # second call was too soon
    assert is_due(conn, collector, t0 + timedelta(hours=1, minutes=1))


def test_grace_period_tolerates_slightly_early_runs(conn):
    collector, _ = make_collector("fast", ok, interval=timedelta(minutes=15))
    run_due(conn, [collector])
    # launchd fired a few seconds before the 15 minutes were up
    almost = datetime.now(timezone.utc) + timedelta(minutes=14, seconds=50)
    assert is_due(conn, collector, almost)


def test_one_failure_does_not_stop_the_others(conn):
    broken, _ = make_collector("broken", boom)
    healthy, healthy_calls = make_collector("healthy", ok)
    outcomes = run_due(conn, [broken, healthy])
    assert outcomes == {"broken": "error", "healthy": "success"}
    assert len(healthy_calls) == 1
    assert "source is down" in last_run(conn, "broken")["message"]


def test_failed_collector_is_retried_on_next_tick(conn):
    broken, calls = make_collector("broken", boom)
    t0 = datetime.now(timezone.utc)
    run_due(conn, [broken], now=t0)
    run_due(conn, [broken], now=t0 + timedelta(minutes=15))
    assert len(calls) == 2  # errors don't count as "done", so it tries again


def test_skip_is_recorded_and_waits_for_interval(conn):
    collector, calls = make_collector("nokey", skip)
    assert run_due(conn, [collector]) == {"nokey": "skipped"}
    run_due(conn, [collector])
    assert len(calls) == 1


def test_success_records_counts(conn):
    collector, _ = make_collector("a", ok)
    run_due(conn, [collector])
    row = last_run(conn, "a")
    assert (row["status"], row["records"], row["new_records"]) == ("success", 5, 2)


def test_force_runs_even_when_not_due(conn):
    collector, calls = make_collector("a", ok)
    run_due(conn, [collector])
    run_due(conn, [collector], force=True)
    assert len(calls) == 2


def test_interrupted_runs_are_marked_as_errors(conn):
    start_run(conn, "a")  # simulates a run that never finished
    mark_interrupted_runs(conn)
    row = last_run(conn, "a")
    assert (row["status"], row["message"]) == ("error", "interrupted")

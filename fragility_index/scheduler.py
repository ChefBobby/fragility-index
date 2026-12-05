"""Runs whichever collectors are due. macOS launchd starts this every 15 minutes.

Usage:
    python -m fragility_index.scheduler            # run collectors that are due
    python -m fragility_index.scheduler --all      # run every collector now
    python -m fragility_index.scheduler --only faa_status
    python -m fragility_index.scheduler --status   # show when each last ran
    python -m fragility_index.scheduler --rescore transportation   # re-judge a meter
    python -m fragility_index.scheduler --memory cyber          # what shadow retrieval logged
    python -m fragility_index.scheduler --memory-preview cyber  # try retrieval now (writes nothing)
    python -m fragility_index.scheduler --compare-memory        # paid: scores with vs without memory
    python -m fragility_index.scheduler --compare-report        # show the latest comparison again
"""

from __future__ import annotations

import argparse
import fcntl
import logging
import sqlite3
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fragility_index.collectors.base import Collector, SkipRun
from fragility_index.collectors.registry import all_jobs, get_collector
from fragility_index.config import DATA_DIR, LOG_DIR
from fragility_index.storage.database import (
    connect,
    cost_summary,
    fallback_counts,
    finish_run,
    last_completed_run,
    last_run,
    start_run,
)

log = logging.getLogger("fragility_index.scheduler")

# launchd fires every 15 minutes, but never to the exact second. Without some slack,
# a run that fires a few seconds early would skip a 15-minute collector for a cycle.
GRACE = timedelta(minutes=2)
LOCK_PATH = DATA_DIR / "scheduler.lock"


def is_due(conn: sqlite3.Connection, collector: Collector, now: datetime) -> bool:
    """True if the collector has never completed, or its interval has passed."""
    row = last_completed_run(conn, collector.name)
    if row is None:
        return True
    last_started = datetime.fromisoformat(row["started_at"])
    return now - last_started >= collector.interval - GRACE


def run_collector(conn: sqlite3.Connection, collector: Collector) -> str:
    """Run one collector, record the outcome, and return its status. Never raises."""
    run_id = start_run(conn, collector.name)
    try:
        result = collector.collect(conn)
    except SkipRun as reason:
        finish_run(conn, run_id, "skipped", message=str(reason))
        log.info("%s skipped: %s", collector.name, reason)
        return "skipped"
    except Exception as exc:  # one broken source must not stop the others
        message = f"{type(exc).__name__}: {exc}"[:500]
        finish_run(conn, run_id, "error", message=message)
        log.exception("%s failed: %s", collector.name, message)
        return "error"

    status = "not_modified" if result.not_modified else "success"
    finish_run(conn, run_id, status, result.records, result.new, result.note or None)
    log.info(
        "%s %s: %d records, %d new. %s",
        collector.name, status, result.records, result.new, result.note,
    )
    return status


def run_due(
    conn: sqlite3.Connection,
    collectors: Sequence[Collector] | None = None,
    *,
    force: bool = False,
    now: datetime | None = None,
) -> dict[str, str]:
    """Run each job that is due (or all of them with force=True)."""
    collectors = all_jobs() if collectors is None else collectors
    now = now or datetime.now(timezone.utc)
    outcomes = {}
    for collector in collectors:
        if force or is_due(conn, collector, now):
            outcomes[collector.name] = run_collector(conn, collector)
    if not outcomes:
        log.debug("Nothing due")
    return outcomes


def mark_interrupted_runs(conn: sqlite3.Connection) -> None:
    """Runs still marked 'running' were cut off (e.g. the Mac slept or restarted).

    Only called while holding the lock, so no other run can really be in progress.
    """
    with conn:
        conn.execute(
            "UPDATE collector_runs SET status = 'error', message = 'interrupted' "
            "WHERE status = 'running'"
        )


@contextmanager
def single_instance(lock_path: Path = LOCK_PATH) -> Iterator[bool]:
    """Yield True if we got the lock, False if another scheduler run is still going."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def print_status(conn: sqlite3.Connection) -> None:
    now = datetime.now(timezone.utc)
    fallbacks = fallback_counts(conn)  # per sector; only scoring jobs have these
    print(
        f"{'JOB':<23} {'EVERY':>6}  {'LAST RUN (UTC)':<20} {'STATUS':<13} "
        f"{'RECORDS':>7} {'FALLBACKS':>9}  NEXT"
    )
    for c in all_jobs():
        row = last_run(conn, c.name)
        done = last_completed_run(conn, c.name)
        minutes = int(c.interval.total_seconds() // 60)
        every = f"{minutes // 60}h" if minutes % 60 == 0 else f"{minutes}m"
        is_scorer = c.name.startswith("score_")
        fb = str(fallbacks.get(c.name.removeprefix("score_"), 0)) if is_scorer else "-"
        if row is None:
            print(f"{c.name:<23} {every:>6}  {'never':<20} {'-':<13} {'-':>7} {fb:>9}  due now")
            continue
        if done is None:
            nxt = "due now"
        else:
            due_at = datetime.fromisoformat(done["started_at"]) + c.interval
            mins = int((due_at - now).total_seconds() // 60)
            nxt = "due now" if mins <= 0 else f"in {mins}m"
        records = "-" if row["records"] is None else str(row["records"])
        started = row["started_at"][:19].replace("T", " ")
        print(f"{c.name:<23} {every:>6}  {started:<20} {row['status']:<13} {records:>7} {fb:>9}  {nxt}")
        if row["status"] in ("error", "skipped") and row["message"]:
            print(f"{'':<23}  └─ {row['message'][:110]}")
    print()
    print_costs(conn, now)
    print()
    print_flags(conn)
    print()
    print_memory_status(conn)


def print_memory_status(conn: sqlite3.Connection) -> None:
    """How much memory holds, and how often shadow retrieval matched (7 days)."""
    kinds = conn.execute(
        "SELECT kind, COUNT(*), SUM(model IS NOT NULL) FROM memory_docs GROUP BY kind ORDER BY kind").fetchall()
    total = sum(k[1] for k in kinds)
    embedded = sum(k[2] or 0 for k in kinds)
    detail = ", ".join(f"{k[0]} {k[1]}" for k in kinds) or "empty (runs with the next memory_index job)"
    print(f"MEMORY  {total} items, {embedded} embedded: {detail}")
    since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
    r = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(items), 0), COALESCE(SUM(matches), 0), COALESCE(SUM(exact_matches), 0), "
        "COALESCE(SUM(similar_matches), 0), COALESCE(SUM(prior_assessments), 0) FROM memory_retrievals "
        "WHERE run_at >= ?", (since,)).fetchone()
    share = f" ({100 * r[5] / r[2]:.0f}% of matches)" if r[2] else ""
    from fragility_index.memory.retrieve import MemorySettings

    mode = "sent to the model" if MemorySettings.from_env().in_prompt else "shadow mode, not sent to the model"
    print(f"  Retrieval, 7 days: {r[0]} runs, {r[1]} new items, {r[2]} matches "
          f"({r[3]} exact, {r[4]} similar text), {r[5]} prior assessments{share}. Now: {mode}.")


def print_memory(conn: sqlite3.Connection, sector: str, runs: int = 3) -> None:
    """The latest shadow retrieval runs for a meter, match by match."""
    from fragility_index.memory.retrieve import Match

    rows = conn.execute("SELECT * FROM memory_retrievals WHERE sector = ? ORDER BY id DESC LIMIT ?",
                        (sector, runs)).fetchall()
    if not rows:
        print(f"No shadow retrieval logged for {sector} yet (it runs when the meter next sees new items). "
              f"Try --memory-preview {sector}.")
        return
    for run in rows:
        print(f"{run['run_at']}  {sector}: {run['items']} new items, {run['matches']} matches "
              f"({run['exact_matches']} exact, {run['similar_matches']} similar text), "
              f"{run['prior_assessments']} prior assessments")
        for m in conn.execute("SELECT * FROM retrieval_log WHERE retrieval_id = ? ORDER BY id", (run["id"],)):
            match = Match(m["item_ref"], m["rank"], m["match_doc_id"], m["match_kind"], bool(m["prior_assessment"]),
                          m["reason"], m["similarity"], m["occurred_at"], m["snippet"])
            sim = f"{match.similarity:.2f}" if match.similarity is not None else "  - "
            tag = "  [PRIOR ASSESSMENT, not evidence]" if match.prior_assessment else ""
            print(f"  {match.item_ref}  {match.rank}. {match.reason:<15} sim {sim}  {match.snippet}{tag}")
        print()


def print_memory_preview(conn: sqlite3.Connection, sector: str) -> None:
    from fragility_index.memory.retrieve import format_matches, preview

    items, matches = preview(conn, sector)
    assessments = sum(m.prior_assessment for m in matches)
    print(f"PREVIEW {sector} (as if every recent item were new; nothing logged, nothing sent to the model)")
    print(f"{len(items)} items, {len(matches)} matches, {assessments} prior assessments\n")
    print("\n".join(format_matches(items, matches)))


def print_flags(conn: sqlite3.Connection) -> None:
    """How often each provisional flag type fired in 7 days, for tuning thresholds."""
    from fragility_index.storage.database import flag_counts

    counts = flag_counts(conn)
    print("PROVISIONAL FLAGS (7 days)  FIRED   OPEN  CONFIRMED  REVISED AWAY  PERSISTED  EXPIRED")
    for flag_type in ("national_drop", "operator_drop", "reported_zero"):
        c = counts.get(flag_type, {})
        fired = sum(c.values())
        print(f"  {flag_type:<24} {fired:>6} {c.get('flagged', 0):>6} {c.get('confirmed', 0):>10} "
              f"{c.get('revised_away', 0):>13} {c.get('persisted', 0):>10} {c.get('expired', 0):>8}")


def print_costs(conn: sqlite3.Connection, now: datetime) -> None:
    """Estimated model spend per meter. Decays are free and counted separately."""
    from fragility_index.agents.evidence import SECTORS
    from fragility_index.agents.pricing import cache_savings_usd
    from fragility_index.agents.scoring import ScoringSettings
    from fragility_index.storage.database import spend_today_usd

    summary = cost_summary(conn, now)
    print("SCORING COST (estimated)   TODAY  CALLS     7 DAYS  CALLS  AVG/CALL  DECAYS")
    totals = {"today_usd": 0.0, "today_calls": 0, "week_usd": 0.0, "week_calls": 0, "week_decays": 0}
    saved = 0.0
    for sector in SECTORS:
        s = summary.get(sector, {"today_usd": 0.0, "today_calls": 0, "week_usd": 0.0,
                                 "week_calls": 0, "week_decays": 0, "by_model": []})
        for key in totals:
            totals[key] += s[key]
        saved += sum(cache_savings_usd(m, r, w) for m, r, w in s["by_model"])
        _cost_line(sector, s)
    _cost_line("total", totals)

    budget = ScoringSettings.from_env().daily_budget_usd
    spent = spend_today_usd(conn)
    print(f"Today's budget: ${spent:.2f} of ${budget:.2f} used (${max(budget - spent, 0):.2f} left). "
          f"Prompt caching saved ~${saved:.3f} over 7 days.")


def _cost_line(label: str, s: dict) -> None:
    avg = f"${s['week_usd'] / s['week_calls']:.3f}" if s["week_calls"] else "-"
    today, week = f"${s['today_usd']:.2f}", f"${s['week_usd']:.2f}"
    print(f"  {label:<22} {today:>7} {s["today_calls"]:>6} {week:>10} "
          f"{s['week_calls']:>6} {avg:>9} {s['week_decays']:>7}")


def setup_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [
        # Keeps the 5 most recent 1 MB log files, so logs never fill your disk.
        RotatingFileHandler(LOG_DIR / "scheduler.log", maxBytes=1_000_000, backupCount=5)
    ]
    if sys.stderr.isatty():  # also print to the screen when run by hand
        handlers.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Fragility Index collectors that are due.")
    parser.add_argument("--all", action="store_true", help="run every collector now")
    parser.add_argument("--only", action="append", metavar="NAME", help="run just this collector")
    parser.add_argument("--status", action="store_true", help="show the last run of each collector")
    parser.add_argument("--rescore", action="append", metavar="SECTOR",
                        help="re-judge a meter from scratch (e.g. after changing its instructions)")
    parser.add_argument("--memory", metavar="SECTOR", help="show what shadow retrieval logged for a meter")
    parser.add_argument("--memory-preview", metavar="SECTOR",
                        help="try retrieval now on a meter's recent items (writes nothing)")
    parser.add_argument("--compare-memory", nargs="*", metavar="SECTOR",
                        help="paid: score meters twice without and twice with memory (no live scores change)")
    parser.add_argument("--compare-report", action="store_true", help="show the latest memory comparison")
    args = parser.parse_args(argv)

    conn = connect()
    try:
        if args.status:
            print_status(conn)
            return 0
        for sector in filter(None, (args.memory, args.memory_preview)):
            from fragility_index.agents.evidence import SECTORS

            if sector not in SECTORS:
                parser.error(f"unknown sector {sector!r}; choose from {SECTORS}")
        if args.memory:
            print_memory(conn, args.memory)
            return 0
        if args.memory_preview:
            print_memory_preview(conn, args.memory_preview)
            return 0
        if args.compare_report:
            from fragility_index.agents.compare import comparison_lines

            print("\n".join(comparison_lines(conn)))
            return 0

        setup_logging()
        with single_instance() as got_lock:
            if not got_lock:
                log.warning("Previous scheduler run still in progress; skipping this one")
                return 0
            mark_interrupted_runs(conn)
            if args.compare_memory is not None:
                from fragility_index.agents.compare import compare_memory, comparison_lines
                from fragility_index.agents.evidence import SECTORS

                sectors = args.compare_memory or SECTORS
                unknown = [x for x in sectors if x not in SECTORS]
                if unknown:
                    parser.error(f"unknown sector(s) {unknown}; choose from {SECTORS}")
                try:
                    batch = compare_memory(conn, sectors)
                except SkipRun as reason:
                    log.warning("compare-memory stopped: %s", reason)
                    print(f"Stopped: {reason}")
                    batch = None
                print("\n".join(comparison_lines(conn, batch)))
                return 0
            if args.rescore:
                from fragility_index.agents.evidence import SECTORS
                from fragility_index.agents.scoring import make_rescorer

                unknown = [x for x in args.rescore if x not in SECTORS]
                if unknown:
                    parser.error(f"unknown sector(s) {unknown}; choose from {SECTORS}")
                outcomes = run_due(conn, [make_rescorer(x) for x in args.rescore], force=True)
            elif args.only:
                collectors = [get_collector(name) for name in args.only]
                outcomes = run_due(conn, collectors, force=True)
            else:
                outcomes = run_due(conn, force=args.all)
    finally:
        conn.close()

    return 1 if "error" in outcomes.values() else 0


if __name__ == "__main__":
    sys.exit(main())

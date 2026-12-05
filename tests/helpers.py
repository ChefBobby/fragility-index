"""Shared test helpers: a fake Claude client and small functions that insert test data."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

from fragility_index.agents.assessment import Driver, MeterAssessment
from fragility_index.agents.evidence import SECTOR_SOURCES
from fragility_index.agents.scoring import ScoringSettings

SETTINGS = ScoringSettings(model="claude-opus-5-5", effort="medium", daily_budget_usd=3.0)
TODAY = date.today().isoformat()


def assessment(score=25, refs=None):
    return MeterAssessment(
        score=score, headline="Activity slightly above normal", explanation="A test explanation.",
        drivers=[Driver(finding="Something happened.", evidence_refs=refs or [], effect="raises")],
        confidence="medium", data_gaps=[],
    )


class FakeClient:
    """Stands in for anthropic.Anthropic(); records each request it receives."""

    def __init__(self, result=None, stop_reason="end_turn", content=None, model="claude-opus-5-5",
                 iterations=None, cache_read=0, cache_write=0, score=None):
        self.requests = []
        self._response = SimpleNamespace(
            stop_reason=stop_reason,
            stop_details=SimpleNamespace(category="cyber") if stop_reason == "refusal" else None,
            parsed_output=result if result is not None else assessment(score if score is not None else 25),
            usage=SimpleNamespace(input_tokens=3000, output_tokens=1000, iterations=iterations,
                                  cache_read_input_tokens=cache_read, cache_creation_input_tokens=cache_write),
            model=model,
            content=content or [],
        )
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self._parse))

    @property
    def calls(self):
        return len(self.requests)

    def _parse(self, **kwargs):
        self.requests.append(kwargs)
        return self._response

    def evidence(self, n=-1):
        """The evidence JSON sent in request n."""
        content = self.requests[n]["messages"][0]["content"]
        return json.loads(content.split("<evidence>")[1].split("</evidence>")[0])


def mark_sources_fresh(conn, when=None):
    when = (when or datetime.now(timezone.utc)).isoformat()
    with conn:
        for sources in SECTOR_SOURCES.values():
            for name in sources:
                conn.execute(
                    "INSERT INTO collector_runs (collector, started_at, finished_at, status) "
                    "VALUES (?, ?, ?, 'success')", (name, when, when))


def add_kev(conn, cve, added=TODAY, vendor="Acme", product="Widget", ransomware="Unknown"):
    with conn:
        conn.execute(
            "INSERT INTO kev_vulnerabilities (cve_id, vendor_project, product, vulnerability_name, date_added, "
            "known_ransomware_use, raw_json, first_seen_at, last_seen_at) VALUES (?, ?, ?, 'n', ?, ?, '{}', 'x', 'x')",
            (cve, vendor, product, added, ransomware))


def add_ics(conn, advisory, cvss=7.5, cves=("CVE-2099-0001",), sectors=("Energy",), published=TODAY,
            title="Acme Controller"):
    with conn:
        conn.execute(
            "INSERT INTO ics_advisories (advisory_id, title, link, published_at, summary, cve_ids, max_cvss, "
            "sectors, full_text, first_seen_at, last_seen_at) VALUES (?, ?, 'https://x', ?, 'long summary', ?, ?, ?, "
            "'full text', 'x', 'x')",
            (advisory, title, published, json.dumps(list(cves)), cvss, json.dumps(list(sectors))))


def faa_snapshot(conn, events, fetched_at=None):
    """events: list of (event_type, airport, reason, max_delay_minutes). Returns the snapshot id."""
    fetched_at = fetched_at or datetime.now(timezone.utc).isoformat()
    with conn:
        sid = conn.execute(
            "INSERT INTO faa_snapshots (fetched_at, faa_update_time, event_count) VALUES (?, 'u', ?)",
            (fetched_at, len(events))).lastrowid
        for event_type, airport, reason, delay in events:
            conn.execute(
                "INSERT INTO faa_events (snapshot_id, event_type, airport, reason, max_delay_minutes, details_json) "
                "VALUES (?, ?, ?, ?, ?, '{}')", (sid, event_type, airport, reason, delay))
    return sid


def add_eia_hours(conn, hours=8, actual=100.0, forecast=100.0, operators=("AAA", "BBB"), start="2099-01-01"):
    with conn:
        for h in range(hours):
            period = f"{start}T{h:02d}"
            for op in operators:
                for series, value in (("D", actual), ("DF", forecast)):
                    conn.execute(
                        "INSERT OR REPLACE INTO eia_grid_hourly VALUES (?, ?, ?, ?, 't', ?, 'MWh', 'x', 'x')",
                        (period, op, series, f"{op} Grid", value))


def add_award(conn, key, amount=5_000_000, agency="Department of Energy", sub="Department of Energy",
              funding=None, signed=TODAY, recipient="Acme Corp", parent=None, **flags):
    row = {
        "award_key": key, "award_id": key, "recipient_name": recipient, "award_amount": amount,
        "awarding_agency": agency, "awarding_sub_agency": sub, "funding_sub_agency": funding or sub,
        "description": "work", "base_obligation_date": signed, "recipient_parent_name": parent,
        "raw_json": "{}", "first_seen_at": "x", "last_seen_at": "x", **flags,
    }
    with conn:
        conn.execute(f"INSERT INTO contract_awards ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})",
                     list(row.values()))


def hours_ago(n):
    return datetime.now(timezone.utc) - timedelta(hours=n)


def set_hour(conn, h, op, actual, forecast=100.0, name=None, day="2099-01-01"):
    """One operator's actual and forecast demand for one hour."""
    period = f"{day}T{h:02d}"
    with conn:
        for series, value in (("D", actual), ("DF", forecast)):
            conn.execute("INSERT OR REPLACE INTO eia_grid_hourly VALUES (?, ?, ?, ?, 't', ?, 'MWh', 'x', 'x')",
                         (period, op, series, name or f"{op} Grid", value))


class FakeEmbedder:
    """Stands in for the local embedding model: hashed word counts, so texts that share
    words get similar vectors. Deterministic, instant, no download. Counts its calls."""

    def __init__(self, name="fake-embedder", dim=64):
        self.name = name
        self.dim = dim
        self.calls = 0
        self.texts = 0

    def embed(self, texts):
        import hashlib
        import re

        import numpy as np

        from fragility_index.memory.embedder import normalize

        self.calls += 1
        self.texts += len(texts)
        out = np.zeros((len(texts), self.dim), dtype=np.float32)
        for row, text in enumerate(texts):
            for word in re.findall(r"[a-z0-9]+", text.lower()):
                out[row, int(hashlib.md5(word.encode()).hexdigest(), 16) % self.dim] += 1.0
        return normalize(out)


def add_flag(conn, key, respondent="AZPS", status="revised_away", period="2099-01-01T05", sector="energy"):
    with conn:
        conn.execute(
            "INSERT INTO provisional_flags (flag_key, sector, flag_type, period, respondent, title, details_json, "
            "detected_at, status, dashboard) VALUES (?, ?, 'operator_drop', ?, ?, ?, '{}', ?, ?, 0)",
            (key, sector, period, respondent, f"Provisional drop: {respondent} -80% vs forecast", period, status))

"""Turn database rows into memory items. Plain code, no AI.

Each memory item has:
  text     what gets embedded: the meaning of the item, without details that change
           while it lasts (an ongoing FAA episode's end time), so it isn't re-embedded
           every 15 minutes
  snippet  a short readable line, for the shadow log and, later, the prompt
  keys     exact-match keys: (type, value) pairs such as ("cve", "CVE-2026-1234"),
           ("vendor", "siemens"), ("airport", "ATL"), ("recipient", "amentum services")

What goes in:
  kev          every KEV entry (the full catalog)
  ics          every ICS advisory: title, sectors, severity, CVEs and summary (not full text)
  award        contracts that pass the agreed filters (filters.py), same as the meter sees
  faa_episode  one item per stretch of time an airport had a given disruption, built from
               the 15-minute snapshots; routine "closed to certain aircraft" notices skipped
  flag         provisional EIA drop flags
  alert        rule-based critical alerts
  assessment   each saved meter score's headline and explanation (not decays). These are
               PRIOR ASSESSMENTS, not evidence: marked as such everywhere they show up.

Not in: EIA hourly rows (thousands of numbers, not text; the flags mark the notable hours).

Key types:
  ref          the item's own evidence ref (kev:..., ics:..., award:..., flag:...)
  about        what an alert is about (its advisory or KEV ref), so it isn't matched
               back to the very item it fired on
  episode_open an FAA episode still going on (airport|event type), so a new FAA item finds
               its own episode
  cve, vendor, actor, airport, recipient, operator   the exact-match keys
  product      vendor and product together ("siemens|simatic wincc"): same vendor alone
               is weak (Microsoft has ~400 KEV entries), same product is not
  cited        refs a past assessment cited
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass, field

from fragility_index.agents.evidence import _closure_kind
from fragility_index.agents.faa_regions import region_for
from fragility_index.filters import contract_passes, exception_reasons, ics_sectors

KINDS = ("kev", "ics", "award", "faa_episode", "flag", "alert", "assessment")
PRIOR_ASSESSMENT = "assessment"  # the kind that is never evidence
TEXT_LIMIT = 700  # characters embedded per item (the model reads up to ~512 tokens)

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_ACTOR_FIELDS = ("threat_actor", "actor")  # no source has these yet; ready when one does


@dataclass
class MemoryDoc:
    doc_id: str
    kind: str
    sector: str
    occurred_at: str | None
    text: str
    snippet: str
    keys: set[tuple[str, str]] = field(default_factory=set)


def _clip(text: str | None, limit: int) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


# --- Name normalization --------------------------------------------------------------

# Trailing words that don't change who a company is ("QNAP Systems" = "QNAP").
_SUFFIXES = {
    "inc", "incorporated", "corp", "corporation", "co", "company", "ltd", "limited", "llc", "lp", "llp",
    "ag", "gmbh", "plc", "sa", "se", "nv", "bv", "systems", "group", "platforms", "the",
}


def normalize_name(name: str | None) -> str | None:
    """Lowercase, no parentheses or punctuation, no trailing company-form words.
    "QNAP Systems, Inc." -> "qnap"; "Meta Platforms" -> "meta"; "Hewlett Packard (HP)" -> "hewlett packard"."""
    if not name:
        return None
    text = re.sub(r"\([^)]*\)", " ", name.lower()).replace("&", " and ")
    words = re.sub(r"[^a-z0-9\-]+", " ", text).split()
    while words and words[-1] in _SUFFIXES:
        words.pop()
    while words and words[0] == "the":
        words.pop(0)
    return " ".join(words) or None


def vendor_keys(name: str | None) -> set[str]:
    """One vendor field can name two companies: "D-Link and TRENDnet"."""
    keys = set()
    for part in re.split(r"\s+and\s+|\s*/\s*", name or ""):
        norm = normalize_name(part)
        if norm and len(norm) >= 2:
            keys.add(norm)
    return keys


def vendor_from_title(title: str | None, known: set[str]) -> str | None:
    """ICS advisories name the vendor only at the start of the title ("Siemens SIMATIC
    WinCC", "Hitachi Energy CoreTec"). Take the longest known vendor the title starts
    with; otherwise its first word."""
    norm = normalize_name(title)
    if not norm:
        return None
    matches = [v for v in known if norm == v or norm.startswith(v + " ")]
    if matches:
        return max(matches, key=len)
    first = norm.split()[0]
    return first if len(first) >= 3 else None


def product_name(vendor: str, product: str | None) -> str | None:
    """A product's name without its vendor in front: CISA writes "Acronis Backup" in one
    entry and "Backup" in another (vendor Acronis both times). A product that is only the
    vendor's name ("UnrealIRCd" by UnrealIRCd) keeps it."""
    norm = normalize_name(product)
    if norm and norm.startswith(vendor + " "):
        norm = norm[len(vendor) + 1:]
    return norm


def product_keys(vendors: set[str], product: str | None) -> set[tuple[str, str]]:
    """("product", "vendor|product") for each vendor, product names normalized like vendors."""
    keys = set()
    for v in vendors:
        name = product_name(v, product)
        if name:
            keys.add(("product", f"{v}|{name}"))
    return keys


def ics_product(title: str | None, vendor: str | None) -> str | None:
    """An ICS title minus its vendor: "Siemens SIMATIC WinCC" -> "simatic wincc"."""
    norm = normalize_name(title)
    if not norm or not vendor or not norm.startswith(vendor + " "):
        return None
    return norm[len(vendor) + 1:] or None


def known_vendors(conn: sqlite3.Connection, vendor_file_lines: list[str] | None = None) -> set[str]:
    """Vendor names we already know: every KEV vendor plus the energy/water watch list."""
    from fragility_index.agents.alerts import VENDOR_FILE

    names: set[str] = set()
    for (vendor,) in conn.execute("SELECT DISTINCT vendor_project FROM kev_vulnerabilities"):
        names |= vendor_keys(vendor)
    lines = vendor_file_lines
    if lines is None:
        lines = VENDOR_FILE.read_text().splitlines() if VENDOR_FILE.exists() else []
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#"):
            names |= vendor_keys(line)
    return names


def _cve_keys(values) -> set[tuple[str, str]]:
    out = set()
    for value in values or []:
        out |= {("cve", c.upper()) for c in _CVE.findall(str(value))}
    return out


# --- One builder per source ----------------------------------------------------------


def kev_docs(conn: sqlite3.Connection) -> Iterator[MemoryDoc]:
    for r in conn.execute("SELECT * FROM kev_vulnerabilities"):
        cve = r["cve_id"]
        ransomware = r["known_ransomware_use"] == "Known"
        text = f"{r['vendor_project']} {r['product']}: {r['vulnerability_name']}. {r['short_description'] or ''}"
        if ransomware:
            text += " Known to be used in ransomware campaigns."
        snippet = (f"KEV {cve} (added {r['date_added']}): {r['vendor_project']} {r['product']}, "
                   f"{r['vulnerability_name']}" + ("; ransomware-linked" if ransomware else ""))
        keys = {("ref", f"kev:{cve}"), ("cve", cve.upper())}
        vendors = vendor_keys(r["vendor_project"])
        keys |= {("vendor", v) for v in vendors} | product_keys(vendors, r["product"])
        yield MemoryDoc(f"kev:{cve}", "kev", "cyber", r["date_added"], _clip(text, TEXT_LIMIT),
                        _clip(snippet, 400), keys)


def ics_docs(conn: sqlite3.Connection, known: set[str]) -> Iterator[MemoryDoc]:
    for r in conn.execute("SELECT * FROM ics_advisories"):
        sectors = ics_sectors(dict(r))
        cves = json.loads(r["cve_ids"] or "[]")
        cvss = f"CVSS {r['max_cvss']:g}" if r["max_cvss"] is not None else "CVSS unknown"
        text = (f"{r['title']}. Industrial control system advisory. Sectors: {', '.join(sectors) or 'unknown'}. "
                f"Severity {cvss}. {_clip(r['summary'], 450)}")
        snippet = (f"ICS {r['advisory_id']} ({(r['published_at'] or '')[:10]}, {cvss}): {r['title']}"
                   + (f"; sectors {', '.join(sectors)}" if sectors else ""))
        keys = {("ref", f"ics:{r['advisory_id']}")} | _cve_keys(cves)
        vendor = vendor_from_title(r["title"], known)
        if vendor:
            keys.add(("vendor", vendor))
            keys |= product_keys({vendor}, ics_product(r["title"], vendor))
        yield MemoryDoc(f"ics:{r['advisory_id']}", "ics", "cyber", (r["published_at"] or "")[:10] or None,
                        _clip(text, TEXT_LIMIT), _clip(snippet, 400), keys)


def award_docs(conn: sqlite3.Connection) -> Iterator[MemoryDoc]:
    for r in conn.execute("SELECT * FROM contract_awards"):
        row = dict(r)
        if not contract_passes(row):
            continue  # the same filters as the meter: only what could ever reach the model
        flags = exception_reasons(row)
        value = f"${row['award_amount'] / 1e6:,.1f}M" if row["award_amount"] is not None else "unknown value"
        funded = f", funded by {row['funding_sub_agency']}" if row["funding_sub_agency"] and \
            row["funding_sub_agency"] != row["awarding_sub_agency"] else ""
        text = (f"Federal contract to {row['recipient_name']} from {row['awarding_sub_agency']} "
                f"({row['awarding_agency']}){funded}. {row['naics_description'] or ''}. {row['description'] or ''}."
                + (f" Flags: {', '.join(flags)}." if flags else ""))
        snippet = (f"Contract signed {row['base_obligation_date']}: {value} to {row['recipient_name']} from "
                   f"{row['awarding_sub_agency']}{funded}; {_clip(row['description'], 100)}"
                   + (f" [{', '.join(flags)}]" if flags else ""))
        keys = {("ref", f"award:{row['award_key']}")}
        for name in (row["recipient_name"], row["recipient_parent_name"]):
            norm = normalize_name(name)
            if norm:
                keys.add(("recipient", norm))
        yield MemoryDoc(f"award:{row['award_key']}", "award", "federal_response", row["base_obligation_date"],
                        _clip(text, TEXT_LIMIT), _clip(snippet, 400), keys)


def faa_episode_docs(conn: sqlite3.Connection) -> Iterator[MemoryDoc]:
    """Group the 15-minute snapshots into episodes: an airport + event type present in
    consecutive snapshots. It ends at the first snapshot without it. (Snapshots the Mac
    slept through aren't recorded, so an episode can span a gap in collection.)"""
    snapshots = conn.execute("SELECT id, fetched_at FROM faa_snapshots ORDER BY id").fetchall()
    if not snapshots:
        return
    events: dict[int, list[sqlite3.Row]] = {}
    for e in conn.execute("SELECT * FROM faa_events ORDER BY id"):
        events.setdefault(e["snapshot_id"], []).append(e)

    open_eps: dict[tuple[str, str], dict] = {}
    done: list[dict] = []
    for snap in snapshots:
        present = set()
        for e in events.get(snap["id"], []):
            if e["event_type"] == "Airport Closures" and _closure_kind(e["reason"]) == "restricted":
                continue  # routine: bars only certain aircraft (the meter ignores these too)
            key = ((e["airport"] or "?").upper(), e["event_type"])
            present.add(key)
            ep = open_eps.setdefault(key, {"airport": key[0], "type": key[1], "start": snap["fetched_at"],
                                           "end": None, "last_seen": snap["fetched_at"], "reasons": [],
                                           "max_delay": None})
            ep["last_seen"] = snap["fetched_at"]
            reason = _clip(e["reason"], 120)
            if reason and reason not in ep["reasons"]:
                ep["reasons"].append(reason)
            delay = e["max_delay_minutes"] or e["avg_delay_minutes"]
            if delay is not None:
                ep["max_delay"] = max(ep["max_delay"] or 0, delay)
        for key in [k for k in open_eps if k not in present]:
            ep = open_eps.pop(key)
            ep["end"] = snap["fetched_at"]  # first snapshot without it
            done.append(ep)

    for ep, ongoing in [(e, False) for e in done] + [(e, True) for e in open_eps.values()]:
        region = region_for(ep["airport"])
        reasons = "; ".join(ep["reasons"][:3]) or "no reason given"
        text = (f"{ep['type']} at {ep['airport']} airport"
                + (f" ({region} region)" if region else "") + f". Reason: {reasons}.")
        until = "ongoing" if ongoing else ep["end"][:16].replace("T", " ")
        snippet = (f"FAA {ep['start'][:10]}: {ep['type']} at {ep['airport']}, "
                   f"{ep['start'][11:16]} UTC to {until}"
                   + (f", max delay {ep['max_delay']} min" if ep["max_delay"] else "") + f"; reason {reasons}")
        keys = {("airport", ep["airport"])}
        if ongoing:
            keys.add(("episode_open", f"{ep['airport']}|{ep['type']}"))
        doc_id = f"faa:{ep['airport']}:{_slug(ep['type'])}:{ep['start']}"
        yield MemoryDoc(doc_id, "faa_episode", "transportation", ep["start"], _clip(text, TEXT_LIMIT),
                        _clip(snippet, 400), keys)


def flag_docs(conn: sqlite3.Connection) -> Iterator[MemoryDoc]:
    for f in conn.execute("SELECT * FROM provisional_flags"):
        text = f"Provisional grid data drop flag ({f['flag_type'].replace('_', ' ')}): {f['title']}."
        snippet = f"Provisional flag {f['period']} UTC: {f['title']} (outcome: {f['status']})"
        keys = {("ref", f"flag:{f['flag_key']}")}
        if f["respondent"]:
            keys.add(("operator", f["respondent"].upper()))
        yield MemoryDoc(f"flag:{f['flag_key']}", "flag", f["sector"], f["period"], _clip(text, TEXT_LIMIT),
                        _clip(snippet, 400), keys)


def alert_docs(conn: sqlite3.Connection, known: set[str]) -> Iterator[MemoryDoc]:
    for a in conn.execute("SELECT * FROM alerts"):
        details = json.loads(a["details_json"] or "{}")
        text = f"Critical alert ({a['rule'].replace('_', ' ')}): {a['title']}."
        snippet = f"Alert {a['detected_at'][:10]} ({a['rule']}): {a['title']}"
        keys = _cve_keys(details.get("cves") or []) | _cve_keys([details.get("cve")])
        if details.get("advisory"):
            keys.add(("about", f"ics:{details['advisory']}"))
            title = a["title"].split(": ", 1)[-1]
            vendor = vendor_from_title(title, known)
            if vendor:
                keys.add(("vendor", vendor))
                keys |= product_keys({vendor}, ics_product(title, vendor))
        if details.get("cve"):
            keys.add(("about", f"kev:{details['cve']}"))
        vendors = vendor_keys(details.get("vendor"))
        keys |= {("vendor", v) for v in vendors} | product_keys(vendors, details.get("product"))
        keys |= {("airport", str(x).upper()) for x in details.get("airports") or []}
        yield MemoryDoc(f"alert:{a['alert_key']}", "alert", a["sector"], a["detected_at"],
                        _clip(text, TEXT_LIMIT), _clip(snippet, 400), keys)


def _faa_airports(conn: sqlite3.Connection, refs: list[str]) -> set[str]:
    """Airports behind FAA refs a past assessment cited (faa:<event id>, ended:faa:<airport>:...)."""
    airports = set()
    for ref in refs:
        if ref.startswith("ended:faa:"):
            airports.add(ref.split(":")[2].upper())
        elif ref.startswith("faa:") and ref[4:].isdigit():
            row = conn.execute("SELECT airport FROM faa_events WHERE id = ?", (int(ref[4:]),)).fetchone()
            if row and row["airport"]:
                airports.add(row["airport"].upper())
    return airports


def assessment_docs(conn: sqlite3.Connection) -> Iterator[MemoryDoc]:
    """Past score explanations. Prior assessments, NOT evidence: the shadow log marks
    them, and when memory reaches the prompt they get their own labeled, uncitable section."""
    for s in conn.execute("SELECT * FROM meter_scores WHERE scored_by != 'decay'"):
        drivers = json.loads(s["drivers_json"] or "[]")
        cited = sorted({ref for d in drivers for ref in d.get("evidence_refs", [])})
        text = f"{s['sector'].replace('_', ' ')} meter assessment: {s['headline']} {s['explanation']}"
        snippet = (f"Prior assessment {s['scored_at'][:10]}, {s['sector']} {s['score']} ({s['level']}): "
                   f"{s['headline']}")
        keys = {("cited", ref) for ref in cited}
        keys |= _cve_keys(cited + [s["explanation"]])
        keys |= {("airport", a) for a in _faa_airports(conn, cited)}
        keys |= {("operator", ref.split(":")[1].upper()) for ref in cited
                 if ref.startswith("eia:") and ref.split(":")[1] not in ("national", "operators", "provisional")}
        yield MemoryDoc(f"assessment:{s['id']}", PRIOR_ASSESSMENT, s["sector"], s["scored_at"],
                        _clip(text, TEXT_LIMIT), _clip(snippet, 400), keys)


def all_documents(conn: sqlite3.Connection) -> list[MemoryDoc]:
    known = known_vendors(conn)
    docs: list[MemoryDoc] = []
    for builder in (kev_docs(conn), ics_docs(conn, known), award_docs(conn), faa_episode_docs(conn),
                    flag_docs(conn), alert_docs(conn, known), assessment_docs(conn)):
        docs.extend(builder)
    return docs

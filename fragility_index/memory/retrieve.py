"""Retrieval: the most relevant past items for each new item. SHADOW MODE for now.

For each new item (in the order the evidence ranks them):
  1. Exact matches, plain SQL: past items sharing a key, strongest first:
       same_cve > same_actor > same_product > same_vendor > same_recipient > same_airport
       > same_operator
     Same CVE always counts, and so does same vendor + same product. Same vendor ALONE
     must also pass MEMORY_VENDOR_MIN_SIMILARITY (0.82): Microsoft has ~400 KEV entries,
     and most are unrelated to each other. Within a reason, the most similar text first,
     then the newest.
  2. Similar meaning: the nearest embeddings above MEMORY_MIN_SIMILARITY, for what the
     keys miss.
Never matched: anything already in this run's evidence (the new items, open flags,
anything else with a ref there; memory must not repeat what the model sees), alerts
about the new items, an ongoing FAA episode a new item belongs to, and this meter's
latest score (the model already gets it as the previous score). A prior assessment
also counts only if it was written BEFORE the new item began: one written while the
item already existed was judging that same item, an echo rather than history.

Caps (cost control for when this reaches the prompt): MEMORY_PER_ITEM matches per item
(3), MEMORY_PER_RUN per run (12), shared round-robin so the top-ranked items get theirs
first, and snippets cut to MEMORY_SNIPPET_CHARS (240).

Past score explanations are PRIOR ASSESSMENTS, not evidence. Every match records
whether it is one, so the shadow log shows how often they come up.

Shadow mode: results are logged (memory_retrievals, retrieval_log, the log file) and
kept in the graph state, but never added to the evidence, so the model's request is
unchanged.
"""

from __future__ import annotations

import logging
import re
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

import numpy as np

from fragility_index.agents.evidence import collect_refs
from fragility_index.config import get_float_setting, get_setting
from fragility_index.memory.documents import (
    PRIOR_ASSESSMENT,
    ics_product,
    known_vendors,
    normalize_name,
    product_keys,
    vendor_from_title,
    vendor_keys,
)
from fragility_index.memory.embedder import Embedder, default_embedder
from fragility_index.memory.store import memory_ready, nearest, vectors_for
from fragility_index.storage.database import utc_now

log = logging.getLogger("fragility_index.memory")

KEY_REASONS = {  # key type -> match reason, strongest first
    "cve": "same_cve",
    "actor": "same_actor",
    "product": "same_product",
    "vendor": "same_vendor",
    "recipient": "same_recipient",
    "airport": "same_airport",
    "operator": "same_operator",
}
REASON_ORDER = list(KEY_REASONS.values()) + ["similar_text"]
MAX_CANDIDATES_PER_KEY = 500  # e.g. Microsoft has ~400 KEV entries: the newest 500 are plenty
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


@dataclass(frozen=True)
class MemorySettings:
    enabled: bool = True
    # Send memory to the model (on since 2026-12-05, after the with/without comparison).
    # MEMORY_IN_PROMPT=0 goes back to shadow mode: retrieval logged, nothing sent.
    in_prompt: bool = True
    per_item: int = 3
    per_run: int = 12
    snippet_chars: int = 240
    # bge-small scores run high: unrelated texts average 0.62 and the top 1% of random
    # pairs reach 0.79 (measured on our memory, Dec 2026). 0.86 keeps the same product
    # family and closer; see docs/engineering-notes.md.
    min_similarity: float = 0.86
    # Same vendor, different product: 0.78-0.80 is unrelated (Office vs Windows),
    # 0.82-0.84 the same family (Chromium vs Chromium V8, IOS vs IOS XE). 0.82 keeps
    # 7.7% of same-vendor, different-product KEV pairs (measured Dec 2026).
    vendor_min_similarity: float = 0.82
    knn: int = 50

    @classmethod
    def from_env(cls) -> MemorySettings:
        return cls(
            enabled=get_setting("MEMORY_ENABLED", "1") not in ("0", "false", "no", "off"),
            in_prompt=get_setting("MEMORY_IN_PROMPT", "1") not in ("0", "false", "no", "off"),
            per_item=int(get_float_setting("MEMORY_PER_ITEM", 3)),
            per_run=int(get_float_setting("MEMORY_PER_RUN", 12)),
            snippet_chars=int(get_float_setting("MEMORY_SNIPPET_CHARS", 240)),
            min_similarity=get_float_setting("MEMORY_MIN_SIMILARITY", 0.86),
            vendor_min_similarity=get_float_setting("MEMORY_VENDOR_MIN_SIMILARITY", 0.82),
        )


@dataclass
class Match:
    item_ref: str
    rank: int
    doc_id: str
    kind: str
    prior_assessment: bool
    reason: str
    similarity: float | None
    occurred_at: str | None
    snippet: str


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


# --- What to look up for a new item ---------------------------------------------------


def _doc_by_id(conn: sqlite3.Connection, doc_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM memory_docs WHERE doc_id = ?", (doc_id,)).fetchone()


def item_doc(conn: sqlite3.Connection, item: dict[str, Any]) -> sqlite3.Row | None:
    """The memory item a new evidence item corresponds to, if memory has one."""
    ref = item.get("ref") or ""
    doc = _doc_by_id(conn, ref)
    if doc is None and item.get("airport") and item.get("type"):
        row = conn.execute(
            "SELECT doc_id FROM memory_keys WHERE key_type = 'episode_open' AND key_value = ?",
            (f"{str(item['airport']).upper()}|{item['type']}",),
        ).fetchone()
        doc = _doc_by_id(conn, row[0]) if row else None
    return doc


def item_keys(item: dict[str, Any], known: set[str]) -> set[tuple[str, str]]:
    """Exact-match keys read straight from an evidence item."""
    keys: set[tuple[str, str]] = set()
    for value in [item.get("ref") or ""] + list(item.get("cves") or []):
        keys |= {("cve", c.upper()) for c in _CVE.findall(str(value))}
    vendors = vendor_keys(item.get("vendor"))
    keys |= {("vendor", v) for v in vendors} | product_keys(vendors, item.get("product"))
    if item.get("title") and str(item.get("ref", "")).startswith("ics:"):
        vendor = vendor_from_title(item["title"], known)
        if vendor:
            keys.add(("vendor", vendor))
            keys |= product_keys({vendor}, ics_product(item["title"], vendor))
    if item.get("airport"):
        keys.add(("airport", str(item["airport"]).upper()))
    if item.get("recipient"):
        norm = normalize_name(item["recipient"])
        if norm:
            keys.add(("recipient", norm))
    for field in ("threat_actor", "actor"):
        if item.get(field):
            keys.add(("actor", str(item[field]).strip().lower()))
    if item.get("respondent"):
        keys.add(("operator", str(item["respondent"]).upper()))
    for row in item.get("largest") or []:  # energy: operators far off forecast
        parts = str(row.get("ref", "")).split(":")
        if len(parts) >= 2 and parts[0] == "eia":
            keys.add(("operator", parts[1].upper()))
    return keys


def item_text(item: dict[str, Any]) -> str:
    """A text for an item memory doesn't hold (e.g. an energy band): its fields in words."""
    parts = []
    for key, value in item.items():
        if key == "ref" or value in (None, "", [], {}):
            continue
        if isinstance(value, list):
            value = ", ".join(str(v.get("operator", v) if isinstance(v, dict) else v) for v in value[:10])
        parts.append(f"{key.replace('_', ' ')}: {value}")
    return _clip("; ".join(parts), 600)


# --- Retrieval ------------------------------------------------------------------------


def excluded_doc_ids(conn: sqlite3.Connection, items: list[dict[str, Any]], latest_score_id: int | None) -> set[str]:
    """Docs never offered as memory: the new items, alerts about them, their ongoing
    FAA episodes, and the meter's latest score."""
    refs = [i["ref"] for i in items if i.get("ref")]
    excluded = set(refs)
    for ref in refs:
        excluded |= {r[0] for r in conn.execute(
            "SELECT doc_id FROM memory_keys WHERE key_type = 'about' AND key_value = ?", (ref,))}
    for item in items:
        doc = item_doc(conn, item)
        if doc is not None:
            excluded.add(doc["doc_id"])
    if latest_score_id is not None:
        excluded.add(f"assessment:{latest_score_id}")
    return excluded


def retrieve(conn: sqlite3.Connection, items: list[dict[str, Any]], embedder: Embedder,
             settings: MemorySettings, *, exclude: set[str]) -> list[Match]:
    """Matches for each item (in order), capped per item and per run."""
    known = known_vendors(conn)
    queries = []
    to_embed: list[int] = []
    for item in items:
        doc = item_doc(conn, item)
        keys = item_keys(item, known)
        if doc is not None:
            keys |= {(r[0], r[1]) for r in conn.execute(
                "SELECT key_type, key_value FROM memory_keys WHERE doc_id = ?", (doc["doc_id"],))}
        keys = {k for k in keys if k[0] in KEY_REASONS}
        vector = None
        if doc is not None and doc["model"] == embedder.name:
            vector = vectors_for(conn, [doc["id"]]).get(doc["id"])
        if vector is None:
            to_embed.append(len(queries))
        # When the item began (episode start, date added); None for items memory lacks.
        start = doc["occurred_at"] if doc is not None else None
        queries.append({"item": item, "doc": doc, "keys": keys, "vector": vector, "start": start})
    if to_embed:  # only items memory doesn't hold load the model
        texts = [queries[i]["doc"]["text"] if queries[i]["doc"] is not None else item_text(queries[i]["item"])
                 for i in to_embed]
        for i, vector in zip(to_embed, embedder.embed(texts), strict=True):
            queries[i]["vector"] = vector

    per_item: list[list[Match]] = []
    for q in queries:
        per_item.append(_matches_for(conn, q, settings, exclude))

    # Round-robin: every item's best match first, then every item's second, ...
    chosen: list[Match] = []
    for rank in range(settings.per_item):
        for matches in per_item:
            if rank < len(matches) and len(chosen) < settings.per_run:
                chosen.append(matches[rank])
    chosen.sort(key=lambda m: ([q["item"].get("ref") for q in queries].index(m.item_ref), m.rank))
    return chosen


def _matches_for(conn: sqlite3.Connection, q: dict[str, Any], settings: MemorySettings,
                 exclude: set[str]) -> list[Match]:
    reasons: dict[int, str] = {}  # memory id -> strongest reason
    for key_type, value in sorted(q["keys"], key=lambda k: REASON_ORDER.index(KEY_REASONS[k[0]])):
        reason = KEY_REASONS[key_type]
        for row in conn.execute(
            "SELECT d.id, d.doc_id FROM memory_keys k JOIN memory_docs d ON d.doc_id = k.doc_id "
            "WHERE k.key_type = ? AND k.key_value = ? ORDER BY d.occurred_at DESC LIMIT ?",
            (key_type, value, MAX_CANDIDATES_PER_KEY),
        ):
            if row["doc_id"] not in exclude:
                reasons.setdefault(row["id"], reason)

    vector = q["vector"]
    similarity: dict[int, float] = {}
    if vector is not None:
        vector = np.asarray(vector, dtype=np.float32)
        for doc_id, stored in vectors_for(conn, reasons).items():
            similarity[doc_id] = float(np.dot(vector, stored))
        for doc_id, sim in nearest(conn, vector, settings.knn):
            if sim >= settings.min_similarity and doc_id not in reasons:
                reasons[doc_id] = "similar_text"
                similarity[doc_id] = sim

    # Same vendor alone is weak evidence: it also has to read alike.
    reasons = {doc_id: reason for doc_id, reason in reasons.items()
               if reason != "same_vendor" or similarity.get(doc_id, 0.0) >= settings.vendor_min_similarity}
    if not reasons:
        return []
    docs = {r["id"]: r for r in conn.execute(
        f"SELECT * FROM memory_docs WHERE id IN ({', '.join('?' for _ in reasons)})", list(reasons))}
    candidates = [d for d in docs.values() if d["doc_id"] not in exclude
                  and not _assessment_of_same_item(d, q["start"])]
    candidates.sort(key=lambda d: (REASON_ORDER.index(reasons[d["id"]]), -similarity.get(d["id"], 0.0),
                                   _neg_time(d["occurred_at"])))
    ref = q["item"].get("ref") or ""
    return [
        Match(item_ref=ref, rank=n, doc_id=d["doc_id"], kind=d["kind"], prior_assessment=d["kind"] == PRIOR_ASSESSMENT,
              reason=reasons[d["id"]],
              similarity=round(similarity[d["id"]], 3) if d["id"] in similarity else None,
              occurred_at=d["occurred_at"], snippet=_clip(d["snippet"], settings.snippet_chars))
        for n, d in enumerate(candidates[: settings.per_item], start=1)
    ]


def _assessment_of_same_item(doc: sqlite3.Row, item_start: str | None) -> bool:
    """A prior assessment written on or after the day the item began judged this very
    item (a KEV entry added that day, an FAA episode already under way)."""
    if doc["kind"] != PRIOR_ASSESSMENT or not item_start or not doc["occurred_at"]:
        return False
    return doc["occurred_at"] >= item_start


def _neg_time(value: str | None) -> str:
    """Sort key for newest first among equals (inverts each character of an ISO string)."""
    return "".join(chr(0x10FFFF - ord(c)) for c in (value or ""))


# --- Shadow mode: called by the scoring graph's context node --------------------------


def shadow_retrieve(conn: sqlite3.Connection, sector: str, evidence: dict[str, Any], all_new: list[dict[str, Any]],
                    latest_score_id: int | None, embedder: Embedder | None = None,
                    now: datetime | None = None, sent: bool = False) -> dict[str, Any] | None:
    """Find and LOG memory for this run's new items. Never touches the evidence.
    Returns a summary for the graph state, or None when memory isn't set up."""
    settings = MemorySettings.from_env()
    if not settings.enabled:
        return None
    embedder = embedder or default_embedder()
    if not memory_ready(conn, embedder.name):
        return None
    items = evidence.get("new_since_last_score") or []
    exclude = excluded_doc_ids(conn, all_new, latest_score_id) | collect_refs(evidence)
    matches = retrieve(conn, items, embedder, settings, exclude=exclude) if items else []
    summary = log_retrieval(conn, sector, len(items), matches, now, note="sent to the model" if sent else "shadow")
    log.info(
        "memory_%s (%s): %d new items, %d matches (%d exact, %d similar text), "
        "%d prior assessments", sector, "sent to the model" if sent else "shadow, not sent to the model",
        len(items), summary["matches"], summary["exact_matches"],
        summary["similar_matches"], summary["prior_assessments"],
    )
    return {**summary, "match_list": [asdict(m) for m in matches]}


def log_retrieval(conn: sqlite3.Connection, sector: str, item_count: int, matches: list[Match],
                  now: datetime | None = None, note: str | None = None) -> dict[str, Any]:
    summary = {
        "items": item_count,
        "matches": len(matches),
        "exact_matches": sum(m.reason != "similar_text" for m in matches),
        "similar_matches": sum(m.reason == "similar_text" for m in matches),
        "prior_assessments": sum(m.prior_assessment for m in matches),
    }
    run_at = now.isoformat(timespec="seconds") if now else utc_now()
    with conn:
        rid = conn.execute(
            "INSERT INTO memory_retrievals (run_at, sector, items, matches, exact_matches, similar_matches, "
            "prior_assessments, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_at, sector, *summary.values(), note),
        ).lastrowid
        conn.executemany(
            "INSERT INTO retrieval_log (retrieval_id, item_ref, rank, match_doc_id, match_kind, prior_assessment, "
            "reason, similarity, occurred_at, snippet) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(rid, m.item_ref, m.rank, m.doc_id, m.kind, int(m.prior_assessment), m.reason, m.similarity,
              m.occurred_at, m.snippet) for m in matches],
        )
    return {"retrieval_id": rid, **summary}


# --- What the model is sent (MEMORY_IN_PROMPT) ---------------------------------------

MEMORY_REF_PREFIX = "memory:"


def memory_for_prompt(match_list: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Split matches into the two blocks the model sees:
      past_items         past records, each with a citable `memory:` ref
      prior_assessments  this system's earlier judgments: NO ref, so they can't be cited"""
    past, prior = [], []
    for m in match_list:
        entry = {"related_to": m["item_ref"], "date": (m["occurred_at"] or "")[:10], "summary": m["snippet"]}
        if m["prior_assessment"]:
            prior.append(entry)
        else:
            past.append({"ref": MEMORY_REF_PREFIX + m["doc_id"], "match": m["reason"].replace("_", " "), **entry})
    return {"past_items": past, "prior_assessments": prior}


# --- Reviewing results (scheduler --memory / --memory-preview) ------------------------


def preview(conn: sqlite3.Connection, sector: str, embedder: Embedder | None = None,
            settings: MemorySettings | None = None) -> tuple[list[dict[str, Any]], list[Match]]:
    """Retrieval on the meter's items as if they were all new (last 7 days for cyber and
    federal, everything current for transportation and energy). Writes nothing."""
    from fragility_index.agents.evidence import build_evidence, build_snapshot, diff
    from fragility_index.storage.database import latest_score

    embedder = embedder or default_embedder()
    if not memory_ready(conn, embedder.name):
        raise RuntimeError("memory is empty: run `python -m fragility_index.scheduler --only memory_index` first")
    today = datetime.now(timezone.utc).date()  # the scorers' day (UTC), so the same items count
    snapshot = build_snapshot(conn, sector, today)
    changes = diff(snapshot, None, today)
    evidence = build_evidence(conn, snapshot, changes, today)
    items = evidence["new_since_last_score"]
    latest = latest_score(conn, sector)
    exclude = excluded_doc_ids(conn, [snapshot.items[k] for k in changes.added],
                               latest["id"] if latest else None) | collect_refs(evidence)
    return items, retrieve(conn, items, embedder, settings or MemorySettings.from_env(), exclude=exclude)


def describe_item(item: dict[str, Any]) -> str:
    fields = ("vendor", "product", "name", "title", "type", "airport", "delay_band", "recipient", "value_usd",
              "sub_agency", "band", "operators_15pct_off_forecast")
    return _clip(", ".join(str(item[f]) for f in fields if item.get(f) not in (None, "")), 140)


def format_matches(items: list[dict[str, Any]], matches: list[Match]) -> list[str]:
    """Readable lines: each new item, then its matches. Prior assessments are marked."""
    by_item: dict[str, list[Match]] = {}
    for m in matches:
        by_item.setdefault(m.item_ref, []).append(m)
    lines = []
    for item in items:
        ref = item.get("ref", "")
        lines.append(f"NEW {ref}: {describe_item(item)}")
        found = by_item.get(ref, [])
        if not found:
            lines.append("    (no match)")
        for m in found:
            sim = f"{m.similarity:.2f}" if m.similarity is not None else "  - "
            tag = "  [PRIOR ASSESSMENT, not evidence]" if m.prior_assessment else ""
            lines.append(f"    {m.rank}. {m.reason:<15} sim {sim}  {m.snippet}{tag}")
    return lines

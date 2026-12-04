"""Tagger rules: label each new item with sector, severity and location, in plain code.

The labels come from rules the project already applies (the cyber severity tiers,
FAA delay bands, energy operator bands, contract flags, the FAA region map). They
live in the scoring graph's state for later steps (cluster watcher, memory store)
and are NOT sent to the model, so tagging never changes a score.

An item the rules can't place goes on the `untagged` list. Spec section 9.4a puts a
cheap model there later; for now the list is only recorded.

Severity labels are per sector, not one shared scale:
  cyber           ics_exploited, kev_ransomware, ics_critical, kev, ics_high, other
                  (the same tiers, in the same order, as the evidence ranking)
  transportation  closure, ground_stop, or the delay band ("delay 60-119 min")
  energy          the national band or the operator band, as the snapshot keys them
  federal         flagged (emergency, no-bid, watched recipient) or routine
"""

from __future__ import annotations

from typing import Any

from fragility_index.agents.evidence import Snapshot
from fragility_index.agents.faa_regions import region_for

CYBER_TIERS = ["ics_exploited", "kev_ransomware", "ics_critical", "kev", "ics_high", "other"]


def _cyber(snapshot: Snapshot, key: str, item: dict[str, Any]) -> dict[str, Any] | None:
    if snapshot.rank is None:
        return None
    tier = snapshot.rank(item)[0]
    tag: dict[str, Any] = {"severity": CYBER_TIERS[tier], "location": None}
    if item.get("sectors"):
        tag["infrastructure"] = item["sectors"]
    return tag


def _transportation(snapshot: Snapshot, key: str, item: dict[str, Any]) -> dict[str, Any] | None:
    kind = item.get("type") or ""
    if kind == "Airport Closures":
        severity = "closure"
    elif kind.startswith("Ground Stop"):
        severity = "ground_stop"
    elif item.get("delay_band"):
        severity = f"delay {item['delay_band']}"
    else:
        return None
    airport = item.get("airport")
    return {"severity": severity, "location": airport, "region": region_for(airport)}


def _energy(snapshot: Snapshot, key: str, item: dict[str, Any]) -> dict[str, Any] | None:
    if key.startswith("national_band:"):
        return {"severity": f"national {item.get('band')}", "location": "national"}
    if key.startswith("operators_off_band:"):
        return {"severity": f"operator band {key.split(':', 1)[1]}", "location": "multiple operators"}
    if key.startswith("confirmed_drop:"):
        operator = item.get("respondent") or item.get("operator")
        return {"severity": "confirmed_drop", "location": operator or "national"}
    return None


def _federal(snapshot: Snapshot, key: str, item: dict[str, Any]) -> dict[str, Any] | None:
    flags = item.get("flags") or []
    tag: dict[str, Any] = {"severity": "flagged" if flags else "routine", "location": None}
    if flags:
        tag["flags"] = flags
    return tag


RULES = {
    "cyber": _cyber,
    "transportation": _transportation,
    "energy": _energy,
    "federal_response": _federal,
}


def needs_placing(sector: str, tag: dict[str, Any]) -> bool:
    """True if the source normally gives a place but the rules couldn't map it.
    Cyber and federal sources carry no location, so a missing one is not a gap."""
    return sector == "transportation" and tag.get("region") is None


def tag_items(snapshot: Snapshot, keys: list[str]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Label the given items. Returns (tags by item key, keys the rules couldn't place)."""
    rule = RULES[snapshot.sector]
    tags: dict[str, dict[str, Any]] = {}
    untagged: list[str] = []
    for key in keys:
        item = snapshot.items.get(key)
        tag = rule(snapshot, key, item) if item is not None else None
        if tag is None:
            untagged.append(key)
            continue
        tags[key] = {"sector": snapshot.sector, **tag}
        if needs_placing(snapshot.sector, tag):
            untagged.append(key)
    return tags, untagged

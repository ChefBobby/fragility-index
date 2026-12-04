"""Pre-filter rules: what the scoring model gets to see. Shared by collectors and agents.

Contracts reach the model only if they are in scope AND one of:
  - worth at least CONTRACT_MIN_USD ($1M)
  - emergency (any value)
  - awarded to a watched recipient (any value)
  - sole-source/no-bid and worth at least CONTRACT_NOBID_MIN_USD ($250K): small
    purchases are routinely not competed, so tiny no-bid awards are mostly noise
The exceptions waive the dollar minimum only, not the agency scope.
"""

from __future__ import annotations

import json
from typing import Any

from fragility_index.config import get_float_setting, get_setting

# Energy and Transportation are kept whole; Homeland Security is narrowed to these parts.
DHS = "Department of Homeland Security"
DHS_COMPONENTS = {
    "Cybersecurity and Infrastructure Security Agency",
    "Federal Emergency Management Agency",
    "U.S. Coast Guard",
    "Transportation Security Administration",
}


def contract_min_usd() -> float:
    return get_float_setting("CONTRACT_MIN_USD", 1_000_000)


def nobid_min_usd() -> float:
    return get_float_setting("CONTRACT_NOBID_MIN_USD", 250_000)


def watched_recipients() -> list[str]:
    """Recipients whose awards pass at any value. Matched as a case-insensitive
    substring of the recipient or its parent company, so subsidiaries are caught
    when USAspending lists the parent."""
    raw = get_setting("CONTRACT_WATCHED_RECIPIENTS", "PALANTIR,CONSTELLIS,AMENTUM")
    return [name.strip().upper() for name in raw.split(",") if name.strip()]


def in_agency_scope(agency: str | None, awarding_sub: str | None, funding_sub: str | None) -> bool:
    """DHS counts only for CISA, FEMA, Coast Guard and TSA. CISA rarely signs its own
    contracts (DHS's Office of Procurement Operations does it for them), so a DHS
    award also counts when one of those components *funds* it."""
    if agency != DHS:
        return True
    return awarding_sub in DHS_COMPONENTS or funding_sub in DHS_COMPONENTS


def is_watched_recipient(recipient: str | None, parent: str | None) -> bool:
    names = f"{recipient or ''} | {parent or ''}".upper()
    return any(watched in names for watched in watched_recipients())


def is_emergency(row: dict[str, Any]) -> bool:
    return bool(row.get("is_def_emergency")) or bool(row.get("is_detail_emergency"))


def exception_reasons(row: dict[str, Any]) -> list[str]:
    """Flags worth knowing about an award (shown to the model and used for ranking)."""
    reasons = []
    if is_emergency(row):
        reasons.append("emergency")
    if row.get("is_noncompetitive"):
        reasons.append("sole-source/no-bid")
    if is_watched_recipient(row.get("recipient_name"), row.get("recipient_parent_name")):
        reasons.append("watched recipient")
    return reasons


def contract_passes(row: dict[str, Any]) -> bool:
    """Should this award reach the scoring model?"""
    if not in_agency_scope(row.get("awarding_agency"), row.get("awarding_sub_agency"),
                           row.get("funding_sub_agency")):
        return False
    amount = row.get("award_amount") or 0
    if amount >= contract_min_usd():
        return True
    if is_emergency(row) or is_watched_recipient(row.get("recipient_name"), row.get("recipient_parent_name")):
        return True  # any value
    return bool(row.get("is_noncompetitive")) and amount >= nobid_min_usd()


def ics_sectors(row: dict[str, Any]) -> list[str]:
    return json.loads(row.get("sectors") or "[]")

"""Guardrail checks on claims in the model's text (spec section 9.4e). Code, not a model.

Two rules, both warnings only (the score is still saved; once the review queue
exists, flagged scores go there):

1. "Confirmed" attached to a non-primary item. Our government sources are primary
   for their own facts ("CISA confirms active exploitation" citing a KEV entry is
   fine). Non-primary means EIA's provisional hours and open drop flags today, and
   media chatter later: everything under the evidence sections in NON_PRIMARY_SECTIONS.

2. Separate events called linked or coordinated without evidence.
   - "Linked / related / connected to each other" is fine when the cited items share
     concrete evidence: the same CVE, vendor or threat actor.
   - "Coordinated / orchestrated / same actor / part of one operation" always warns
     for now: none of our sources can show intent.

3. With memory in the prompt (check_memory_claims):
   - Citing a prior assessment. They are shown without refs and labeled "not
     evidence"; a ref like `assessment:17` means the model tried to cite one anyway.
   - Relying on one in words ("as previously assessed", "consistent with our earlier
     judgment").
   - Raising the score on history alone: a "raises" driver citing only `memory:` refs.

Negations are not claims: "not yet confirmed", "unconfirmed", "no sign of
coordination", "not linked". Cause wording isn't either: "delays linked to storms".
"""

from __future__ import annotations

import re
from typing import Any

from fragility_index.agents.assessment import MeterAssessment
from fragility_index.agents.evidence import collect_refs

# Evidence sections whose items are not primary sources. Add media chatter here later.
NON_PRIMARY_SECTIONS = ("provisional_hours",)

# Up to this many words before a claim are checked for a negation.
NEGATION_WINDOW = 6
_NEGATION = re.compile(
    r"\b(?:no|not|never|nothing|none|without|unless|until|pending|await(?:s|ing|ed)?|before|yet|lacks?|"
    r"needs?|requires?|if|whether|unclear|unverified|isn't|aren't|wasn't|weren't|hasn't|haven't|"
    r"doesn't|don't|didn't|cannot|can't)\b",
    re.I,
)

_CONFIRM = re.compile(r"\bconfirm(?:s|ed|ing|ation)?\b(?!\s+hours?\b)", re.I)
# Words that put a sentence about the provisional data (only checked when it exists).
_PROVISIONAL_WORDS = re.compile(
    r"\b(?:provisional|preliminary|flag(?:s|ged)?|newest hours?|latest hours?|early (?:data|figures?|reports?))\b",
    re.I,
)

_COORDINATED = re.compile(
    r"\b(?:coordinated|orchestrated|concerted|synchroni[sz]ed)\b"
    r"(?!\s+(?:vulnerability\s+)?disclosure|\s+universal\s+time|\s+with\b)"
    r"|\bsame\s+(?:threat\s+)?(?:actor|attacker|adversary|hackers?|group)\b"
    r"|\bpart\s+of\s+(?:a|one|the\s+same)\s+(?:single\s+|larger\s+|wider\s+|broader\s+)?"
    r"(?:attack|operation|campaign|effort)\b"
    r"|\b(?:wave|series)\s+of\s+(?:cyber\s*)?attacks\b",
    re.I,
)
_LINKED = re.compile(
    r"\b(?:linked|connected|related|tied)\s+(?:to\s+(?:each\s+other|one\s+another)|"
    r"(?:attacks?|incidents?|intrusions?|events?|outages?|activity))\b"
    # "are linked" on its own, but not "are linked to storms" (a cause, not a link).
    r"|\b(?:are|were|appear|seem|be)\s+(?:to\s+be\s+)?(?:linked|connected|related)\b"
    r"(?!\s+to\b(?!\s+(?:each|one)\b))",
    re.I,
)

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_ACTOR_FIELDS = ("threat_actor", "actor")


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?;])\s+", text) if s.strip()]


def _affirmed(pattern: re.Pattern[str], sentence: str) -> bool:
    """The claim appears at least once without a negation shortly before it."""
    for match in pattern.finditer(sentence):
        before = sentence[: match.start()].split()[-NEGATION_WINDOW:]
        if not _NEGATION.search(" ".join(before)):
            return True
    return False


def _claims(pattern: re.Pattern[str], text: str) -> bool:
    return any(_affirmed(pattern, s) for s in _sentences(text))


def non_primary_refs(evidence: dict[str, Any]) -> set[str]:
    refs: set[str] = set()
    for section in NON_PRIMARY_SECTIONS:
        refs |= collect_refs(evidence.get(section, {}))
    return refs


def items_by_ref(evidence: Any, found: dict[str, dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Every evidence item that has a `ref`, keyed by it."""
    found = {} if found is None else found
    if isinstance(evidence, dict):
        if isinstance(evidence.get("ref"), str):
            found.setdefault(evidence["ref"], evidence)
        for value in evidence.values():
            items_by_ref(value, found)
    elif isinstance(evidence, list):
        for value in evidence:
            items_by_ref(value, found)
    return found


def _fingerprint(ref: str, item: dict[str, Any] | None) -> dict[str, set[str]]:
    """The concrete identifiers an item carries: CVEs, vendor names, threat actors."""
    item = item or {}
    cves = {c.upper() for c in _CVE.findall(ref)}
    for cve in item.get("cves") or []:
        cves |= {c.upper() for c in _CVE.findall(str(cve))}
    vendors = {item["vendor"].strip().lower()} if isinstance(item.get("vendor"), str) and item["vendor"].strip() else set()
    actors = {str(item[f]).strip().lower() for f in _ACTOR_FIELDS if item.get(f)}
    return {"cves": cves, "vendors": vendors, "actors": actors, "title": {str(item.get("title") or "").lower()}}


def share_evidence(refs: list[str], items: dict[str, dict[str, Any]]) -> bool:
    """True if at least two of the cited items share a CVE, vendor or threat actor.
    A vendor also matches when it is named in another item's title (ICS advisories
    carry the vendor only in the title, e.g. "Siemens SIMATIC ...")."""
    prints = [_fingerprint(r, items.get(r)) for r in dict.fromkeys(refs)]
    for i, a in enumerate(prints):
        for b in prints[i + 1:]:
            if a["cves"] & b["cves"] or a["vendors"] & b["vendors"] or a["actors"] & b["actors"]:
                return True
            for vendor_side, title_side in ((a, b), (b, a)):
                title = next(iter(title_side["title"]))
                if any(re.search(rf"\b{re.escape(v)}\b", title) for v in vendor_side["vendors"]):
                    return True
    return False


def check_claims(assessment: MeterAssessment, evidence: dict[str, Any]) -> list[str]:
    """Warnings for unsupported 'confirmed', 'linked' and 'coordinated' claims."""
    non_primary = non_primary_refs(evidence)
    items = items_by_ref(evidence)
    linked_drivers = [d for d in assessment.drivers if share_evidence(d.evidence_refs, items)]

    uncited = {"headline": assessment.headline, "explanation": assessment.explanation}
    uncited.update({f"data gap {i + 1}": g for i, g in enumerate(assessment.data_gaps)})

    confirmed, linked, coordinated = [], [], []
    for i, driver in enumerate(assessment.drivers):
        name = f"driver {i + 1}"
        if _claims(_CONFIRM, driver.finding) and set(driver.evidence_refs) & non_primary:
            confirmed.append(name)
        if _claims(_LINKED, driver.finding) and driver not in linked_drivers:
            linked.append(name)
        if _claims(_COORDINATED, driver.finding):
            coordinated.append(name)
    for name, text in uncited.items():
        # No refs to follow here, so look for "confirmed" in a sentence about the
        # provisional data, and only when the evidence has some.
        if non_primary and any(
            _affirmed(_CONFIRM, s) and _PROVISIONAL_WORDS.search(s) for s in _sentences(text)
        ):
            confirmed.append(name)
        if _claims(_LINKED, text) and not linked_drivers:
            linked.append(name)
        if _claims(_COORDINATED, text):
            coordinated.append(name)

    warnings = []
    if confirmed:
        warnings.append(f"calls provisional (non-primary) items confirmed: {', '.join(confirmed)}")
    if linked:
        warnings.append(
            f"calls events linked without shared evidence (same CVE, vendor or actor): {', '.join(linked)}"
        )
    if coordinated:
        warnings.append(f"calls events coordinated, which no source can show: {', '.join(coordinated)}")
    return warnings


# --- Memory (only checked when memory was sent) -----------------------------------------

_PRIOR_REF = re.compile(r"(?:^|:)assessment:\d+$")
_PRIOR_RELIANCE = re.compile(
    r"\bas\s+(?:previously|earlier|before)\s+(?:assessed|judged|concluded|noted|scored)\b"
    r"|\b(?:consistent|in\s+line|agrees?)\s+with\s+(?:our|the|this\s+system's)\s+"
    r"(?:earlier|previous|prior|past)\s+(?:assessments?|judg(?:e)?ments?|views?|conclusions?)\b"
    r"|\b(?:past|earlier|prior|previous)\s+(?:judg(?:e)?ments?|conclusions?)\b"
    r"|\bwe\s+(?:previously|earlier)\s+(?:assessed|judged|concluded|found)\b",
    re.I,
)
MEMORY_PREFIX = "memory:"


def check_memory_claims(assessment: MeterAssessment) -> list[str]:
    """Warnings when the answer leans on prior assessments or on history alone.
    Warnings only: the score is saved and marked for review."""
    cited = [r for d in assessment.drivers for r in d.evidence_refs if _PRIOR_REF.search(r)]
    texts = {"headline": assessment.headline, "explanation": assessment.explanation}
    texts.update({f"driver {i + 1}": d.finding for i, d in enumerate(assessment.drivers)})
    texts.update({f"data gap {i + 1}": g for i, g in enumerate(assessment.data_gaps)})
    relied = [name for name, text in texts.items() if _claims(_PRIOR_RELIANCE, text)]
    history_only = [
        f"driver {i + 1}" for i, d in enumerate(assessment.drivers)
        if d.effect == "raises" and d.evidence_refs and all(r.startswith(MEMORY_PREFIX) for r in d.evidence_refs)
    ]
    warnings = []
    if cited:
        warnings.append(f"cites a prior assessment, which is not evidence: {', '.join(cited)}")
    if relied:
        warnings.append(f"relies on a prior assessment in its wording: {', '.join(relied)}")
    if history_only:
        warnings.append(f"raises the score on history alone (only memory refs): {', '.join(history_only)}")
    return warnings

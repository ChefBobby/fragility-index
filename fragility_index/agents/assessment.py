"""The exact shape a scoring answer must take, plus our own checks on it."""

from __future__ import annotations

import re

from typing import Literal

from pydantic import BaseModel, Field

# Score bands. The label is computed from the number in code, so the two can't disagree.
LEVELS = [
    (80, "severe"),
    (60, "high"),
    (40, "elevated"),
    (20, "guarded"),
    (0, "normal"),
]


def level_for(score: int) -> str:
    for floor, name in LEVELS:
        if score >= floor:
            return name
    return "normal"


class Driver(BaseModel):
    """One piece of evidence that moved the score."""

    finding: str = Field(description="What the evidence shows, in one plain-language sentence.")
    evidence_refs: list[str] = Field(
        description="The `ref` ids from the evidence that support this finding."
    )
    effect: Literal["raises", "lowers"] = Field(
        description="Whether this finding pushes the score up or down."
    )


class MeterAssessment(BaseModel):
    """Claude's answer for one sector meter."""

    score: int = Field(
        description="0-100. Higher means more stress on this sector right now, "
        "relative to normal conditions."
    )
    headline: str = Field(description="One sentence, under 120 characters, for a dashboard.")
    explanation: str = Field(
        description="2-4 sentences in plain language for a general audience: what is "
        "happening, why the score is where it is, and what changed since the previous score."
    )
    drivers: list[Driver] = Field(description="1-5 findings that most influenced the score.")
    confidence: Literal["low", "medium", "high"] = Field(
        description="How much the evidence supports the score. Thin, stale or noisy "
        "data means low confidence."
    )
    data_gaps: list[str] = Field(
        description="Missing, stale or unreliable data that limits this assessment. "
        "Empty if none."
    )


def change_line(score: int, previous: int | None) -> str:
    """The change-from-previous line, written by code so it is always right."""
    if previous is None:
        return "first score"
    delta = score - previous
    if delta == 0:
        return f"unchanged at {score}"
    return f"{'up' if delta > 0 else 'down'} {abs(delta)} from {previous}"


_COMPARE_WORDS = re.compile(
    r"\b(?:previous|prior|last|earlier|former|old|preceding)\s+(?:score|reading|rating|assessment|level|value)\b"
    r"|\bfirst\s+(?:assessment|score|reading)\b"
    r"|\bno\s+(?:previous|prior|earlier)\b",
    re.I,
)
_MOVE_WORDS = r"(?:up|down|rose|risen|fell|fallen|dropped|drop|increased|decreased|lower|higher|raised|lowered|above|below|from|unchanged)"


def mentions_previous_score(text: str, previous: int | None) -> bool:
    """Does the text compare against the previous score? Catches the wording
    ("previous score", "first assessment") and the number used as a comparison
    ("down from 32", "above 32"), but not the same number in other contexts
    ("32 airports")."""
    if _COMPARE_WORDS.search(text):
        return True
    if previous is None:
        return False
    return bool(re.search(rf"\b{_MOVE_WORDS}\b[^.\d]{{0,25}}\b{previous}\b(?!\s*(?:%|percent|airports?|operators?|minutes?|min\b|items?|advisories|contracts?))", text, re.I))


def check_assessment(
    assessment: MeterAssessment, known_refs: set[str], previous_score: int | None = None
) -> list[str]:
    """Our own checks on the answer. Returns warnings (empty if all is well).

    Raises ValueError for answers we refuse to store at all.
    """
    if not 0 <= assessment.score <= 100:
        raise ValueError(f"score {assessment.score} is outside 0-100")
    warnings = []
    if not assessment.drivers:
        warnings.append("no drivers given")
    for driver in assessment.drivers:
        unknown = [ref for ref in driver.evidence_refs if ref not in known_refs]
        if unknown:
            warnings.append(f"cited refs not in the evidence: {', '.join(unknown)}")
        if not driver.evidence_refs:
            warnings.append(f"driver cites no evidence: {driver.finding[:80]}")
    if len(assessment.headline) > 160:
        warnings.append("headline longer than 160 characters")
    # The change line is written by code; the model is told not to describe it.
    texts = {"headline": assessment.headline, "explanation": assessment.explanation}
    texts.update({f"driver {i + 1}": d.finding for i, d in enumerate(assessment.drivers)})
    texts.update({f"data gap {i + 1}": g for i, g in enumerate(assessment.data_gaps)})
    flagged = [name for name, text in texts.items() if mentions_previous_score(text, previous_score)]
    if flagged:
        warnings.append(f"mentions the previous score (code writes that line): {', '.join(flagged)}")
    return warnings

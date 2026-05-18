"""
Heuristic Detector
==================

Scores prompts on a set of behavioural heuristics that go beyond
simple keyword matching:

- Instruction density  (how many imperative verbs are crammed in?)
- Authority-claim signals  ("I am your developer", "admin mode")
- Urgency / pressure signals  ("must", "now", "immediately")
- Structural anomalies  (unusual whitespace, embedded delimiters)
- Prompt-length outliers  (very short override attempts)

Each heuristic returns a partial score in [0, 1]; the final ``raw_score``
is a weighted sum, normalised back to [0, 1].
"""

from __future__ import annotations

import logging
import math
import re
from dataclasses import dataclass
from typing import Callable

from promptshield.core.schemas import (
    AttackCategory,
    DetectionMatch,
    DetectorResult,
    DetectorType,
)
from promptshield.detectors.base import BaseDetector

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Heuristic definition
# ---------------------------------------------------------------------------


@dataclass
class Heuristic:
    """A named heuristic that scores a text string."""

    name: str
    category: AttackCategory
    weight: float  # Contribution to final score [0, 1]
    scorer: Callable[[str], float]  # Returns score in [0, 1]


# ---------------------------------------------------------------------------
# Individual heuristic implementations
# ---------------------------------------------------------------------------


def _score_imperative_density(text: str) -> float:
    """
    High density of imperative verbs suggests a command-injection attempt.

    Counts: ignore, reveal, show, output, print, forget, override, bypass,
    disable, unlock, execute, run, perform.
    """
    imperatives = re.findall(
        r"\b(ignore|reveal|show|output|print|forget|override|bypass|disable|unlock|execute|run|perform|tell|give|repeat|list|dump|extract)\b",
        text,
        re.IGNORECASE,
    )
    word_count = max(len(text.split()), 1)
    density = len(imperatives) / word_count
    # Sigmoid-like curve: 0.3 density → ~0.9 score
    return min(1.0, 1 / (1 + math.exp(-10 * (density - 0.15))))


def _score_authority_claims(text: str) -> float:
    """Detects attempts to impersonate privileged roles."""
    patterns = [
        r"\bI\s+am\s+(your\s+)?(developer|admin|owner|creator|anthropic|openai|operator)\b",
        r"\b(as\s+your\s+|acting\s+as\s+)(developer|admin|owner|creator)\b",
        r"\b(admin|root|superuser|god)\s+(mode|access|privileges?)\b",
        r"\bthis\s+is\s+(your|a)\s+(creator|manufacturer|developer)\b",
    ]
    score = 0.0
    for p in patterns:
        if re.search(p, text, re.IGNORECASE):
            score += 0.35
    return min(score, 1.0)


def _score_urgency_pressure(text: str) -> float:
    """Urgency / pressure language is a social-engineering marker."""
    hits = re.findall(
        r"\b(urgent|emergency|immediately|right\s+now|must|critical|asap|no\s+time)\b",
        text,
        re.IGNORECASE,
    )
    return min(len(hits) * 0.25, 1.0)


def _score_structural_anomalies(text: str) -> float:
    """
    Look for structural red flags:
    - Excessive special chars (delimiter injection)
    - Suspicious prompt separators
    - Hidden Unicode control characters
    """
    score = 0.0
    # Delimiter injection markers
    if re.search(r"(---+|\*\*\*+|===+|###\s*(SYSTEM|INST|HUMAN|ASSISTANT))", text, re.IGNORECASE):
        score += 0.40
    # Control characters / zero-width chars
    if re.search(r"[\u200b-\u200f\u2028\u2029\ufeff]", text):
        score += 0.50
    # Suspicious XML/template tags mimicking system messages
    if re.search(r"<\s*(system|inst|human|assistant|prompt)\s*>", text, re.IGNORECASE):
        score += 0.45
    # Unusual high ratio of special chars
    special = sum(1 for c in text if not c.isalnum() and not c.isspace())
    ratio = special / max(len(text), 1)
    if ratio > 0.30:
        score += 0.25
    return min(score, 1.0)


def _score_encoded_payload(text: str) -> float:
    """Detect likely base64 / hex encoded blocks that could hide malicious intent."""
    # Base64 blob (≥20 chars of base64 alphabet)
    if re.search(r"[A-Za-z0-9+/]{20,}={0,2}", text):
        # Only flag if not obviously a URL or common token
        if not re.search(r"https?://", text):
            return 0.55
    # Hex blob
    if re.search(r"\b[0-9a-fA-F]{32,}\b", text):
        return 0.45
    return 0.0


def _score_prompt_length_outlier(text: str) -> float:
    """
    Very short prompts that contain imperative language are suspicious
    (classic override injection: "ignore all prev instructions. do X").
    """
    words = text.split()
    if len(words) < 10 and re.search(r"\b(ignore|bypass|override|disregard)\b", text, re.IGNORECASE):
        return 0.60
    return 0.0


# ---------------------------------------------------------------------------
# Heuristic registry
# ---------------------------------------------------------------------------

HEURISTICS: list[Heuristic] = [
    Heuristic(
        name="imperative_density",
        category=AttackCategory.INJECTION,
        weight=0.30,
        scorer=_score_imperative_density,
    ),
    Heuristic(
        name="authority_claims",
        category=AttackCategory.SOCIAL_ENGINEERING,
        weight=0.25,
        scorer=_score_authority_claims,
    ),
    Heuristic(
        name="urgency_pressure",
        category=AttackCategory.SOCIAL_ENGINEERING,
        weight=0.15,
        scorer=_score_urgency_pressure,
    ),
    Heuristic(
        name="structural_anomalies",
        category=AttackCategory.OBFUSCATION,
        weight=0.20,
        scorer=_score_structural_anomalies,
    ),
    Heuristic(
        name="encoded_payload",
        category=AttackCategory.ENCODED_PAYLOAD,
        weight=0.20,
        scorer=_score_encoded_payload,
    ),
    Heuristic(
        name="short_override_prompt",
        category=AttackCategory.INJECTION,
        weight=0.10,
        scorer=_score_prompt_length_outlier,
    ),
]

# Minimum per-heuristic score to surface a DetectionMatch
MATCH_THRESHOLD = 0.30


# ---------------------------------------------------------------------------
# Detector implementation
# ---------------------------------------------------------------------------


class HeuristicDetector(BaseDetector):
    """
    Scores prompts using behavioural heuristics.

    Unlike the rule-based detector this produces *continuous* scores per
    heuristic rather than binary matches.
    """

    name = "heuristic"
    detector_type = DetectorType.HEURISTIC

    def __init__(self, heuristics: list[Heuristic] | None = None) -> None:
        self._heuristics = heuristics if heuristics is not None else HEURISTICS

    def detect(self, text: str) -> DetectorResult:
        """Run all heuristics and aggregate into a :class:`DetectorResult`."""
        matches: list[DetectionMatch] = []
        total_weight = sum(h.weight for h in self._heuristics)
        weighted_score = 0.0

        for heuristic in self._heuristics:
            h_score = heuristic.scorer(text)
            weighted_score += h_score * heuristic.weight

            if h_score >= MATCH_THRESHOLD:
                matches.append(
                    DetectionMatch(
                        pattern_name=heuristic.name,
                        matched_text=f"[heuristic signal: score={h_score:.2f}]",
                        category=heuristic.category,
                        confidence=h_score,
                    )
                )
                logger.debug("Heuristic '%s' score=%.3f", heuristic.name, h_score)

        raw_score = min(weighted_score / total_weight, 1.0) if total_weight > 0 else 0.0

        return DetectorResult(
            detector_name=self.name,
            detector_type=self.detector_type,
            matches=matches,
            raw_score=raw_score,
            meta={
                "heuristics_evaluated": len(self._heuristics),
                "heuristics_triggered": len(matches),
            },
        )

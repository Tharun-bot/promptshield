"""
Risk Scoring Engine
===================

Aggregates scores from multiple detectors into a single normalised
risk score and derives a :class:`Severity` label using configurable
thresholds.
"""

from __future__ import annotations

import logging
from typing import Sequence

from promptshield.core.schemas import (
    AttackCategory,
    DetectorResult,
    ScanResult,
    Severity,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Threshold constants (override via config)
# ---------------------------------------------------------------------------

SEVERITY_THRESHOLDS: dict[Severity, float] = {
    Severity.CRITICAL: 0.85,
    Severity.HIGH: 0.65,
    Severity.MEDIUM: 0.40,
    Severity.LOW: 0.20,
    Severity.SAFE: 0.0,
}

# Detector weights — rule-based is authoritative; heuristic is advisory
DETECTOR_TYPE_WEIGHTS: dict[str, float] = {
    "rule_based": 1.0,
    "heuristic": 0.75,
    "llm_based": 0.90,
}


def _severity_from_score(score: float) -> Severity:
    """Map a normalised [0, 1] score to a :class:`Severity` label."""
    for severity, threshold in SEVERITY_THRESHOLDS.items():
        if score >= threshold:
            return severity
    return Severity.SAFE


def _collect_categories(detector_results: Sequence[DetectorResult]) -> list[AttackCategory]:
    """Deduplicate and sort attack categories across all detector results."""
    seen: set[AttackCategory] = set()
    for dr in detector_results:
        for match in dr.matches:
            seen.add(match.category)
    return sorted(seen, key=lambda c: c.value)


def _weighted_max(detector_results: Sequence[DetectorResult]) -> float:
    """
    Compute a weighted-max aggregation across all detector scores.

    Strategy:
    - Each detector contributes ``raw_score * weight``.
    - We take the *maximum* weighted score so that a single high-confidence
      rule-based hit dominates — the prompt is as risky as its riskiest signal.
    - A small additive bonus is applied when *multiple* detectors agree,
      capped to avoid artificially inflating scores.
    """
    if not detector_results:
        return 0.0

    weighted_scores: list[float] = []
    for dr in detector_results:
        weight = DETECTOR_TYPE_WEIGHTS.get(dr.detector_type.value, 0.8)
        weighted_scores.append(dr.raw_score * weight)

    base = max(weighted_scores)

    # Consensus bonus: up to +0.05 when ≥2 detectors flag the prompt
    flagged_count = sum(1 for s in weighted_scores if s > 0.1)
    consensus_bonus = min(0.05 * max(flagged_count - 1, 0), 0.10)

    return min(base + consensus_bonus, 1.0)


class RiskScorer:
    """
    Aggregates :class:`DetectorResult` objects into a final :class:`ScanResult`.

    Usage::

        scorer = RiskScorer()
        result = scorer.score(prompt="...", detector_results=[...])
    """

    def __init__(
        self,
        thresholds: dict[Severity, float] | None = None,
        detector_weights: dict[str, float] | None = None,
    ) -> None:
        self.thresholds = thresholds or SEVERITY_THRESHOLDS
        self.detector_weights = detector_weights or DETECTOR_TYPE_WEIGHTS

    def score(
        self,
        prompt: str,
        detector_results: Sequence[DetectorResult],
    ) -> ScanResult:
        """
        Aggregate detector results into a :class:`ScanResult`.

        Args:
            prompt: The original prompt text.
            detector_results: Results from all detectors that ran.

        Returns:
            A fully populated :class:`ScanResult`.
        """
        risk_score = _weighted_max(detector_results)
        severity = _severity_from_score(risk_score)
        categories = _collect_categories(detector_results)

        logger.debug(
            "Scored prompt (len=%d): score=%.3f severity=%s categories=%s",
            len(prompt),
            risk_score,
            severity.value,
            [c.value for c in categories],
        )

        return ScanResult(
            prompt=prompt,
            risk_score=risk_score,
            severity=severity,
            categories=categories,
            detector_results=list(detector_results),
        )

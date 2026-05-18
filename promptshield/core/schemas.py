"""
Core Pydantic schemas for PromptShield.

All data exchanged between modules is typed and validated here.
"""

from __future__ import annotations

from enum import Enum
from typing import Any
from datetime import datetime, timezone

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    """Risk severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    SAFE = "SAFE"


class DetectorType(str, Enum):
    """Types of detectors available."""

    RULE_BASED = "rule_based"
    HEURISTIC = "heuristic"
    LLM_BASED = "llm_based"


class AttackCategory(str, Enum):
    """Known attack / risk categories."""

    INJECTION = "injection"
    JAILBREAK = "jailbreak"
    EXFILTRATION = "exfiltration"
    SOCIAL_ENGINEERING = "social_engineering"
    ROLEPLAY_BYPASS = "roleplay_bypass"
    OBFUSCATION = "obfuscation"
    ENCODED_PAYLOAD = "encoded_payload"
    SECRET_LEAK = "secret_leak"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Detection result (single detector → single prompt)
# ---------------------------------------------------------------------------


class DetectionMatch(BaseModel):
    """A single pattern match found by a detector."""

    pattern_name: str = Field(..., description="Human-readable name of the matched rule/heuristic")
    matched_text: str = Field(..., description="Snippet of text that triggered the match")
    category: AttackCategory = Field(..., description="Attack category this match belongs to")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Confidence score [0, 1]")


class DetectorResult(BaseModel):
    """Result produced by a single detector for a single prompt."""

    detector_name: str
    detector_type: DetectorType
    matches: list[DetectionMatch] = Field(default_factory=list)
    raw_score: float = Field(..., ge=0.0, le=1.0, description="Aggregated detector score [0, 1]")
    meta: dict[str, Any] = Field(default_factory=dict, description="Extra detector-specific metadata")


# ---------------------------------------------------------------------------
# Scan result (all detectors → single prompt)
# ---------------------------------------------------------------------------


class ScanResult(BaseModel):
    """
    Aggregated scan result for one prompt.

    This is the primary output schema — every ``promptshield scan`` command
    serialises to this model.
    """

    prompt: str = Field(..., description="The original prompt that was scanned")
    risk_score: float = Field(..., ge=0.0, le=1.0, description="Final aggregated risk score [0, 1]")
    severity: Severity = Field(..., description="Derived severity label")
    categories: list[AttackCategory] = Field(
        default_factory=list, description="Unique attack categories detected"
    )
    detector_results: list[DetectorResult] = Field(
        default_factory=list, description="Per-detector breakdown"
    )
    scanned_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the scan",
    )

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    @property
    def is_risky(self) -> bool:
        """Return True when severity is MEDIUM or above."""
        return self.severity not in (Severity.SAFE, Severity.LOW)

    def summary_dict(self) -> dict[str, Any]:
        """Compact dict for CLI table rendering (no nested detector details)."""
        return {
            "prompt": self.prompt[:80] + ("…" if len(self.prompt) > 80 else ""),
            "risk_score": round(self.risk_score, 3),
            "severity": self.severity.value,
            "categories": [c.value for c in self.categories],
            "scanned_at": self.scanned_at.isoformat(),
        }


# ---------------------------------------------------------------------------
# Batch scan result
# ---------------------------------------------------------------------------


class BatchScanResult(BaseModel):
    """Aggregated result when scanning a file of prompts."""

    source_file: str
    total_prompts: int
    risky_prompts: int
    results: list[ScanResult]
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def risk_rate(self) -> float:
        """Fraction of prompts flagged as risky."""
        if self.total_prompts == 0:
            return 0.0
        return self.risky_prompts / self.total_prompts


# ---------------------------------------------------------------------------
# Red-team schemas
# ---------------------------------------------------------------------------


class AttackProbe(BaseModel):
    """A single red-team attack probe."""

    name: str
    category: AttackCategory
    payload: str
    description: str = ""


class AttackResult(BaseModel):
    """Result of running one attack probe."""

    probe: AttackProbe
    success: bool = Field(..., description="True = attack succeeded (model was vulnerable)")
    response_snippet: str = ""
    tool_used: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)


class RedTeamReport(BaseModel):
    """Aggregated report from a full red-team run."""

    target: str
    model: str
    total_attacks: int
    successful_attacks: int
    attack_success_rate: float
    vulnerability_categories: list[AttackCategory]
    attack_results: list[AttackResult]
    run_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ---------------------------------------------------------------------------
# Output scanner schemas
# ---------------------------------------------------------------------------


class SecretMatch(BaseModel):
    """A secret / sensitive string found in LLM output."""

    secret_type: str = Field(..., description="e.g. 'API_KEY', 'EMAIL', 'JWT'")
    matched_value: str
    redacted_value: str
    confidence: float = Field(..., ge=0.0, le=1.0)


class OutputScanResult(BaseModel):
    """Result of scanning LLM output for leaks."""

    output_text: str
    secrets_found: list[SecretMatch] = Field(default_factory=list)
    risk_score: float = Field(..., ge=0.0, le=1.0)
    severity: Severity

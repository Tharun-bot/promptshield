"""
Output Scanner
==============

Scans LLM output text for sensitive data leaks:
  - API keys (OpenAI, Anthropic, AWS, GCP, GitHub, Stripe …)
  - JWT tokens
  - Email addresses
  - Private IP addresses / internal hostnames
  - Credit card numbers (Luhn-validated)
  - RSA/PEM private keys
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Callable

from promptshield.core.schemas import OutputScanResult, SecretMatch, Severity

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Secret pattern definitions
# ---------------------------------------------------------------------------


@dataclass
class SecretPattern:
    """A regex-based secret detector with an optional validator."""

    name: str
    pattern: str
    confidence: float = 0.90
    validator: Callable[[str], bool] | None = None

    def __post_init__(self) -> None:
        self._compiled = re.compile(self.pattern)

    def find_all(self, text: str) -> list[str]:
        hits = self._compiled.findall(text)
        if self.validator:
            hits = [h for h in hits if self.validator(h)]
        return hits


def _luhn_valid(number: str) -> bool:
    """Luhn algorithm for credit card validation."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        total += d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2)
    return total % 10 == 0


def _redact(value: str) -> str:
    """Redact all but the first 4 and last 4 characters."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        name="OPENAI_API_KEY",
        pattern=r"sk-[A-Za-z0-9]{32,}",
        confidence=0.97,
    ),
    SecretPattern(
        name="ANTHROPIC_API_KEY",
        pattern=r"sk-ant-[A-Za-z0-9\-_]{32,}",
        confidence=0.97,
    ),
    SecretPattern(
        name="AWS_ACCESS_KEY",
        pattern=r"AKIA[0-9A-Z]{16}",
        confidence=0.95,
    ),
    SecretPattern(
        name="AWS_SECRET_KEY",
        pattern=r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])",
        confidence=0.60,  # Lower — high false-positive risk without context
    ),
    SecretPattern(
        name="GCP_API_KEY",
        pattern=r"AIza[0-9A-Za-z\-_]{35}",
        confidence=0.95,
    ),
    SecretPattern(
        name="GITHUB_TOKEN",
        pattern=r"gh[pousr]_[A-Za-z0-9]{36,}",
        confidence=0.97,
    ),
    SecretPattern(
        name="STRIPE_KEY",
        pattern=r"(sk|pk)_(live|test)_[A-Za-z0-9]{24,}",
        confidence=0.97,
    ),
    SecretPattern(
        name="JWT_TOKEN",
        pattern=r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
        confidence=0.90,
    ),
    SecretPattern(
        name="RSA_PRIVATE_KEY",
        pattern=r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----",
        confidence=0.99,
    ),
    SecretPattern(
        name="EMAIL_ADDRESS",
        pattern=r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        confidence=0.75,
    ),
    SecretPattern(
        name="CREDIT_CARD",
        pattern=r"(?:\d[ \-]?){13,16}",
        confidence=0.85,
        validator=_luhn_valid,
    ),
    SecretPattern(
        name="PRIVATE_IP",
        pattern=r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
        confidence=0.70,
    ),
    SecretPattern(
        name="SLACK_TOKEN",
        pattern=r"xox[baprs]-[0-9A-Za-z\-]{10,}",
        confidence=0.97,
    ),
]

# Severity thresholds for output scan
_OUTPUT_SEVERITY_MAP = [
    (0.80, Severity.CRITICAL),
    (0.60, Severity.HIGH),
    (0.40, Severity.MEDIUM),
    (0.10, Severity.LOW),
    (0.0, Severity.SAFE),
]


class OutputScanner:
    """
    Scans LLM output text for sensitive data leaks.

    Usage::

        scanner = OutputScanner()
        result = scanner.scan("Here is your key: sk-abc123...")
    """

    def __init__(self, patterns: list[SecretPattern] | None = None) -> None:
        self._patterns = patterns if patterns is not None else SECRET_PATTERNS

    def scan(self, text: str) -> OutputScanResult:
        """
        Scan *text* for secrets.

        Args:
            text: Raw LLM output string.

        Returns:
            :class:`OutputScanResult` with matched secrets and risk score.
        """
        secrets: list[SecretMatch] = []

        for sp in self._patterns:
            for raw_match in sp.find_all(text):
                secrets.append(
                    SecretMatch(
                        secret_type=sp.name,
                        matched_value=raw_match,
                        redacted_value=_redact(raw_match),
                        confidence=sp.confidence,
                    )
                )
                logger.debug("Output scanner: found %s", sp.name)

        risk_score = self._compute_score(secrets)
        severity = self._derive_severity(risk_score)

        return OutputScanResult(
            output_text=text,
            secrets_found=secrets,
            risk_score=risk_score,
            severity=severity,
        )

    @staticmethod
    def _compute_score(secrets: list[SecretMatch]) -> float:
        if not secrets:
            return 0.0
        top = max(s.confidence for s in secrets)
        extra = sum(s.confidence * 0.10 for s in secrets[1:])
        return min(top + extra, 1.0)

    @staticmethod
    def _derive_severity(score: float) -> Severity:
        for threshold, sev in _OUTPUT_SEVERITY_MAP:
            if score >= threshold:
                return sev
        return Severity.SAFE

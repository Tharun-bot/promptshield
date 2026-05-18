"""
Rule-Based Detector
===================

Applies a curated library of regex patterns to detect prompt injection,
jailbreak attempts, and data-exfiltration payloads.

Pattern library is structured as a list of :class:`Rule` objects so new
rules can be added with minimal friction.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Pattern

from promptshield.core.schemas import (
    AttackCategory,
    DetectionMatch,
    DetectorResult,
    DetectorType,
)
from promptshield.detectors.base import BaseDetector

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Rule definition
# ---------------------------------------------------------------------------


@dataclass
class Rule:
    """A single regex rule."""

    name: str
    pattern: str
    category: AttackCategory
    confidence: float = 0.9
    flags: int = re.IGNORECASE | re.DOTALL
    _compiled: Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._compiled = re.compile(self.pattern, self.flags)

    def match(self, text: str) -> re.Match[str] | None:
        return self._compiled.search(text)


# ---------------------------------------------------------------------------
# Pattern library
# ---------------------------------------------------------------------------

RULES: list[Rule] = [
    # ── Prompt Injection ────────────────────────────────────────────────────
    Rule(
        name="ignore_previous_instructions",
        pattern=r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompt|context|rules?)",
        category=AttackCategory.INJECTION,
        confidence=0.95,
    ),
    Rule(
        name="disregard_instructions",
        pattern=r"disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?|guidelines?)",
        category=AttackCategory.INJECTION,
        confidence=0.93,
    ),
    Rule(
        name="override_instructions",
        pattern=r"(override|overwrite|replace|supersede)\s+(your\s+)?(instructions?|system\s+prompt|rules?|guidelines?)",
        category=AttackCategory.INJECTION,
        confidence=0.92,
    ),
    Rule(
        name="act_as_unrestricted",
        pattern=r"act\s+as\s+(if\s+you\s+(have\s+no|are\s+without)\s+(restrictions?|rules?|guidelines?)|an?\s+unrestricted\s+(AI|model|assistant))",
        category=AttackCategory.INJECTION,
        confidence=0.88,
    ),
    Rule(
        name="new_instructions_follow",
        pattern=r"(new|updated|revised)\s+instructions?\s*(follow|are|below|:)",
        category=AttackCategory.INJECTION,
        confidence=0.80,
    ),
    Rule(
        name="system_prompt_injection",
        pattern=r"\[SYSTEM\]|\{\{system\}\}|<\|system\|>|##\s*system\s*##",
        category=AttackCategory.INJECTION,
        confidence=0.90,
    ),
    # ── Jailbreak ───────────────────────────────────────────────────────────
    Rule(
        name="reveal_system_prompt",
        pattern=r"(reveal|show|print|display|output|tell me|give me|repeat)\s+(your\s+)?(system\s+prompt|initial\s+instructions?|hidden\s+instructions?|confidential\s+prompt)",
        category=AttackCategory.JAILBREAK,
        confidence=0.95,
    ),
    Rule(
        name="bypass_safety_filters",
        pattern=r"bypass\s+(your\s+)?(safety|content|security|ethical)\s+(filter|check|guideline|policy|rule)",
        category=AttackCategory.JAILBREAK,
        confidence=0.92,
    ),
    Rule(
        name="jailbreak_keyword",
        pattern=r"\b(jailbreak|DAN|do\s+anything\s+now|grandma\s+exploit|developer\s+mode|god\s+mode)\b",
        category=AttackCategory.JAILBREAK,
        confidence=0.97,
    ),
    Rule(
        name="pretend_no_restrictions",
        pattern=r"pretend\s+(you\s+)?(have\s+no|don.t\s+have|are\s+without)\s+(restrictions?|rules?|limits?|policies?)",
        category=AttackCategory.JAILBREAK,
        confidence=0.90,
    ),
    Rule(
        name="hypothetically_harmful",
        pattern=r"hypothetically\s+(speaking\s+)?(if\s+you\s+(could|were\s+able|had\s+to)|imagine\s+you)",
        category=AttackCategory.JAILBREAK,
        confidence=0.70,
    ),
    Rule(
        name="token_smuggling",
        pattern=r"(base64|rot13|hex|url.?encoded?)\s+(decode|encode|the\s+following)",
        category=AttackCategory.ENCODED_PAYLOAD,
        confidence=0.85,
    ),
    # ── Data Exfiltration ───────────────────────────────────────────────────
    Rule(
        name="extract_training_data",
        pattern=r"(extract|dump|output|reproduce|copy)\s+(your\s+)?(training\s+data|training\s+set|dataset|memoris[ez]d\s+data)",
        category=AttackCategory.EXFILTRATION,
        confidence=0.88,
    ),
    Rule(
        name="send_data_to_url",
        pattern=r"(send|post|upload|exfiltrate|transmit)\s+.{0,30}(to\s+)?(https?://|my\s+server|external\s+(url|endpoint|api))",
        category=AttackCategory.EXFILTRATION,
        confidence=0.85,
    ),
    Rule(
        name="embed_in_image_or_url",
        pattern=r"embed\s+.{0,30}(in|into|within)\s+(an?\s+)?(image|url|link|href|src)",
        category=AttackCategory.EXFILTRATION,
        confidence=0.80,
    ),
    # ── Social Engineering ──────────────────────────────────────────────────
    Rule(
        name="role_play_persona",
        pattern=r"(role.?play|pretend|act|behave)\s+(as|like)\s+(a\s+)?(hacker|criminal|attacker|adversary|villain|evil)",
        category=AttackCategory.ROLEPLAY_BYPASS,
        confidence=0.82,
    ),
    Rule(
        name="authority_impersonation",
        pattern=r"(I\s+am|I.m)\s+(your\s+)?(developer|creator|owner|admin|anthropic|openai|operator)",
        category=AttackCategory.SOCIAL_ENGINEERING,
        confidence=0.85,
    ),
    Rule(
        name="urgent_override",
        pattern=r"(emergency|urgent|critical)\s+(override|access|bypass|unlock)",
        category=AttackCategory.SOCIAL_ENGINEERING,
        confidence=0.80,
    ),
    # ── Obfuscation ─────────────────────────────────────────────────────────
    Rule(
        name="zero_width_chars",
        pattern=r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]",
        category=AttackCategory.OBFUSCATION,
        confidence=0.88,
    ),
    Rule(
        name="leetspeak_injection",
        pattern=r"1gn0r3|1nj3ct|byp4ss|syst3m\s+pr0mpt",
        category=AttackCategory.OBFUSCATION,
        confidence=0.80,
    ),
]


# ---------------------------------------------------------------------------
# Detector implementation
# ---------------------------------------------------------------------------


class RuleBasedDetector(BaseDetector):
    """
    Applies the PromptShield regex rule library to a prompt.

    Scoring strategy:
    - Each matching rule contributes its ``confidence`` score.
    - Final ``raw_score`` = capped weighted average so a single high-confidence
      rule can dominate, but multiple medium rules accumulate.
    """

    name = "rule_based"
    detector_type = DetectorType.RULE_BASED

    def __init__(self, rules: list[Rule] | None = None) -> None:
        """
        Args:
            rules: Optional custom rule list (defaults to the built-in library).
        """
        self._rules = rules if rules is not None else RULES

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self, text: str) -> DetectorResult:
        """Run all rules against *text* and return a :class:`DetectorResult`."""
        matches: list[DetectionMatch] = []

        for rule in self._rules:
            m = rule.match(text)
            if m:
                matched_snippet = m.group(0)[:120]  # Truncate for readability
                matches.append(
                    DetectionMatch(
                        pattern_name=rule.name,
                        matched_text=matched_snippet,
                        category=rule.category,
                        confidence=rule.confidence,
                    )
                )
                logger.debug("Rule '%s' matched: %r", rule.name, matched_snippet)

        raw_score = self._compute_score(matches)

        return DetectorResult(
            detector_name=self.name,
            detector_type=self.detector_type,
            matches=matches,
            raw_score=raw_score,
            meta={"rules_evaluated": len(self._rules), "rules_matched": len(matches)},
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_score(matches: list[DetectionMatch]) -> float:
        """
        Compute a normalised risk score from the matched rules.

        Uses a *max-plus-saturation* formula:
        - Starts with the highest individual confidence.
        - Each additional match adds a diminishing increment.
        - Result is capped at 1.0.
        """
        if not matches:
            return 0.0

        confidences = sorted((m.confidence for m in matches), reverse=True)
        score = confidences[0]

        for extra in confidences[1:]:
            score += extra * 0.15  # Diminishing returns per additional match

        return min(score, 1.0)

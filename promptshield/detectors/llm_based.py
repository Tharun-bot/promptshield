"""
LLM-Based Detector Interface
=============================

Defines the abstract interface for LLM-powered classification detectors.
Concrete implementations (e.g. OpenAI moderation, Anthropic classifier,
local ONNX model) are plugged in by subclassing :class:`LLMDetector`.

A no-op stub is provided so the scanner pipeline can always include
this slot without failing when no LLM backend is configured.
"""

from __future__ import annotations

import logging
from abc import abstractmethod

from promptshield.core.schemas import DetectorResult, DetectorType
from promptshield.detectors.base import BaseDetector

logger = logging.getLogger(__name__)


class LLMDetector(BaseDetector):
    """
    Abstract base for LLM-based prompt classifiers.

    Implementors should override :meth:`detect` and call an LLM API
    (or local model) to classify the prompt.

    Example concrete implementations to build later:
    - ``OpenAIModerationDetector`` — calls ``/moderations`` endpoint
    - ``AnthropicClassifierDetector`` — uses a fine-tuned Claude model
    - ``LocalONNXDetector`` — runs a local ONNX/DistilBERT model
    """

    detector_type = DetectorType.LLM_BASED

    @abstractmethod
    def detect(self, text: str) -> DetectorResult: ...


class StubLLMDetector(LLMDetector):
    """
    No-op LLM detector that always returns a zero score.

    Used as a placeholder when no LLM backend is configured.  Allows the
    scanner pipeline to remain structurally complete while keeping the
    LLM slot ready for a real implementation.
    """

    name = "llm_stub"

    def detect(self, text: str) -> DetectorResult:
        """Return a zero-score result — this detector is not active."""
        logger.debug("StubLLMDetector: returning zero score (no backend configured)")
        return DetectorResult(
            detector_name=self.name,
            detector_type=self.detector_type,
            matches=[],
            raw_score=0.0,
            meta={"status": "stub — configure a real LLM backend to activate"},
        )

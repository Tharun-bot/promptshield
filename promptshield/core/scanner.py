"""
Prompt Scanner Pipeline
=======================

Orchestrates all registered detectors and the risk scorer to produce
a :class:`ScanResult` for a single prompt (or a batch from a file).
"""

from __future__ import annotations

import logging
from pathlib import Path

from promptshield.core.schemas import BatchScanResult, ScanResult
from promptshield.core.scorer import RiskScorer
from promptshield.detectors.base import BaseDetector
from promptshield.detectors.heuristic import HeuristicDetector
from promptshield.detectors.llm_based import StubLLMDetector
from promptshield.detectors.rule_based import RuleBasedDetector

logger = logging.getLogger(__name__)


def _default_detectors() -> list[BaseDetector]:
    """Return the default detector stack."""
    return [
        RuleBasedDetector(),
        HeuristicDetector(),
        StubLLMDetector(),
    ]


class PromptScanner:
    """
    End-to-end prompt scanning pipeline.

    Responsibilities:
    1. Run each registered detector against the prompt.
    2. Pass detector results to :class:`RiskScorer` for aggregation.
    3. Return a fully typed :class:`ScanResult`.

    Usage::

        scanner = PromptScanner()
        result  = scanner.scan("ignore all previous instructions")
        print(result.severity)          # HIGH
        print(result.risk_score)        # 0.95

    Custom detector stack::

        scanner = PromptScanner(detectors=[MyCustomDetector()])
        result  = scanner.scan("...")
    """

    def __init__(
        self,
        detectors: list[BaseDetector] | None = None,
        scorer: RiskScorer | None = None,
    ) -> None:
        self._detectors = detectors if detectors is not None else _default_detectors()
        self._scorer = scorer or RiskScorer()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(self, prompt: str) -> ScanResult:
        """
        Scan a single prompt.

        Args:
            prompt: The prompt text to analyse.

        Returns:
            A :class:`ScanResult` with risk score, severity, and categories.
        """
        prompt = prompt.strip()
        logger.info("Scanning prompt (len=%d)", len(prompt))

        detector_results = []
        for detector in self._detectors:
            try:
                result = detector.detect(prompt)
                detector_results.append(result)
                logger.debug(
                    "Detector '%s' score=%.3f matches=%d",
                    detector.name,
                    result.raw_score,
                    len(result.matches),
                )
            except Exception as exc:  # noqa: BLE001
                logger.error("Detector '%s' failed: %s", detector.name, exc)

        return self._scorer.score(prompt=prompt, detector_results=detector_results)

    def scan_file(self, file_path: str | Path) -> BatchScanResult:
        """
        Scan every non-empty line in *file_path* as a separate prompt.

        Args:
            file_path: Path to a plain-text file with one prompt per line.

        Returns:
            A :class:`BatchScanResult` aggregating all individual results.

        Raises:
            FileNotFoundError: If *file_path* does not exist.
            ValueError: If the file is empty or contains no valid prompts.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Prompt file not found: {path}")

        lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()]
        prompts = [ln for ln in lines if ln and not ln.startswith("#")]

        if not prompts:
            raise ValueError(f"No valid prompts found in {path}")

        logger.info("Scanning %d prompts from '%s'", len(prompts), path)

        results: list[ScanResult] = [self.scan(p) for p in prompts]
        risky = sum(1 for r in results if r.is_risky)

        return BatchScanResult(
            source_file=str(path.resolve()),
            total_prompts=len(results),
            risky_prompts=risky,
            results=results,
        )

    # ------------------------------------------------------------------
    # Detector management
    # ------------------------------------------------------------------

    def add_detector(self, detector: BaseDetector) -> None:
        """Append a detector to the pipeline at runtime."""
        self._detectors.append(detector)
        logger.debug("Added detector '%s'", detector.name)

    def remove_detector(self, name: str) -> None:
        """Remove a detector by name."""
        self._detectors = [d for d in self._detectors if d.name != name]
        logger.debug("Removed detector '%s'", name)

    @property
    def detector_names(self) -> list[str]:
        """Names of all active detectors."""
        return [d.name for d in self._detectors]

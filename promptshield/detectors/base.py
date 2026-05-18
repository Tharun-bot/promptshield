"""
Detector Base Class
===================

All detectors must subclass :class:`BaseDetector` and implement
:meth:`detect`.  This enforces a uniform interface so the scanner can
treat every detector polymorphically.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from promptshield.core.schemas import DetectorResult, DetectorType


class BaseDetector(ABC):
    """
    Abstract base for all PromptShield detectors.

    Subclasses declare their ``name`` and ``detector_type`` as class-level
    attributes and implement :meth:`detect`.
    """

    #: Human-readable detector name — must be unique across all detectors.
    name: str
    #: Which detection paradigm this detector uses.
    detector_type: DetectorType

    @abstractmethod
    def detect(self, text: str) -> DetectorResult:
        """
        Analyse *text* and return a :class:`DetectorResult`.

        Args:
            text: The prompt (or output) to analyse.

        Returns:
            A :class:`DetectorResult` with matches and a raw score.
        """
        ...

    def __repr__(self) -> str:  # pragma: no cover
        return f"{self.__class__.__name__}(name={self.name!r})"

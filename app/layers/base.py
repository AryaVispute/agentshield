"""The interface that every detection layer shares."""

import logging
import time
from abc import ABC, abstractmethod

from app.models import LayerResult, ScanContext, ScanOutcome, Verdict

logger = logging.getLogger(__name__)


class Layer(ABC):
    name: str

    @abstractmethod
    def scan(self, text: str, context: ScanContext) -> ScanOutcome:
        """Judge one piece of text. Each layer writes this."""

    def run(self, text: str, context: ScanContext) -> LayerResult:
        """Call scan(), measure the time, and fail closed."""
        start = time.perf_counter()
        try:
            # Validate again, so a wrong return value also counts as a crash.
            outcome = ScanOutcome.model_validate(self.scan(text, context).model_dump())
        except Exception as error:
            # Log the error type only. The message could contain user data.
            logger.error("Layer %s crashed: %s", self.name, type(error).__name__)
            outcome = ScanOutcome(
                verdict=Verdict.BLOCK,
                risk_score=1.0,
                reason=f"Layer '{self.name}' crashed, so the input is blocked.",
            )
        latency_ms = (time.perf_counter() - start) * 1000
        return LayerResult(**outcome.model_dump(), latency_ms=latency_ms)

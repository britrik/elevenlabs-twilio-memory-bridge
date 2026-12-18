"""Offline structured PII detection and the caller-memory write policy."""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import TypedDict

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpArtifacts, NlpEngine
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    EmailRecognizer,
    IbanRecognizer,
    IpRecognizer,
    NhsRecognizer,
    PhoneRecognizer,
    UsBankRecognizer,
    UsLicenseRecognizer,
    UsPassportRecognizer,
    UsSsnRecognizer,
)
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig, RecognizerResult

logger = logging.getLogger(__name__)

_REJECT = frozenset({
    "CREDIT_CARD", "IBAN_CODE", "UK_NHS", "US_BANK_NUMBER",
    "US_DRIVER_LICENSE", "US_PASSPORT", "US_SSN",
})
_MARKER = "[REDACTED]"


class Finding(TypedDict):
    entity_type: str
    start: int
    end: int
    score: float


@dataclass(frozen=True)
class GateResult:
    text: str
    verdict: str | None


class PiiRejectedError(ValueError):
    def __init__(self, entity_types: list[str]) -> None:
        self.entity_types = entity_types
        super().__init__(", ".join(entity_types))


class PiiScanError(RuntimeError):
    """The write cannot be safely processed."""


class _PatternNlpEngine(NlpEngine):
    def load(self) -> None:
        pass

    def is_loaded(self) -> bool:
        return True

    def get_supported_languages(self) -> list[str]:
        return ["en"]

    def get_supported_entities(self) -> list[str]:
        return []

    def process_text(self, text: str, language: str) -> NlpArtifacts:
        return NlpArtifacts([], [], [], [], self, language)

    def process_batch(
        self, texts: Iterable[str], language: str, batch_size: int = 1,
        n_process: int = 1, **kwargs,
    ) -> Iterator[tuple[str, NlpArtifacts]]:
        for text in texts:
            yield text, self.process_text(text, language)

    def is_stopword(self, word: str, language: str) -> bool:
        return False

    def is_punct(self, word: str, language: str) -> bool:
        return False


class _OfflineEmailRecognizer(EmailRecognizer):
    def validate_result(self, pattern_text: str) -> None:
        # Use Presidio's email pattern without tldextract's remote suffix list.
        return None


class _DriverLicenseRecognizer(UsLicenseRecognizer):
    def invalidate_result(self, pattern_text: str) -> bool:
        return len(pattern_text) < 5


def _labeled(patterns: list[Pattern], label: str) -> list[Pattern]:
    prefix = rf"(?<=\b(?:{label})(?:[ \t]+(?:number|no\.?))?(?:[ \t]+is)?[ \t:#=]*)"
    return [Pattern(p.name, prefix + p.regex, p.score) for p in patterns]


@lru_cache(maxsize=1)
def _analyzer() -> AnalyzerEngine:
    registry = RecognizerRegistry()
    for recognizer in (
        CreditCardRecognizer(),
        IbanRecognizer(regex_flags=re.ASCII | re.IGNORECASE),
        IpRecognizer(),
        PhoneRecognizer(),
        _OfflineEmailRecognizer(),
        UsSsnRecognizer(patterns=UsSsnRecognizer.PATTERNS[-1:]),
        # Treat explicitly labeled SSNs as sensitive even if they are mistyped.
        PatternRecognizer(
            supported_entity="US_SSN",
            patterns=_labeled(UsSsnRecognizer.PATTERNS, r"ssn|social[ \t]+security"),
        ),
        UsPassportRecognizer(patterns=_labeled(UsPassportRecognizer.PATTERNS, "passport")),
        UsBankRecognizer(patterns=_labeled(
            UsBankRecognizer.PATTERNS,
            r"(?:bank|checking|savings)[ \t]+(?:account|acct)|bank|account|acct|routing",
        )),
        _DriverLicenseRecognizer(patterns=_labeled(
            UsLicenseRecognizer.PATTERNS, r"(?:driver['’]?s?|driving)[ \t]+licen[cs]e",
        )),
        NhsRecognizer(patterns=_labeled(
            NhsRecognizer.PATTERNS, r"nhs|national[ \t]+health[ \t]+service",
        )),
    ):
        registry.add_recognizer(recognizer)
    return AnalyzerEngine(registry=registry, nlp_engine=_PatternNlpEngine())


def scan(text: str) -> list[Finding]:
    """Find structured PII without returning matched text."""
    if not text.strip():
        return []
    results = _analyzer().analyze(text=text, language="en", score_threshold=0.0)
    return [
        Finding(entity_type=r.entity_type, start=r.start, end=r.end, score=r.score)
        for r in sorted(results, key=lambda r: (r.start, r.end, r.entity_type))
    ]


def _redact_findings(text: str, findings: list[Finding]) -> str:
    if not findings:
        return text
    return AnonymizerEngine().anonymize(
        text=text,
        analyzer_results=[RecognizerResult(**result) for result in findings],
        operators={"DEFAULT": OperatorConfig("replace", {"new_value": _MARKER})},
    ).text


def redact(text: str) -> str:
    """Replace detected PII of any category with a single marker per span."""
    return _redact_findings(text, scan(text))


def gate_text(text: str, mode: str | None = None) -> GateResult:
    """Scan at write time and return the stored text and a category-only verdict."""
    if mode is None:
        mode = os.getenv("PII_GATE_MODE", "enforce").strip().lower()
    if mode == "off":
        return GateResult(text, None)
    if mode not in {"enforce", "log", ""}:
        logger.warning("Invalid PII_GATE_MODE; using enforce")
    try:
        findings = scan(text)
        categories = {finding["entity_type"] for finding in findings}
        if mode == "log":
            if categories:
                logger.warning("PII gate observed categories: %s", ", ".join(sorted(categories)))
        else:
            blocked = categories & _REJECT
            if blocked:
                raise PiiRejectedError(sorted(blocked))
            text = _redact_findings(text, findings)
    except PiiRejectedError:
        raise
    except Exception:
        logger.error("PII gate could not process the write")
        if mode == "log":
            return GateResult(text, None)
        raise PiiScanError("PII gate is unavailable") from None
    verdict_mode = "log" if mode == "log" else "enforce"
    verdict_categories = ",".join(sorted(categories)) or "clean"
    return GateResult(text, f"{verdict_mode}:{verdict_categories}")

"""Output guard engine: detectors find personal data, a policy decides what to do with it.

The engine knows no entity. What to look for comes from packs (`llm_firewall.packs`) and from
each company's configuration (`llm_firewall.config`).
"""

import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Protocol

from llm_firewall.core.models import EntityName, Finding, OutputVerdict, PiiAction
from llm_firewall.core.redaction import mask_text

Validator = Callable[[str], bool]
Normalizer = Callable[[str], str]

_SEVERITY = {PiiAction.ALLOW: 0, PiiAction.MASK: 1, PiiAction.BLOCK: 2}


class Detector(Protocol):
    """Anything that finds one kind of entity in a text. Implement it for checks that a regex
    cannot express, such as a named-entity model."""

    @property
    def entity(self) -> EntityName: ...

    def detect(self, text: str) -> Iterable[Finding]: ...


def compact(value: str) -> str:
    """Drop the separators people write inside identifiers: '12.345.678-z' -> '12345678Z'."""
    return re.sub(r"[\s.()+-]", "", value).upper()


@dataclass(frozen=True, slots=True)
class PatternDetector:
    """A regex proposes candidates, an optional validator (usually a checksum) confirms them.

    With `trim_to_valid`, a candidate that fails validation is shortened at its separators until
    it passes. Useful for long free-form patterns such as IBANs, which can swallow the words that
    follow them.
    """

    entity: EntityName
    pattern: re.Pattern[str]
    validator: Validator | None = None
    normalize: Normalizer = compact
    trim_to_valid: bool = False

    def detect(self, text: str) -> Iterator[Finding]:
        # Not `finditer`: it resumes after the whole match. A candidate that was trimmed to its
        # valid part, or rejected, may have swallowed the start of the next value, e.g. an
        # IBAN running into the IBAN on the next line. So the search resumes right after what
        # was kept, or one character after a rejected start.
        position = 0
        while (match := self.pattern.search(text, position)) is not None:
            end = self._valid_end(match.group())
            if end is None:
                position = match.start() + 1
                continue
            checked = self.validator is not None
            yield Finding(self.entity, match.start(), match.start() + end, checked)
            position = match.start() + end

    def _valid_end(self, candidate: str) -> int | None:
        """Length of the valid part of `candidate`, or None if there is none."""
        if self.validator is None or self.validator(self.normalize(candidate)):
            return len(candidate)
        if not self.trim_to_valid:
            return None
        # Any whitespace, not just spaces: "\s" in the patterns also matches line breaks, and an
        # IBAN at the end of a line used to swallow the next line and fail its checksum.
        cuts = [i for i, char in enumerate(candidate) if char.isspace() or char == "-"]
        for cut in reversed(cuts):
            prefix = candidate[:cut].rstrip().rstrip("-").rstrip()
            if prefix and self.validator(self.normalize(prefix)):
                return len(prefix)
        return None


class PiiGuard:
    """Runs every detector and applies the policy. Entities missing from the policy get
    `default_action`."""

    def __init__(
        self,
        detectors: Iterable[Detector],
        policy: Mapping[EntityName, PiiAction] | None = None,
        default_action: PiiAction = PiiAction.MASK,
    ) -> None:
        self._detectors = tuple(detectors)
        self._policy = dict(policy or {})
        self._default_action = default_action

    @property
    def entities(self) -> frozenset[EntityName]:
        return frozenset(detector.entity for detector in self._detectors)

    async def inspect(self, text: str) -> OutputVerdict:
        hits = [
            finding
            for detector in self._detectors
            for finding in detector.detect(text)
            if self._action(finding.entity) is not PiiAction.ALLOW
        ]
        findings = self._merge_overlaps(hits)

        if any(self._action(f.entity) is PiiAction.BLOCK for f in findings):
            return OutputVerdict(text=None, findings=tuple(findings))

        return OutputVerdict(text=mask_text(text, findings), findings=tuple(findings))

    def _action(self, entity: EntityName) -> PiiAction:
        return self._policy.get(entity, self._default_action)

    def _merge_overlaps(self, hits: Iterable[Finding]) -> list[Finding]:
        """Join overlapping hits into their union, so no character of either one survives.

        The label comes from the strictest action, then from checksum-backed evidence, then from
        the longest hit: a valid US SSN beats a pattern that merely looks like a phone number.
        """
        merged: list[Finding] = []
        for hit in sorted(hits, key=lambda f: (f.start, -f.end)):
            if merged and hit.start < merged[-1].end:
                previous = merged[-1]
                winner = max(
                    (previous, hit),
                    key=lambda f: (_SEVERITY[self._action(f.entity)], f.checked, f.end - f.start),
                )
                merged[-1] = Finding(
                    winner.entity, previous.start, max(previous.end, hit.end), winner.checked
                )
            else:
                merged.append(hit)
        return merged

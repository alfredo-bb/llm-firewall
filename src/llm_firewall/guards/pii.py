"""Output guard: find and mask Spanish and energy-sector PII."""

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from stdnum.es import cif, dni, nie

from llm_firewall.core.models import Entity, Finding, OutputVerdict, PiiAction

_SEVERITY = {PiiAction.ALLOW: 0, PiiAction.MASK: 1, PiiAction.BLOCK: 2}


@dataclass(frozen=True, slots=True)
class PatternDetector:
    """A regex proposes candidates, an optional checksum confirms them."""

    entity: Entity
    pattern: re.Pattern[str]
    is_valid: Callable[[str], bool] | None = None

    def detect(self, text: str) -> Iterable[Finding]:
        for match in self.pattern.finditer(text):
            if self.is_valid is not None:
                compact = re.sub(r"[\s.-]", "", match.group()).upper()
                if not self.is_valid(compact):
                    continue
            yield Finding(self.entity, match.start(), match.end())


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.ASCII)


# Letters with accents count as word characters in Spanish, hence \u00C0-\u024F.
_START = r"(?<![A-Z0-9\u00C0-\u024F])"
_END = r"(?![A-Z0-9\u00C0-\u024F])"

DEFAULT_DETECTORS: tuple[PatternDetector, ...] = (
    PatternDetector(
        Entity.DNI,
        _compile(_START + r"(?:\d{8}|\d{2}\.\d{3}\.\d{3})[\s-]?[A-Z]" + _END),
        dni.is_valid,
    ),
    PatternDetector(
        Entity.NIE,
        _compile(_START + r"[XYZ][\s-]?\d{7}[\s-]?[A-Z]" + _END),
        nie.is_valid,
    ),
    PatternDetector(
        Entity.CIF,
        _compile(_START + r"[A-HJNP-SUVW][\s-]?\d{7}[\s-]?[0-9A-J]" + _END),
        cif.is_valid,
    ),
    # IBAN and CUPS skip the checksum on purpose: their shapes are so specific that a false positive
    # is very unlikely, while an LLM that garbles one digit would otherwise leak all the others.
    PatternDetector(Entity.IBAN, _compile(_START + r"ES(?:[\s-]?\d){22}" + _END)),
    PatternDetector(
        Entity.CUPS,
        _compile(_START + r"ES[\s-]?(?:\d[\s-]?){16}[A-Z]{2}(?:\d[A-Z])?"),
    ),
    # Mobile and geographic numbers. 80x/90x are public service lines, not personal data.
    PatternDetector(
        Entity.PHONE,
        _compile(
            r"(?<![A-Z0-9+])(?:(?:\+|00)34[\s.-]?)?(?:[67]\d|[89][1-8])(?:[\s.-]?\d){7}" + _END
        ),
    ),
    PatternDetector(
        Entity.EMAIL,
        _compile(
            r"(?<![A-Z0-9._%+-])[A-Z0-9._%+-]{1,64}@[A-Z0-9-]{1,63}(?:\.[A-Z0-9-]{1,63}){1,4}"
        ),
    ),
)


class PiiGuard:
    """Applies a per-entity policy. Entities missing from the policy are masked."""

    def __init__(
        self,
        policy: Mapping[Entity, PiiAction] | None = None,
        detectors: Iterable[PatternDetector] = DEFAULT_DETECTORS,
    ) -> None:
        self._policy = dict(policy or {})
        self._detectors = tuple(detectors)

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

        # Right to left: replacing changes the length of the text, so going the other way
        # would shift the offsets of every finding still to be replaced.
        for finding in reversed(findings):
            text = f"{text[: finding.start]}[{finding.entity}]{text[finding.end :]}"
        return OutputVerdict(text=text, findings=tuple(findings))

    def _action(self, entity: Entity) -> PiiAction:
        return self._policy.get(entity, PiiAction.MASK)

    def _merge_overlaps(self, hits: Iterable[Finding]) -> list[Finding]:
        """Join overlapping hits into their union, so no character of either one survives."""
        merged: list[Finding] = []
        for hit in sorted(hits, key=lambda f: (f.start, -f.end)):
            if merged and hit.start < merged[-1].end:
                previous = merged[-1]
                winner = max(
                    (previous, hit),
                    key=lambda f: (_SEVERITY[self._action(f.entity)], f.end - f.start),
                )
                merged[-1] = Finding(winner.entity, previous.start, max(previous.end, hit.end))
            else:
                merged.append(hit)
        return merged

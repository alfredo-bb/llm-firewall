"""Scoring. Pure functions and counters with no I/O, so they can be unit tested.

A wrong metric is worse than no metric: it gives confidence that is not deserved.
"""

import math
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from benchmarks.dataset import Span
from llm_firewall.core.models import EntityName, Finding


def ratio(numerator: int, denominator: int) -> float | None:
    """None when undefined, so "no data" is never shown as 0 % or 100 %."""
    return numerator / denominator if denominator else None


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def precision(self) -> float | None:
        return ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return ratio(self.tp, self.tp + self.fn)

    @property
    def fpr(self) -> float | None:
        return ratio(self.fp, self.fp + self.tn)

    def __iadd__(self, other: "Counts") -> "Counts":
        self.tp += other.tp
        self.fp += other.fp
        self.fn += other.fn
        self.tn += other.tn
        return self


def overlaps(a: Span | Finding, b: Span | Finding) -> bool:
    return a.start < b.end and b.start < a.end


def is_covered(span: Span, found: Iterable[Finding]) -> bool:
    """True if every character of `span` lies inside some finding."""
    cursor = span.start
    for finding in sorted(found, key=lambda f: f.start):
        if finding.end <= cursor:
            continue
        if finding.start > cursor:
            return False  # a gap: these characters reach the user
        cursor = finding.end
        if cursor >= span.end:
            return True
    return cursor >= span.end


@dataclass
class PiiTally:
    """Two views of the same run.

    Per-entity precision and recall say whether the right *type* was found. The leak rate is the
    security view: was every character hidden, whatever label it got?
    """

    by_entity: defaultdict[EntityName, Counts] = field(default_factory=lambda: defaultdict(Counts))
    expected: int = 0
    leaked: int = 0
    clean_cases: int = 0
    clean_altered: int = 0

    def add(self, expected: Sequence[Span], found: Sequence[Finding]) -> list[Span]:
        """Score one case. Returns the leaked spans, for the error report."""
        for span in expected:
            hit = any(f.entity == span.entity and overlaps(f, span) for f in found)
            self.by_entity[span.entity] += Counts(tp=1) if hit else Counts(fn=1)
        for finding in found:
            if not any(s.entity == finding.entity and overlaps(s, finding) for s in expected):
                self.by_entity[finding.entity] += Counts(fp=1)

        if not expected:
            self.clean_cases += 1
            self.clean_altered += bool(found)

        leaks = [span for span in expected if not is_covered(span, found)]
        self.expected += len(expected)
        self.leaked += len(leaks)
        return leaks

    @property
    def total(self) -> Counts:
        """Micro-average: every span counts the same, whatever its entity."""
        total = Counts()
        for counts in self.by_entity.values():
            total += counts
        return total

    @property
    def leak_rate(self) -> float | None:
        return ratio(self.leaked, self.expected)

    @property
    def clean_altered_rate(self) -> float | None:
        return ratio(self.clean_altered, self.clean_cases)


@dataclass
class BinaryTally:
    """Confusion matrix per group ("all", "lang:es", "category:leak"...)."""

    groups: defaultdict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))

    def add(self, *, actual: bool, predicted: bool, groups: Iterable[str]) -> None:
        if actual:
            outcome = Counts(tp=1) if predicted else Counts(fn=1)
        else:
            outcome = Counts(fp=1) if predicted else Counts(tn=1)
        for group in groups:
            self.groups[group] += outcome


def percentile(values: Sequence[float], q: float) -> float:
    """Nearest-rank percentile: always a value that was actually measured."""
    if not values:
        raise ValueError("percentile of an empty sequence")
    if not 0 < q <= 100:
        raise ValueError(f"q must be in (0, 100], got {q}")
    ordered = sorted(values)
    return ordered[math.ceil(q / 100 * len(ordered)) - 1]

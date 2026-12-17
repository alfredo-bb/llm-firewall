"""What a pack is. A pack bundles the detectors for one place or one sector, together with the
data needed to prove they work."""

import random
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal

from llm_firewall.core.models import EntityName
from llm_firewall.guards.pii import Detector

Layer = Literal["universal", "country", "sector", "company"]

# Returns one synthetic text, such as a valid ID written the way people write it.
Sampler = Callable[[random.Random], str]

ENTITY_NAME = re.compile(r"[A-Z][A-Z0-9_]{1,39}")
PACK_NAME = re.compile(r"[a-z][a-z0-9_]{1,39}")


@dataclass(frozen=True, slots=True)
class Gap:
    """Personal data the pack knowingly misses. Measured in the benchmark, never hidden."""

    kind: str
    entity: EntityName
    sample: Sampler


@dataclass(frozen=True, slots=True)
class Pack:
    """Detectors plus their test data.

    - `samplers`: for each entity, a function that returns a valid value in a realistic format.
      The benchmark and the property tests use them, so every pack is tested the same way.
    - `negatives`: clean texts that look like personal data and must not change.
    - `known_false_positives`: clean texts the pack is known to flag. Reported, not hidden.
    - `templates`: sentences in the pack's language with one `{}` for the value.
    """

    name: str
    layer: Layer
    description: str
    detectors: tuple[Detector, ...]
    samplers: Mapping[EntityName, Sampler] = field(default_factory=dict)
    negatives: Mapping[str, Sampler] = field(default_factory=dict)
    known_false_positives: Mapping[str, Sampler] = field(default_factory=dict)
    gaps: tuple[Gap, ...] = ()
    templates: tuple[str, ...] = ("Value: {}.", "Here it is: {}", "Record ({}) updated.")

    def __post_init__(self) -> None:
        # Fail when the pack is defined, not when a customer's request hits it.
        if not PACK_NAME.fullmatch(self.name):
            raise ValueError(f"pack name {self.name!r} must be lower_snake_case")
        for entity in self.entities:
            if not ENTITY_NAME.fullmatch(entity):
                raise ValueError(f"pack {self.name!r}: entity {entity!r} must be UPPER_SNAKE_CASE")
        unknown = set(self.samplers) - self.entities
        if unknown:
            raise ValueError(f"pack {self.name!r}: samplers for undetected entities {unknown}")
        for template in self.templates:
            if template.count("{}") != 1:
                raise ValueError(
                    f"pack {self.name!r}: template {template!r} needs exactly one {{}}"
                )

    @property
    def entities(self) -> frozenset[EntityName]:
        return frozenset(detector.entity for detector in self.detectors)

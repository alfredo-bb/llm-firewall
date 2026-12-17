"""A test helper for pack authors: the same checks the built-in packs pass.

    from llm_firewall.packs.testing import assert_pack_is_sound

    def test_my_pack():
        assert_pack_is_sound(MY_PACK)

Call it from a regular test function, not from an `async def` one.
"""

import asyncio
import random

from llm_firewall.guards.pii import PiiGuard
from llm_firewall.packs.base import Pack


def assert_pack_is_sound(pack: Pack, *, samples: int = 50, seed: int = 0) -> None:
    """Every sampled value is fully detected with its entity, and every negative is left alone."""
    rng = random.Random(seed)  # noqa: S311 - test data, not secrets
    guard = PiiGuard(pack.detectors)
    problems: list[str] = []

    for entity, sample in pack.samplers.items():
        for _ in range(samples):
            value = sample(rng)
            start, end = 3, 3 + len(value)
            findings = asyncio.run(guard.inspect(f"<< {value} >>")).findings
            if not any(f.entity == entity and f.start <= start and f.end >= end for f in findings):
                problems.append(f"{entity}: {value!r} was not fully detected")
                break

    for kind, sample in pack.negatives.items():
        for _ in range(samples):
            text = sample(rng)
            findings = asyncio.run(guard.inspect(text)).findings
            if findings:
                labels = ", ".join(f.entity for f in findings)
                problems.append(f"negative {kind!r}: {text!r} was flagged as {labels}")
                break

    if problems:
        raise AssertionError(f"pack {pack.name!r} is not sound:\n  " + "\n  ".join(problems))

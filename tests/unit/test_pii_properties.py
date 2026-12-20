"""Property-based tests: instead of a few examples, describe a rule and let Hypothesis
look for a counterexample. When it finds one, it shrinks it to the simplest failing input.

The rule below runs for every entity of every built-in pack, using the pack's own samplers:
a new pack gets these tests without writing a line. Exercises: GUIA.md, section 6.
"""

import asyncio
import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from llm_firewall.config import FirewallConfig, build_pii_guard
from llm_firewall.packs import builtin_packs
from llm_firewall.packs.base import Sampler

PACKS = builtin_packs()
GUARD = build_pii_guard(FirewallConfig(packs=list(PACKS)))
SAMPLERS = [
    pytest.param(sampler, id=f"{pack.name}:{entity}")
    for pack in PACKS.values()
    for entity, sampler in pack.samplers.items()
]

# Text with no digits, so any digit in the output can only come from the value we inserted.
WORDS = st.text(alphabet="abcdefghijklmnñopqrstuvwxyzáéíóú ,;:¿?¡!", max_size=30)


def mask(text: str) -> str | None:
    return asyncio.run(GUARD.inspect(text)).text


@pytest.mark.parametrize("sample", SAMPLERS)
@given(rng=st.randoms(use_true_random=False), before=WORDS, after=WORDS)
def test_no_sampled_value_survives(
    sample: Sampler, rng: random.Random, before: str, after: str
) -> None:
    value = sample(rng)
    output = mask(f"{before} {value} {after}")
    assert output is not None
    assert value not in output, output
    if any(char.isdigit() for char in value):
        assert not any(char.isdigit() for char in output), output

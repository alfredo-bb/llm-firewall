"""Property-based tests: instead of a few examples, describe a rule and let Hypothesis
look for a counterexample. When it finds one, it shrinks it to the simplest failing input.

The exercises for this file are in GUIA.md, section 6.
"""

import asyncio

from hypothesis import given
from hypothesis import strategies as st
from stdnum.es import dni

from llm_firewall.guards.pii import PiiGuard

# Text with no digits, so any digit in the output can only come from the value we inserted.
WORDS = st.text(alphabet="abcdefghijklmnñopqrstuvwxyzáéíóú ,.;:¿?¡!", max_size=30)


def mask(text: str) -> str | None:
    return asyncio.run(PiiGuard().inspect(text)).text


@st.composite
def dnis(draw: st.DrawFn) -> str:
    """Any valid DNI, written in any of the ways people and LLMs write it."""
    number = f"{draw(st.integers(0, 99_999_999)):08d}"
    letter = dni.calc_check_digit(number)
    if draw(st.booleans()):
        letter = letter.lower()
    separator = draw(st.sampled_from(["", " ", "-"]))
    body = draw(st.sampled_from([number, f"{number[:2]}.{number[2:5]}.{number[5:]}"]))
    return f"{body}{separator}{letter}"


@given(value=dnis(), before=WORDS, after=WORDS)
def test_no_digit_of_a_valid_dni_survives(value: str, before: str, after: str) -> None:
    output = mask(f"{before} {value} {after}")
    assert output is not None
    assert not any(char.isdigit() for char in output), output

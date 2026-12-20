"""The streaming redactor: personal data split across chunks must never get out."""

import asyncio
import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from llm_firewall.config import FirewallConfig, build_pii_guard
from llm_firewall.core.models import PiiAction
from llm_firewall.core.streaming import StreamingRedactor
from llm_firewall.packs import builtin_packs

GUARD = build_pii_guard(FirewallConfig(packs=list(builtin_packs())))
REPLY = "Titular con DNI 12345678Z, CUPS ES1234123456789012JY y móvil 612 345 678."


async def run(
    chunks: list[str], holdback: int = 64, guard: object = GUARD
) -> tuple[list[str], StreamingRedactor]:
    redactor = StreamingRedactor(guard, holdback)  # type: ignore[arg-type]
    out = [await redactor.feed(c) for c in chunks]
    out.append(await redactor.flush())
    return out, redactor


async def test_a_dni_split_in_two_is_masked() -> None:
    out, redactor = await run(["Su DNI es 1234", "5678Z, gracias."])
    assert "".join(out) == "Su DNI es [ES_DNI], gracias."
    assert [f.entity for f in redactor.findings] == ["ES_DNI"]


async def test_character_by_character_matches_the_whole_reply() -> None:
    out, _ = await run(list(REPLY))
    assert "".join(out) == (await GUARD.inspect(REPLY)).text


async def test_text_is_released_once_it_is_older_than_the_window() -> None:
    redactor = StreamingRedactor(GUARD, holdback=64)
    words = "hola " * 10  # 50 characters
    assert await redactor.feed(words) == ""  # all of it could still be the start of something
    released = await redactor.feed(words)  # 100 received: up to 64 held back
    assert released == "hola " * 7  # cut at 36 falls inside a word, so it moves to its start


async def test_a_long_token_is_never_split_whatever_the_window() -> None:
    """Found by Hypothesis: a value longer than the window used to start leaving before it was
    complete, and so before it could be recognised. Words are now never split."""
    token = "eyJ" + "a" * 700 + ".eyJ" + "b" * 700 + "." + "c" * 100
    out, redactor = await run(list(f"Token: {token} fin"), holdback=64)
    assert "".join(out) == "Token: [SECRET] fin"
    assert [f.entity for f in redactor.findings] == ["SECRET"]


async def test_the_cut_never_splits_a_finding() -> None:
    redactor = StreamingRedactor(GUARD, holdback=64)
    # The window ends in the middle of the email: everything before it is released, the
    # email waits whole.
    released = await redactor.feed("a" * 60 + " ana@example.com " + "b" * 50)
    assert released == "a" * 60 + " "


async def test_a_blocked_entity_stops_the_stream_before_it_is_sent() -> None:
    strict = build_pii_guard(
        FirewallConfig(packs=["universal", "es"], policy={"IBAN": PiiAction.BLOCK})
    )
    out, redactor = await run(
        ["Hola, ", "su cuenta es ES91 2100 0418 4502 ", "0005 1332, adiós"], guard=strict
    )
    assert redactor.blocked
    assert "ES91" not in "".join(out)
    assert await redactor.feed("more") == ""  # stays closed


@settings(max_examples=300, deadline=None)
@given(
    rng=st.randoms(use_true_random=False),
    cuts=st.lists(st.integers(1, 40), min_size=1, max_size=40),
    holdback=st.sampled_from([64, 100, 512]),
    separator=st.sampled_from([" | ", "\n", ", ", " "]),
)
def test_no_value_survives_any_chunking(
    rng: random.Random, cuts: list[int], holdback: int, separator: str
) -> None:
    """Whatever the chunk sizes and separators, every sampled value of every pack stays hidden.

    This property found three bugs in the detectors themselves, not only in streaming: see
    the "found by the streaming stress test" cases in test_pii.py.
    """
    packs = list(builtin_packs().values())
    values = [rng.choice(list(p.samplers.values()))(rng) for p in packs for _ in range(2)]
    text = "Datos: " + separator.join(values) + ". Fin."

    chunks, position = [], 0
    for size in cuts * (len(text) // max(1, sum(cuts)) + 1):
        if position >= len(text):
            break
        chunks.append(text[position : position + size])
        position += size

    out, _ = asyncio.run(run(chunks, holdback))
    released = "".join(out)
    for value in values:
        assert value not in released, (text, released)
    assert not any(c.isdigit() for c in released), (text, released)


@pytest.mark.parametrize("holdback", [64, 512])
async def test_empty_and_clean_streams(holdback: int) -> None:
    assert "".join((await run([], holdback))[0]) == ""
    assert "".join((await run(["hola ", "mundo"], holdback))[0]) == "hola mundo"

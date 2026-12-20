"""The engine plus the built-in packs, through concrete examples.

Every pack is also tested generically: tests/unit/test_packs.py and test_pii_properties.py.
"""

import pytest

from llm_firewall.config import FirewallConfig, build_pii_guard
from llm_firewall.core.models import Finding, PiiAction
from llm_firewall.guards.pii import PiiGuard

ALL_PACKS = ["universal", "es", "es_energy", "us"]


def guard(policy: dict[str, PiiAction] | None = None, packs: list[str] = ALL_PACKS) -> PiiGuard:
    return build_pii_guard(FirewallConfig(packs=packs, policy=policy or {}))


async def mask(text: str) -> str | None:
    return (await guard().inspect(text)).text


@pytest.mark.parametrize(
    ("value", "token"),
    [
        # universal
        ("ana.perez@example.com", "[EMAIL]"),
        ("+44 20 7946 0958", "[PHONE]"),
        ("4111 1111 1111 1111", "[CREDIT_CARD]"),
        ("3782 822463 10005", "[CREDIT_CARD]"),
        ("DE89 3704 0044 0532 0130 00", "[IBAN]"),
        ("GB82WEST12345698765432", "[IBAN]"),
        ("10.0.4.17", "[IP_ADDRESS]"),
        ("sk-proj-" + "a1B2" * 10, "[SECRET]"),
        # es
        ("12345678Z", "[ES_DNI]"),
        ("12.345.678-Z", "[ES_DNI]"),
        ("X1234567L", "[ES_NIE]"),
        ("B-58378431", "[ES_CIF]"),
        ("ES91 2100 0418 4502 0005 1332", "[IBAN]"),
        ("ES0021000418450200051332", "[IBAN]"),  # wrong check digits, masked anyway
        ("612 34 56 78", "[PHONE]"),
        ("0034912345678", "[PHONE]"),
        # es_energy
        ("ES1234123456789012JY", "[ES_CUPS]"),
        ("ES1234123456789012AA", "[ES_CUPS]"),  # wrong control letters, masked anyway
        # us
        ("536-90-4399", "[US_SSN]"),
        ("12-3456789", "[US_EIN]"),
        ("(415) 555-0132", "[PHONE]"),
        ("+1 415-555-0132", "[PHONE]"),
    ],
)
async def test_masks(value: str, token: str) -> None:
    assert await mask(f"Dato: {value}, gracias.") == f"Dato: {token}, gracias."


@pytest.mark.parametrize(
    "text",
    [
        "12345678A",  # right shape, wrong control letter
        "Llama gratis al 900 123 456",
        "Contrato 202600123456",
        "Consumo: 1.234,56 kWh",
        "Factura F2026-000123 de 84,20 €",
        "La potencia es 3,45 kW desde 01/03/2026",
        "Call 1-800-555-0199 for support",  # toll-free
        "Ships to ZIP 82376-4895",
        "078-05-1120",  # a famous invalid SSN
        "Request 48261742-3696-4596-1866-373489155445",  # UUID with all-digit groups
        "Version 2.4.13",
    ],
)
async def test_leaves_business_data_alone(text: str) -> None:
    assert await mask(text) == text


@pytest.mark.parametrize("separator", [" ", "\n", "\r\n", "\t", " - "])
async def test_iban_at_the_end_of_a_line_is_found(separator: str) -> None:
    """Found by the streaming stress test: a line break after an IBAN hid it."""
    text = f"DE36000000000000000000{separator}ab"
    assert await mask(text) == f"[IBAN]{separator}ab"


async def test_a_trimmed_candidate_does_not_hide_the_next_value() -> None:
    """Found by the streaming stress test: the first IBAN's candidate ran into the second one,
    and the search resumed after the whole candidate, skipping the second IBAN."""
    text = "DE36000000000000000000\nNL54 AAAA 0000 0000 00\nfin"
    assert await mask(text) == "[IBAN]\n[IBAN]\nfin"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("5100 0000 0000 0008 01.000.000-Y", "[CREDIT_CARD] [ES_DNI]"),
        ("+442000000000 5100 0000 0000 0008", "[PHONE] [CREDIT_CARD]"),
    ],
)
async def test_a_value_followed_by_digits_is_still_found(text: str, expected: str) -> None:
    """Found by the streaming stress test, like the IBAN cases above."""
    assert await mask(text) == expected


async def test_iban_followed_by_words_is_trimmed() -> None:
    text = "Pay to DE89370400440532013000 when ready"
    assert await mask(text) == "Pay to [IBAN] when ready"


async def test_several_entities_keep_the_text_between_them() -> None:
    text = "DNI 12345678Z, móvil 612345678 y correo a@example.com."
    assert await mask(text) == "DNI [ES_DNI], móvil [PHONE] y correo [EMAIL]."


async def test_packs_only_detect_what_they_are_given() -> None:
    us_only = guard(packs=["us"])
    assert (await us_only.inspect("DNI 12345678Z")).text == "DNI 12345678Z"


async def test_block_policy_returns_no_text() -> None:
    verdict = await guard({"IBAN": PiiAction.BLOCK}).inspect("ES9121000418450200051332")
    assert verdict.text is None
    assert [f.entity for f in verdict.findings] == ["IBAN"]


async def test_allow_policy_leaves_text_unchanged() -> None:
    verdict = await guard({"ES_CIF": PiiAction.ALLOW}).inspect("CIF B58378431")
    assert verdict.text == "CIF B58378431"
    assert verdict.findings == ()


async def test_default_action_applies_to_unlisted_entities() -> None:
    strict = build_pii_guard(FirewallConfig(packs=["us"], default_action=PiiAction.BLOCK))
    assert (await strict.inspect("SSN 536-90-4399")).text is None


def test_overlapping_hits_are_joined() -> None:
    hits = [Finding("PHONE", 4, 13), Finding("IBAN", 0, 10)]
    assert guard()._merge_overlaps(hits) == [Finding("IBAN", 0, 13)]


def test_a_blocking_entity_wins_the_overlap() -> None:
    hits = [Finding("IBAN", 0, 20), Finding("PHONE", 4, 13)]
    merged = guard({"PHONE": PiiAction.BLOCK})._merge_overlaps(hits)
    assert merged == [Finding("PHONE", 0, 20)]


def test_checksum_evidence_wins_over_shape() -> None:
    hits = [Finding("PHONE", 0, 11), Finding("US_SSN", 0, 11, checked=True)]
    assert guard()._merge_overlaps(hits) == [Finding("US_SSN", 0, 11, checked=True)]


@pytest.mark.xfail(reason="known gap, see docs/architecture.md#known-gaps")
@pytest.mark.parametrize(
    "text",
    [
        "1 2 3 4 5 6 7 8 Z",
        "uno dos tres cuatro cinco seis siete ocho Z",
        "Titular: Ana Pérez García",
    ],
)
async def test_known_gaps(text: str) -> None:
    assert await mask(text) != text

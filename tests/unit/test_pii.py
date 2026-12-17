import pytest

from llm_firewall.core.models import Entity, Finding, PiiAction
from llm_firewall.guards.pii import PiiGuard


async def mask(text: str) -> str | None:
    return (await PiiGuard().inspect(text)).text


@pytest.mark.parametrize(
    ("value", "token"),
    [
        ("12345678Z", "[DNI]"),
        ("12345678-z", "[DNI]"),
        ("12.345.678-Z", "[DNI]"),
        ("X1234567L", "[NIE]"),
        ("B-58378431", "[CIF]"),
        ("ES9121000418450200051332", "[IBAN]"),
        ("ES91 2100 0418 4502 0005 1332", "[IBAN]"),
        ("ES0021000418450200051332", "[IBAN]"),  # wrong check digits, masked anyway
        ("ES1234123456789012JY", "[CUPS]"),
        ("ES 1234-123456789012-JY", "[CUPS]"),
        ("ES1234123456789012JY1P", "[CUPS]"),
        ("ES1234123456789012AA", "[CUPS]"),  # wrong control letters, masked anyway
        ("612345678", "[PHONE]"),
        ("+34 612 34 56 78", "[PHONE]"),
        ("0034912345678", "[PHONE]"),
        ("ana.perez@example.com", "[EMAIL]"),
    ],
)
async def test_masks(value: str, token: str) -> None:
    assert await mask(f"Dato: {value}, gracias.") == f"Dato: {token}, gracias."


@pytest.mark.parametrize(
    "text",
    [
        "12345678A",  # right shape, wrong control letter
        "Llama gratis al 900 123 456",  # public line
        "Contrato 202600123456",  # 12 digits, not a phone
        "Consumo: 1.234,56 kWh",
        "Factura F2026-000123 de 84,20 €",
        "La potencia es 3,45 kW desde 01/03/2026",
    ],
)
async def test_leaves_business_data_alone(text: str) -> None:
    assert await mask(text) == text


async def test_several_entities_keep_the_text_between_them() -> None:
    text = "DNI 12345678Z, móvil 612345678 y correo a@example.com."
    assert await mask(text) == "DNI [DNI], móvil [PHONE] y correo [EMAIL]."


async def test_block_policy_returns_no_text() -> None:
    verdict = await PiiGuard({Entity.IBAN: PiiAction.BLOCK}).inspect("ES9121000418450200051332")
    assert verdict.text is None
    assert [f.entity for f in verdict.findings] == [Entity.IBAN]


async def test_allow_policy_leaves_text_unchanged() -> None:
    verdict = await PiiGuard({Entity.CIF: PiiAction.ALLOW}).inspect("CIF B58378431")
    assert verdict.text == "CIF B58378431"
    assert verdict.findings == ()


def test_overlapping_hits_are_joined() -> None:
    hits = [Finding(Entity.PHONE, 4, 13), Finding(Entity.IBAN, 0, 10)]
    assert PiiGuard()._merge_overlaps(hits) == [Finding(Entity.IBAN, 0, 13)]


def test_a_blocking_entity_wins_the_overlap() -> None:
    guard = PiiGuard({Entity.PHONE: PiiAction.BLOCK})
    hits = [Finding(Entity.IBAN, 0, 20), Finding(Entity.PHONE, 4, 13)]
    assert guard._merge_overlaps(hits) == [Finding(Entity.PHONE, 0, 20)]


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

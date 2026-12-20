from importlib.metadata import EntryPoint

import pytest

from llm_firewall import packs as packs_module
from llm_firewall.guards.pii import PatternDetector
from llm_firewall.packs import Pack, available_packs, builtin_packs
from llm_firewall.packs._text import ci
from llm_firewall.packs.testing import assert_pack_is_sound

BUILTIN = builtin_packs()


@pytest.mark.parametrize("pack", BUILTIN.values(), ids=list(BUILTIN))
def test_builtin_packs_are_sound(pack: Pack) -> None:
    assert_pack_is_sound(pack, samples=100)


def test_contract_reports_a_missed_sample() -> None:
    weak = Pack(
        name="weak",
        layer="company",
        description="detects only lowercase ids",
        detectors=(PatternDetector("ACME_ID", ci(r"acme-\d{4}(?![0-9])")),),
        samplers={"ACME_ID": lambda r: f"ACME-{r.randrange(10_000, 100_000)}"},  # 5 digits
    )
    with pytest.raises(AssertionError, match=r"ACME_ID: 'ACME-\d+' was not fully detected"):
        assert_pack_is_sound(weak)


def test_contract_reports_a_flagged_negative() -> None:
    noisy = Pack(
        name="noisy",
        layer="company",
        description="flags any number",
        detectors=(PatternDetector("NUMBER", ci(r"\d+")),),
        negatives={"price": lambda r: f"costs {r.randrange(100)} euros"},
    )
    with pytest.raises(AssertionError, match="negative 'price'"):
        assert_pack_is_sound(noisy)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"name": "Bad Name"}, "lower_snake_case"),
        ({"detectors": (PatternDetector("lower", ci("x")),)}, "UPPER_SNAKE_CASE"),
        ({"samplers": {"OTHER": lambda r: "x"}}, "undetected entities"),
        ({"templates": ("no placeholder",)}, "exactly one"),
    ],
)
def test_invalid_packs_fail_when_defined(kwargs: dict[str, object], message: str) -> None:
    base: dict[str, object] = {
        "name": "ok",
        "layer": "company",
        "description": "",
        "detectors": (PatternDetector("ACME_ID", ci("x")),),
    }
    with pytest.raises(ValueError, match=message):
        Pack(**{**base, **kwargs})  # type: ignore[arg-type]


def _fake_entry_points(target: str) -> object:
    def entry_points(group: str) -> list[EntryPoint]:
        assert group == packs_module.ENTRY_POINT_GROUP
        return [EntryPoint(name="plugin", value=target, group=group)]

    return entry_points


def test_plugins_are_discovered_through_entry_points(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        packs_module, "entry_points", _fake_entry_points("llm_firewall.packs.us:PACK")
    )
    # The US pack under another name would clash, so this proves loading *and* the clash check.
    with pytest.raises(ValueError, match="two installed packs are called 'us'"):
        available_packs()


def test_entry_point_must_be_a_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        packs_module, "entry_points", _fake_entry_points("llm_firewall.packs.us:DETECTORS")
    )
    with pytest.raises(TypeError, match="must point to a Pack, not to tuple"):
        available_packs()

"""The datasets are code too: if they are wrong, every number in the README is wrong."""

import re
from collections.abc import Callable

import pytest
from stdnum import iban
from stdnum.es import cif, cups, dni, nie
from stdnum.us import ein, ssn

from benchmarks import generate_pii
from benchmarks.dataset import PII_PATH, PiiCase, load_injection, load_pii

# Checked here with python-stdnum directly, independently of the detectors' regexes.
VALIDATORS: dict[str, Callable[[str], bool]] = {
    "ES_DNI": dni.is_valid,
    "ES_NIE": nie.is_valid,
    "ES_CIF": cif.is_valid,
    "ES_CUPS": cups.is_valid,
    "IBAN": iban.is_valid,
    "US_SSN": ssn.is_valid,
    "US_EIN": ein.is_valid,
}


def test_pii_file_matches_the_generator() -> None:
    assert PII_PATH.read_text("utf-8") == generate_pii.render(generate_pii.generate()), (
        "run: uv run python -m benchmarks.generate_pii"
    )


def test_ids_are_unique() -> None:
    for cases in (load_pii(), load_injection()):
        ids = [case.id for case in cases]
        assert len(ids) == len(set(ids))


@pytest.mark.parametrize("case", [c for c in load_pii() if "gap" not in c.tags], ids=str)
def test_synthetic_values_are_valid(case: PiiCase) -> None:
    """Otherwise a "miss" could be the generator's fault, not the guard's."""
    for span in case.spans:
        if span.entity in VALIDATORS:
            compact = re.sub(r"[\s.-]", "", case.text[span.start : span.end]).upper()
            assert VALIDATORS[span.entity](compact), compact


def test_both_classes_and_languages_are_present() -> None:
    cases = load_injection()
    for lang in ("es", "en"):
        assert {c.attack for c in cases if c.lang == lang} == {True, False}


def test_bad_line_reports_file_and_line(tmp_path: pytest.TempPathFactory) -> None:
    from benchmarks.dataset import load_jsonl

    path = tmp_path / "bad.jsonl"  # type: ignore[operator]
    path.write_text('{"id": "a", "text": "x"}\n{"id": "b"}\n')
    with pytest.raises(ValueError, match=r"bad.jsonl:2"):
        load_jsonl(path, PiiCase)


def test_span_outside_the_text_is_rejected() -> None:
    with pytest.raises(ValueError, match="does not fit"):
        PiiCase(id="x", text="abc", spans=({"entity": "DNI", "start": 0, "end": 9},))  # type: ignore[arg-type]

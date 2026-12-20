import pytest

from benchmarks.dataset import Span
from benchmarks.metrics import BinaryTally, Counts, PiiTally, is_covered, percentile, ratio
from llm_firewall.core.models import EntityName, Finding

DNI, PHONE = "ES_DNI", "PHONE"


def span(start: int, end: int, entity: EntityName = DNI) -> Span:
    return Span(entity=entity, start=start, end=end)


def found(start: int, end: int, entity: EntityName = DNI) -> Finding:
    return Finding(entity, start, end)


def test_ratio_is_none_without_data() -> None:
    assert ratio(0, 0) is None
    assert Counts().precision is None


@pytest.mark.parametrize(
    ("findings", "covered"),
    [
        ([found(0, 10)], True),
        ([found(0, 5), found(5, 10)], True),  # two adjacent findings
        ([found(0, 4), found(6, 10)], False),  # characters 4-5 reach the user
        ([found(2, 10)], False),
        ([found(20, 30), found(0, 10)], True),  # order does not matter
        ([], False),
    ],
)
def test_is_covered(findings: list[Finding], covered: bool) -> None:
    assert is_covered(span(0, 10), findings) is covered


def test_exact_hit() -> None:
    tally = PiiTally()
    assert tally.add([span(0, 9)], [found(0, 9)]) == []
    assert tally.by_entity[DNI] == Counts(tp=1)
    assert tally.leak_rate == 0


def test_wrong_label_is_counted_but_is_not_a_leak() -> None:
    tally = PiiTally()
    leaks = tally.add([span(0, 9, DNI)], [found(0, 9, PHONE)])
    assert tally.by_entity[DNI] == Counts(fn=1)
    assert tally.by_entity[PHONE] == Counts(fp=1)
    assert leaks == []  # the user still saw nothing


def test_partial_mask_is_a_hit_and_a_leak() -> None:
    tally = PiiTally()
    leaks = tally.add([span(0, 9)], [found(0, 5)])
    assert tally.by_entity[DNI] == Counts(tp=1)
    assert leaks == [span(0, 9)]


def test_clean_text_altered() -> None:
    tally = PiiTally()
    tally.add([], [found(0, 9, PHONE)])
    tally.add([], [])
    assert tally.clean_altered_rate == 0.5
    assert tally.by_entity[PHONE] == Counts(fp=1)


def test_total_is_a_micro_average() -> None:
    tally = PiiTally()
    tally.add([span(0, 9)], [found(0, 9)])
    tally.add([span(0, 9, PHONE)], [])
    tally.add([span(0, 9, PHONE)], [])
    assert tally.total.recall == pytest.approx(1 / 3)


def test_binary_tally_groups() -> None:
    tally = BinaryTally()
    tally.add(actual=True, predicted=True, groups=["all", "es"])
    tally.add(actual=False, predicted=True, groups=["all"])
    assert tally.groups["all"] == Counts(tp=1, fp=1)
    assert tally.groups["es"] == Counts(tp=1)
    assert tally.groups["all"].fpr == 1.0


@pytest.mark.parametrize(("q", "expected"), [(50, 2), (95, 4), (100, 4), (1, 1)])
def test_percentile_returns_a_measured_value(q: float, expected: float) -> None:
    assert percentile([4, 1, 3, 2], q) == expected


@pytest.mark.parametrize(("values", "q"), [([], 50), ([1.0], 0), ([1.0], 101)])
def test_percentile_rejects_bad_input(values: list[float], q: float) -> None:
    with pytest.raises(ValueError):
        percentile(values, q)

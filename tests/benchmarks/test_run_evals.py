from pathlib import Path

import pytest

from benchmarks import run_evals
from benchmarks.run_evals import END, START, check, update_readme


def test_check_passes_within_limits() -> None:
    assert check({"a": 0.9, "b": 0.1}, {"min": {"a": 0.8}, "max": {"b": 0.2}}) == []


@pytest.mark.parametrize(
    ("metrics", "thresholds", "message"),
    [
        ({"a": 0.7}, {"min": {"a": 0.8}}, "min allowed"),
        ({"a": 0.3}, {"max": {"a": 0.2}}, "max allowed"),
        ({}, {"min": {"typo": 0.8}}, "no such metric"),
        ({"a": None}, {"min": {"a": 0.8}}, "no data"),
        ({"a": 1.0}, {"minimum": {"a": 0.8}}, "unknown section"),
    ],
)
def test_check_failures(
    metrics: dict[str, float | None], thresholds: dict[str, dict[str, float]], message: str
) -> None:
    [failure] = check(metrics, thresholds)
    assert message in failure


def test_update_readme_replaces_only_the_marked_block(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(f"intro\n{START}\nold\n{END}\noutro\n")
    update_readme("new", readme)
    assert readme.read_text() == f"intro\n{START}\nnew\n{END}\noutro\n"


def test_current_results_meet_the_thresholds() -> None:
    """The same gate as CI, so it also fails on your machine before you push."""
    assert run_evals.main(["--check", "--runs", "1"]) == 0

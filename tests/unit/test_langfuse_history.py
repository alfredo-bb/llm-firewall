"""LangfuseHistory against a fake Metrics API: which queries it sends, and how it reads answers.

Rows use the field names Langfuse documents: "{aggregation}_{measure}" and "time_dimension".
"""

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from llm_firewall.adapters.langfuse_history import HistoryUnavailableError, LangfuseHistory

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


class FakeMetrics:
    def __init__(self, fail: bool = False) -> None:
        self.queries: list[dict[str, Any]] = []
        self.fail = fail

    def metrics(self, *, query: str) -> SimpleNamespace:
        if self.fail:
            raise ConnectionError("langfuse down")
        q = json.loads(query)
        self.queries.append(q)
        names = [f["value"] for f in q.get("filters", []) if f["column"] == "name"]
        dims = [d["field"] for d in q.get("dimensions", [])]
        users = [f["value"] for f in q.get("filters", []) if f["column"] == "userId"]
        if users:
            rows = [
                {"sum_totalCost": "0.5" if users == ["acme"] else "0.1", "sum_inputTokens": 100}
            ]
        elif dims == ["providedModelName"]:
            rows = [
                {
                    "providedModelName": "gpt-x",
                    "sum_totalCost": 0.6,
                    "sum_inputTokens": "200",
                    "sum_outputTokens": "50",
                }
            ]
        elif dims == ["name"]:
            rows = [
                {
                    "time_dimension": "2026-12-17T00:00:00.000Z",
                    "name": "firewall.masked",
                    "count_count": "4",
                },
                {
                    "time_dimension": "2026-12-18T00:00:00.000Z",
                    "name": "firewall.input_blocked",
                    "count_count": "2",
                },
            ]
        elif names == ["llm"]:
            rows = [
                {
                    "time_dimension": "2026-12-18T00:00:00.000Z",
                    "sum_totalCost": "0.25",
                    "sum_inputTokens": "120",
                    "sum_outputTokens": "30",
                }
            ]
        else:
            rows = []
        return SimpleNamespace(data=rows)


def history(metrics: FakeMetrics, clock: list[float] | None = None) -> LangfuseHistory:
    tick = clock or [0.0]
    return LangfuseHistory(
        metrics, clients=["beta", "acme"], clock=lambda: tick[0], now=lambda: NOW
    )


def test_summary_fills_every_day_and_reads_the_rows() -> None:
    result = history(FakeMetrics()).summary(3)
    assert [d["date"] for d in result["daily"]] == ["2026-12-16", "2026-12-17", "2026-12-18"]
    today = result["daily"][-1]
    assert today["cost_usd"] == 0.25
    assert (today["input_tokens"], today["output_tokens"]) == (120, 30)
    assert today["outcomes"] == {"input_blocked": 2}
    assert result["daily"][1]["outcomes"] == {"masked": 4}
    assert result["daily"][0] == {
        "date": "2026-12-16",
        "cost_usd": 0.0,
        "input_tokens": 0,
        "output_tokens": 0,
        "outcomes": {},
    }
    assert result["by_model"][0]["model"] == "gpt-x"
    assert [c["client"] for c in result["by_client"]] == ["acme", "beta"]  # most expensive first


def test_queries_cover_the_whole_range_in_utc() -> None:
    metrics = FakeMetrics()
    history(metrics).summary(7)
    assert {q["fromTimestamp"] for q in metrics.queries} == {"2026-12-12T00:00:00Z"}
    assert {q["toTimestamp"] for q in metrics.queries} == {"2026-12-18T12:00:00Z"}
    assert all(q["view"] == "observations" for q in metrics.queries)
    assert len(metrics.queries) == 3 + 2  # by day, outcomes, by model, then one per client


def test_answers_are_cached_for_a_minute() -> None:
    metrics, clock = FakeMetrics(), [0.0]
    source = history(metrics, clock)
    source.summary(7)
    source.summary(7)
    assert len(metrics.queries) == 5
    clock[0] = 61
    source.summary(7)
    assert len(metrics.queries) == 10


def test_failures_become_one_error_type() -> None:
    with pytest.raises(HistoryUnavailableError, match="langfuse down"):
        history(FakeMetrics(fail=True)).summary(7)

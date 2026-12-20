"""Long-term statistics, read back from Langfuse with its Metrics API (v2).

Langfuse has the history (every request since the start) and the prices (cost per model), so
the firewall asks instead of storing anything itself. Answers are cached for a minute: the
dashboard refreshes often, and the Metrics API should not be hit on every refresh.

Needs Langfuse Cloud or a self-hosted server recent enough to offer Metrics API v2.
"""

import json
import logging
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, Protocol

logger = logging.getLogger(__name__)

Query = dict[str, Any]


class MetricsApi(Protocol):
    """The one call we use from `Langfuse().api.metrics`. Tests pass a fake."""

    def metrics(self, *, query: str) -> Any: ...


@dataclass
class _Day:
    cost_usd: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    outcomes: dict[str, int] = field(default_factory=dict)


class HistoryUnavailableError(Exception):
    """Langfuse could not answer. The message is safe to log, not to show to clients."""


def _num(value: Any) -> float:
    # The API returns numbers as strings in some fields ("count_count": "10").
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


class LangfuseHistory:
    def __init__(
        self,
        metrics: MetricsApi,
        clients: Iterable[str],
        cache_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._metrics = metrics
        self._clients = tuple(sorted(clients))
        self._cache_s = cache_s
        self._clock = clock
        self._now = now
        self._cache: dict[int, tuple[float, dict[str, Any]]] = {}
        # Called from worker threads: two dashboard refreshes must not query Langfuse twice.
        self._lock = threading.Lock()

    def summary(self, days: int) -> dict[str, Any]:
        with self._lock:
            cached = self._cache.get(days)
            if cached and self._clock() - cached[0] < self._cache_s:
                return cached[1]
            result = self._build(days)
            self._cache[days] = (self._clock(), result)
            return result

    # --- queries ------------------------------------------------------------------------------

    def _query(self, query: Query, start: datetime, end: datetime) -> list[dict[str, Any]]:
        full = {
            "fromTimestamp": start.isoformat().replace("+00:00", "Z"),
            "toTimestamp": end.isoformat().replace("+00:00", "Z"),
            "config": {"row_limit": 1000},
            **query,
        }
        try:
            response = self._metrics.metrics(query=json.dumps(full))
        except Exception as exc:
            raise HistoryUnavailableError(f"Langfuse metrics query failed: {exc}") from exc
        return list(getattr(response, "data", None) or [])

    def _build(self, days: int) -> dict[str, Any]:
        end = self._now()
        first_day = (end - timedelta(days=days - 1)).date()
        start = datetime.combine(first_day, datetime.min.time(), tzinfo=UTC)

        # Cost and tokens live on the "llm" generations; outcomes on the "firewall.*" spans.
        llm = {"column": "name", "operator": "=", "value": "llm", "type": "string"}
        firewall = {
            "column": "name",
            "operator": "starts with",
            "value": "firewall.",
            "type": "string",
        }
        usage = [
            {"measure": "totalCost", "aggregation": "sum"},
            {"measure": "inputTokens", "aggregation": "sum"},
            {"measure": "outputTokens", "aggregation": "sum"},
        ]

        by_day = self._query(
            {
                "view": "observations",
                "metrics": usage,
                "filters": [llm],
                "timeDimension": {"granularity": "day"},
            },
            start,
            end,
        )
        outcomes = self._query(
            {
                "view": "observations",
                "dimensions": [{"field": "name"}],
                "metrics": [{"measure": "count", "aggregation": "count"}],
                "filters": [firewall],
                "timeDimension": {"granularity": "day"},
            },
            start,
            end,
        )
        by_model = self._query(
            {
                "view": "observations",
                "dimensions": [{"field": "providedModelName"}],
                "metrics": usage,
                "filters": [llm],
                "orderBy": [{"field": "sum_totalCost", "direction": "desc"}],
            },
            start,
            end,
        )
        # The user id cannot be grouped on (too many values in general), only filtered:
        # one small query per configured client.
        by_client = []
        for client in self._clients:
            rows = self._query(
                {
                    "view": "observations",
                    "metrics": usage,
                    "filters": [
                        llm,
                        {"column": "userId", "operator": "=", "value": client, "type": "string"},
                    ],
                },
                start,
                end,
            )
            row = rows[0] if rows else {}
            by_client.append(
                {
                    "client": client,
                    "cost_usd": _num(row.get("sum_totalCost")),
                    "input_tokens": int(_num(row.get("sum_inputTokens"))),
                    "output_tokens": int(_num(row.get("sum_outputTokens"))),
                }
            )

        daily = {first_day + timedelta(days=i): _Day() for i in range(days)}
        for row in by_day:
            day = self._day(row)
            if day in daily:
                daily[day].cost_usd += _num(row.get("sum_totalCost"))
                daily[day].input_tokens += int(_num(row.get("sum_inputTokens")))
                daily[day].output_tokens += int(_num(row.get("sum_outputTokens")))
        for row in outcomes:
            day = self._day(row)
            outcome = str(row.get("name", "")).removeprefix("firewall.")
            if day in daily and outcome:
                counts = daily[day].outcomes
                counts[outcome] = counts.get(outcome, 0) + int(_num(row.get("count_count")))

        return {
            "days": days,
            "from": start.isoformat(),
            "to": end.isoformat(timespec="seconds"),
            "total_cost_usd": sum(d.cost_usd for d in daily.values()),
            "daily": [{"date": day.isoformat(), **asdict(values)} for day, values in daily.items()],
            "by_model": [
                {
                    "model": row.get("providedModelName") or "unknown",
                    "cost_usd": _num(row.get("sum_totalCost")),
                    "input_tokens": int(_num(row.get("sum_inputTokens"))),
                    "output_tokens": int(_num(row.get("sum_outputTokens"))),
                }
                for row in by_model
            ],
            "by_client": sorted(by_client, key=lambda c: c["cost_usd"], reverse=True),
        }

    @staticmethod
    def _day(row: dict[str, Any]) -> date | None:
        raw = str(row.get("time_dimension") or "")[:10]
        try:
            return date.fromisoformat(raw)
        except ValueError:
            return None

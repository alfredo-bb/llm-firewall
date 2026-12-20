"""Live statistics since the service started, kept in memory. Feeds the admin dashboard.

Lost on restart and counted per process: for history and for several replicas, see
`langfuse_history.py`. Metadata only, like every other sink.
"""

import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from llm_firewall.core.models import Outcome, SecurityEvent

_BLOCKS = {Outcome.INPUT_BLOCKED, Outcome.OUTPUT_BLOCKED, Outcome.TOOL_BLOCKED}


@dataclass
class _Usage:
    requests: int = 0
    blocked: int = 0
    errors: int = 0
    input_tokens: int = 0
    output_tokens: int = 0


class LiveStats:
    def __init__(self, recent: int = 25, latency_window: int = 1000) -> None:
        self._started = datetime.now(UTC)
        self._started_monotonic = time.monotonic()
        self._outcomes: Counter[str] = Counter()
        self._entities: Counter[str] = Counter()
        self._rules: Counter[str] = Counter()
        self._tools: Counter[str] = Counter()
        self._clients: defaultdict[str, _Usage] = defaultdict(_Usage)
        self._models: defaultdict[str, _Usage] = defaultdict(_Usage)
        # Bounded on purpose: a long-running service must not grow without limit.
        self._latencies: deque[float] = deque(maxlen=latency_window)
        self._recent: deque[dict[str, Any]] = deque(maxlen=recent)
        self._alerts: deque[dict[str, Any]] = deque(maxlen=recent)

    def record(self, event: SecurityEvent) -> None:
        self._outcomes[event.outcome] += 1
        self._entities.update(event.entities)
        self._rules.update(event.rule_ids)
        self._tools.update(event.tool_denials)
        self._latencies.append(event.latency_ms)
        for usage in self._usages(event):
            usage.requests += 1
            usage.blocked += event.outcome in _BLOCKS
            usage.errors += event.outcome is Outcome.ERROR
            usage.input_tokens += event.input_tokens
            usage.output_tokens += event.output_tokens
        self._recent.appendleft(
            {
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "request_id": event.request_id,
                "client_id": event.client_id,
                "outcome": event.outcome.value,
                "latency_ms": event.latency_ms,
                "entities": dict(event.entities),
                "rule_ids": list(event.rule_ids),
                "tool_denials": list(event.tool_denials),
                "model": event.model,
            }
        )

    def add_alert(self, alert: dict[str, Any]) -> None:
        self._alerts.appendleft({"time": datetime.now(UTC).isoformat(timespec="seconds"), **alert})

    def _usages(self, event: SecurityEvent) -> list[_Usage]:
        usages = [self._clients[event.client_id]]
        if event.model is not None:
            usages.append(self._models[event.model])
        return usages

    def snapshot(self) -> dict[str, Any]:
        latencies = sorted(self._latencies)

        def pct(q: float) -> float | None:
            return latencies[max(0, round(q * len(latencies)) - 1)] if latencies else None

        return {
            "started_at": self._started.isoformat(timespec="seconds"),
            "uptime_s": round(time.monotonic() - self._started_monotonic),
            "requests": sum(self._outcomes.values()),
            "outcomes": {o.value: self._outcomes[o] for o in Outcome},
            "entities": dict(self._entities.most_common()),
            "rules": dict(self._rules.most_common()),
            "tool_denials": dict(self._tools.most_common()),
            "latency_ms": {"p50": pct(0.5), "p95": pct(0.95)},
            "tokens": {
                "input": sum(u.input_tokens for u in self._clients.values()),
                "output": sum(u.output_tokens for u in self._clients.values()),
            },
            "clients": {k: vars(v).copy() for k, v in sorted(self._clients.items())},
            "models": {k: vars(v).copy() for k, v in sorted(self._models.items())},
            "recent": list(self._recent),
            "alerts": list(self._alerts),
        }

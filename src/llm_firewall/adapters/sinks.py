"""Event sinks that do not depend on any vendor."""

import json
import logging
import math
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterable

from llm_firewall.core.models import Outcome, SecurityEvent
from llm_firewall.core.ports import EventSink

logger = logging.getLogger(__name__)
alert_logger = logging.getLogger("llm_firewall.alerts")

_BLOCKS = {Outcome.INPUT_BLOCKED, Outcome.OUTPUT_BLOCKED, Outcome.TOOL_BLOCKED}


class MultiSink:
    """Sends each event to several sinks. One failing sink does not starve the others."""

    def __init__(self, sinks: Iterable[EventSink]) -> None:
        self._sinks = tuple(sinks)

    def record(self, event: SecurityEvent) -> None:
        for sink in self._sinks:
            try:
                sink.record(event)
            except Exception:
                logger.exception("sink %s failed", type(sink).__name__)

    def close(self) -> None:
        for sink in self._sinks:
            close = getattr(sink, "close", None)
            if close is not None:
                try:
                    close()
                except Exception:
                    logger.exception("closing sink %s failed", type(sink).__name__)


class BlockSpikeAlert:
    """Logs an alert when one client is blocked many times in a short period.

    One block is the firewall doing its job. Twenty in five minutes from the same client
    usually means someone probing the guards, or an integration sending the wrong data.

    Unlike the per-request state in `Firewall.run`, this state is meant to outlive a request:
    counting across requests is the whole point. One alert per client per window, so an attack
    does not also flood the logs.
    """

    def __init__(
        self,
        threshold: int = 20,
        window_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        on_alert: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        self._on_alert = on_alert
        self._threshold = threshold
        self._window_s = window_s
        self._clock = clock
        self._blocks: defaultdict[str, deque[float]] = defaultdict(deque)
        self._last_alert: dict[str, float] = {}

    def record(self, event: SecurityEvent) -> None:
        if event.outcome not in _BLOCKS:
            return
        now = self._clock()
        recent = self._blocks[event.client_id]
        recent.append(now)
        while recent and recent[0] <= now - self._window_s:
            recent.popleft()

        quiet = now - self._last_alert.get(event.client_id, -math.inf) >= self._window_s
        if len(recent) >= self._threshold and quiet:
            self._last_alert[event.client_id] = now
            alert: dict[str, object] = {
                "alert": "block_spike",
                "client_id": event.client_id,
                "blocks": len(recent),
                "window_s": self._window_s,
                "last_request_id": event.request_id,
            }
            alert_logger.warning(json.dumps(alert))
            if self._on_alert is not None:
                self._on_alert(alert)

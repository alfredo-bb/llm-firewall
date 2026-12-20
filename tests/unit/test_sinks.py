import json
import logging

import pytest

from llm_firewall.adapters.sinks import BlockSpikeAlert, MultiSink
from llm_firewall.core.models import Outcome, SecurityEvent


def event(outcome: Outcome = Outcome.INPUT_BLOCKED, client: str = "acme") -> SecurityEvent:
    return SecurityEvent(request_id="r1", client_id=client, outcome=outcome, latency_ms=1.0)


class ListSink:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []
        self.closed = False

    def record(self, event: SecurityEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.closed = True


class BrokenSink:
    def record(self, event: SecurityEvent) -> None:
        raise RuntimeError("down")

    def close(self) -> None:
        raise RuntimeError("down")


def test_multisink_isolates_a_broken_sink(caplog: pytest.LogCaptureFixture) -> None:
    good = ListSink()
    multi = MultiSink([BrokenSink(), good])
    multi.record(event())
    multi.close()
    assert len(good.events) == 1
    assert good.closed
    assert "sink BrokenSink failed" in caplog.text


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def alerts(caplog: pytest.LogCaptureFixture) -> list[dict[str, object]]:
    return [json.loads(r.message) for r in caplog.records if r.name == "llm_firewall.alerts"]


@pytest.fixture
def clock() -> Clock:
    return Clock()


def test_alerts_once_when_the_threshold_is_reached(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    alert = BlockSpikeAlert(threshold=3, window_s=60, clock=clock)
    for _ in range(5):
        alert.record(event())
        clock.now += 1
    [only] = alerts(caplog)
    assert only == {
        "alert": "block_spike",
        "client_id": "acme",
        "blocks": 3,
        "window_s": 60,
        "last_request_id": "r1",
    }


def test_old_blocks_leave_the_window(clock: Clock, caplog: pytest.LogCaptureFixture) -> None:
    alert = BlockSpikeAlert(threshold=3, window_s=60, clock=clock)
    for _ in range(3):
        alert.record(event())
        clock.now += 40  # never three blocks inside one minute
    assert alerts(caplog) == []


def test_alerts_again_after_a_quiet_window(clock: Clock, caplog: pytest.LogCaptureFixture) -> None:
    alert = BlockSpikeAlert(threshold=2, window_s=60, clock=clock)
    for second in (0, 1, 2, 61, 62):
        clock.now = second
        alert.record(event())
    assert len(alerts(caplog)) == 2


def test_clients_are_counted_apart_and_allowed_requests_ignored(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    alert = BlockSpikeAlert(threshold=2, window_s=60, clock=clock)
    for outcome, client in [
        (Outcome.INPUT_BLOCKED, "a"),
        (Outcome.INPUT_BLOCKED, "b"),
        (Outcome.ALLOWED, "a"),
        (Outcome.MASKED, "a"),
    ]:
        alert.record(event(outcome, client))
    assert alerts(caplog) == []

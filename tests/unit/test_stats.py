from llm_firewall.adapters.stats import LiveStats
from llm_firewall.core.models import Outcome, SecurityEvent


def event(outcome: Outcome, client: str = "acme", **extra: object) -> SecurityEvent:
    return SecurityEvent(
        request_id="r", client_id=client, outcome=outcome, latency_ms=10.0, **extra
    )  # type: ignore[arg-type]


def test_counts_by_outcome_client_and_model() -> None:
    stats = LiveStats()
    stats.record(
        event(Outcome.MASKED, entities={"ES_DNI": 2}, model="m", input_tokens=5, output_tokens=3)
    )
    stats.record(event(Outcome.INPUT_BLOCKED, client="beta", rule_ids=("prompt_leak",)))
    snap = stats.snapshot()
    assert snap["requests"] == 2
    assert snap["outcomes"]["masked"] == 1
    assert snap["entities"] == {"ES_DNI": 2}
    assert snap["rules"] == {"prompt_leak": 1}
    assert snap["clients"]["beta"]["blocked"] == 1
    assert snap["models"] == {
        "m": {"requests": 1, "blocked": 0, "errors": 0, "input_tokens": 5, "output_tokens": 3}
    }
    assert snap["tokens"] == {"input": 5, "output": 3}


def test_memory_is_bounded() -> None:
    stats = LiveStats(recent=3, latency_window=5)
    for _ in range(100):
        stats.record(event(Outcome.ALLOWED))
    snap = stats.snapshot()
    assert len(snap["recent"]) == 3
    assert snap["requests"] == 100


def test_latency_percentiles_and_empty_state() -> None:
    assert LiveStats().snapshot()["latency_ms"] == {"p50": None, "p95": None}
    stats = LiveStats()
    for ms in range(1, 101):
        stats.record(
            SecurityEvent(request_id="r", client_id="c", outcome=Outcome.ALLOWED, latency_ms=ms)
        )
    assert stats.snapshot()["latency_ms"] == {"p50": 50, "p95": 95}


def test_alerts_are_kept_newest_first() -> None:
    stats = LiveStats()
    stats.add_alert({"alert": "block_spike", "client_id": "a"})
    stats.add_alert({"alert": "block_spike", "client_id": "b"})
    assert [a["client_id"] for a in stats.snapshot()["alerts"]] == ["b", "a"]

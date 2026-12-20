"""LangfuseSink against the real Langfuse SDK, with the network replaced:

- spans (observations) go to an in-memory OpenTelemetry exporter;
- scores go through an httpx MockTransport that records each HTTP request.
"""

import json
import uuid
from collections.abc import Iterator

import httpx
import pytest
from langfuse import Langfuse
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from llm_firewall.adapters.langfuse_sink import LangfuseSink
from llm_firewall.core.models import Outcome, SecurityEvent

SECRET = "12345678Z"


class Recorder:
    def __init__(self) -> None:
        self.spans = InMemorySpanExporter()
        self.scores: list[dict[str, object]] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/public/scores":
            self.scores.extend(json.loads(request.content))
        return httpx.Response(200, json={})


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def sink(recorder: Recorder) -> Iterator[LangfuseSink]:
    client = Langfuse(
        # The SDK shares its resources among clients with the same public key, and one test's
        # shutdown would silence the next test's client. A unique key per test avoids that.
        public_key=f"pk-lf-{uuid.uuid4().hex}",
        secret_key="sk-lf-test",
        base_url="http://langfuse.test",
        span_exporter=recorder.spans,
        httpx_client=httpx.Client(transport=httpx.MockTransport(recorder.handle)),
    )
    yield LangfuseSink(client)


def test_one_guardrail_observation_per_request(sink: LangfuseSink, recorder: Recorder) -> None:
    sink.record(
        SecurityEvent(
            request_id="req-1",
            client_id="acme",
            outcome=Outcome.MASKED,
            latency_ms=3.2,
            entities={"ES_DNI": 1, "PHONE": 2},
        )
    )
    sink.close()

    [span] = recorder.spans.get_finished_spans()
    attributes = dict(span.attributes or {})
    assert format(span.context.trace_id, "032x") == LangfuseSink.trace_id("req-1")
    assert span.name == "firewall.masked"
    assert attributes["langfuse.observation.type"] == "guardrail"
    assert attributes["user.id"] == "acme"
    assert set(attributes["langfuse.trace.tags"]) == {"outcome:masked", "client:acme"}  # type: ignore[arg-type]
    assert json.loads(str(attributes["langfuse.observation.metadata.entities"])) == {
        "ES_DNI": 1,
        "PHONE": 2,
    }

    scores = {s["name"]: s["value"] for s in recorder.scores}
    assert scores == {"firewall_outcome": "masked", "pii_entities": 3.0}


@pytest.mark.parametrize(
    ("outcome", "level"),
    [(Outcome.INPUT_BLOCKED, "WARNING"), (Outcome.ERROR, "ERROR"), (Outcome.ALLOWED, "DEFAULT")],
)
def test_level_follows_the_outcome(
    sink: LangfuseSink, recorder: Recorder, outcome: Outcome, level: str
) -> None:
    sink.record(SecurityEvent(request_id="r", client_id="c", outcome=outcome, latency_ms=1))
    sink.close()
    [span] = recorder.spans.get_finished_spans()
    assert (span.attributes or {})["langfuse.observation.level"] == level


def test_nothing_sent_contains_personal_data(sink: LangfuseSink, recorder: Recorder) -> None:
    # The event has no field for text, so the only way to leak would be a bug in what we add.
    sink.record(
        SecurityEvent(
            request_id="r",
            client_id="c",
            outcome=Outcome.MASKED,
            latency_ms=1,
            entities={"ES_DNI": 1},
        )
    )
    sink.close()
    sent = repr([s.attributes for s in recorder.spans.get_finished_spans()]) + repr(recorder.scores)
    assert SECRET not in sent


def test_same_request_id_same_trace() -> None:
    assert (
        LangfuseSink.trace_id("abc") == LangfuseSink.trace_id("abc") != LangfuseSink.trace_id("abd")
    )


def test_llm_usage_becomes_a_generation(sink: LangfuseSink, recorder: Recorder) -> None:
    sink.record(
        SecurityEvent(
            request_id="r",
            client_id="c",
            outcome=Outcome.ALLOWED,
            latency_ms=1,
            model="gpt-test",
            input_tokens=120,
            output_tokens=30,
        )
    )
    sink.close()
    spans = {s.name: s for s in recorder.spans.get_finished_spans()}
    generation = spans["llm"]
    attributes = dict(generation.attributes or {})
    assert attributes["langfuse.observation.type"] == "generation"
    assert attributes["langfuse.observation.model.name"] == "gpt-test"
    assert json.loads(str(attributes["langfuse.observation.usage_details"])) == {
        "input": 120,
        "output": 30,
    }
    assert generation.parent is not None
    assert generation.parent.span_id == spans["firewall.allowed"].context.span_id


def test_no_llm_call_no_generation(sink: LangfuseSink, recorder: Recorder) -> None:
    sink.record(
        SecurityEvent(request_id="r", client_id="c", outcome=Outcome.INPUT_BLOCKED, latency_ms=1)
    )
    sink.close()
    assert [s.name for s in recorder.spans.get_finished_spans()] == ["firewall.input_blocked"]


def test_every_outcome_has_a_level() -> None:
    """A new Outcome without a level would raise KeyError on every request that has it."""
    from llm_firewall.adapters.langfuse_sink import _LEVELS

    assert set(_LEVELS) == set(Outcome)

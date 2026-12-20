"""Sends security events to Langfuse. Per request: one trace with a guardrail observation,
a generation with the model and tokens when the LLM was called, and two scores.

Only metadata leaves the service, never the prompt or the reply (docs/architecture.md, decision
4). The Langfuse SDK queues everything and sends it from a background thread, so `record`
returns in well under a millisecond and an unreachable Langfuse costs nothing but the data.

Needs the optional extra: `pip install "llm-firewall[langfuse]"`.
"""

from dataclasses import asdict
from typing import Literal

from langfuse import Langfuse, propagate_attributes

from llm_firewall.core.models import Outcome, SecurityEvent

Level = Literal["DEFAULT", "WARNING", "ERROR"]

_LEVELS: dict[Outcome, Level] = {
    Outcome.ALLOWED: "DEFAULT",
    Outcome.MASKED: "DEFAULT",
    Outcome.INPUT_BLOCKED: "WARNING",
    Outcome.OUTPUT_BLOCKED: "WARNING",
    Outcome.TOOL_BLOCKED: "WARNING",
    Outcome.ERROR: "ERROR",
}


class LangfuseSink:
    def __init__(self, client: Langfuse) -> None:
        self._client = client

    @staticmethod
    def trace_id(request_id: str) -> str:
        """Derived from the request id, so an application that sends the same X-Request-ID can
        put its own Langfuse observations in the same trace as the firewall's."""
        return Langfuse.create_trace_id(seed=request_id)

    def record(self, event: SecurityEvent) -> None:
        with propagate_attributes(
            user_id=event.client_id,
            trace_name="llm-firewall",
            # Tags, unlike the user id, can be grouped on in Langfuse's Metrics API.
            tags=[f"outcome:{event.outcome}", f"client:{event.client_id}"],
        ):
            observation = self._client.start_observation(
                trace_context={"trace_id": self.trace_id(event.request_id)},
                # One name per outcome, so the Metrics API can count outcomes per day by name.
                name=f"firewall.{event.outcome}",
                as_type="guardrail",
                metadata=asdict(event),
                level=_LEVELS[event.outcome],
                status_message=event.error_type,
            )
            # Scores are what Langfuse charts and filters on: blocked rate, entities per client...
            observation.score_trace(
                name="firewall_outcome", value=event.outcome.value, data_type="CATEGORICAL"
            )
            observation.score_trace(
                name="pii_entities", value=float(sum(event.entities.values())), data_type="NUMERIC"
            )
            if event.model is not None:
                # Model and tokens only: Langfuse prices them with its own model tables, so cost
                # appears without the firewall knowing any price.
                generation = observation.start_observation(
                    name="llm",
                    as_type="generation",
                    model=event.model,
                    usage_details={"input": event.input_tokens, "output": event.output_tokens},
                )
                generation.end()
            observation.end()

    def close(self) -> None:
        """Send whatever is still queued. Blocking, so the app calls it from a thread."""
        self._client.shutdown()

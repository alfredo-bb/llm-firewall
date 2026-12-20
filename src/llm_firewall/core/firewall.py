"""The pipeline: input guard -> LLM -> output guard, with one event per request."""

import asyncio
import logging
import time
from collections import Counter

from llm_firewall.core.errors import UpstreamError, UpstreamTimeoutError
from llm_firewall.core.models import (
    Completion,
    FirewallResult,
    InputVerdict,
    Outcome,
    OutputVerdict,
    SecurityEvent,
    Source,
)
from llm_firewall.core.ports import EventSink, InputGuard, LLMProvider, OutputGuard

logger = logging.getLogger(__name__)


class Firewall:
    def __init__(
        self,
        *,
        llm: LLMProvider,
        input_guard: InputGuard,
        output_guard: OutputGuard,
        sink: EventSink,
        llm_timeout_s: float = 30.0,
    ) -> None:
        self._llm = llm
        self._input_guard = input_guard
        self._output_guard = output_guard
        self._sink = sink
        self._llm_timeout_s = llm_timeout_s

    async def check_untrusted(self, text: str, source: Source) -> InputVerdict:
        """Inspect a document or a tool result before adding it to the LLM context."""
        return await self._input_guard.inspect(text, source)

    async def run(self, message: str, *, request_id: str, client_id: str) -> FirewallResult:
        started = time.perf_counter()
        # Per-request state lives in locals. `self` is shared by every concurrent request.
        outcome = Outcome.ERROR
        error_type: str | None = None
        input_verdict = InputVerdict()
        output_verdict = OutputVerdict(text=None)
        completion: Completion | None = None

        try:
            input_verdict = await self._input_guard.inspect(message, Source.USER)
            if input_verdict.blocked:
                outcome = Outcome.INPUT_BLOCKED
                return FirewallResult(outcome)

            completion = await self._call_llm(message)
            raw_reply = completion.text

            output_verdict = await self._output_guard.inspect(raw_reply)
            if output_verdict.text is None:
                outcome = Outcome.OUTPUT_BLOCKED
                return FirewallResult(outcome)

            changed = output_verdict.text != raw_reply
            outcome = Outcome.MASKED if changed else Outcome.ALLOWED
            return FirewallResult(outcome, output_verdict.text)
        except Exception as exc:
            error_type = type(exc).__name__
            raise  # fail closed: no guard, no reply
        finally:
            self._record(
                SecurityEvent(
                    request_id=request_id,
                    client_id=client_id,
                    outcome=outcome,
                    latency_ms=round((time.perf_counter() - started) * 1000, 2),
                    rule_ids=input_verdict.rule_ids,
                    entities=dict(Counter(f.entity for f in output_verdict.findings)),
                    error_type=error_type,
                    model=completion.model if completion else None,
                    input_tokens=completion.input_tokens if completion else 0,
                    output_tokens=completion.output_tokens if completion else 0,
                )
            )

    async def _call_llm(self, message: str) -> Completion:
        try:
            async with asyncio.timeout(self._llm_timeout_s):
                return await self._llm.complete(message)
        except TimeoutError as exc:
            raise UpstreamTimeoutError("LLM provider timed out") from exc
        except Exception as exc:
            # `from exc` keeps the original traceback: "...was the direct cause of..."
            raise UpstreamError("LLM provider failed") from exc

    def _record(self, event: SecurityEvent) -> None:
        try:
            self._sink.record(event)
        except Exception:
            # fail open: losing a metric must not take the assistant down
            logger.exception("event sink failed", extra={"request_id": event.request_id})

"""The pipeline: input guard -> LLM -> output guard, with one event per request.

Two ways through it, same guards and same event:

- `run_chat`: the whole reply at once.
- `stream_chat`: the reply in pieces, each one inspected before it leaves.
"""

import asyncio
import logging
import time
from collections import Counter
from collections.abc import AsyncGenerator
from contextlib import aclosing
from dataclasses import dataclass, field

from llm_firewall.core.errors import UpstreamError, UpstreamTimeoutError
from llm_firewall.core.models import (
    Completion,
    Finding,
    FirewallResult,
    InputVerdict,
    LLMRequest,
    Outcome,
    SecurityEvent,
    Source,
    StreamDelta,
    StreamEnd,
    StreamItem,
    ToolCall,
)
from llm_firewall.core.ports import EventSink, InputGuard, LLMProvider, OutputGuard, ToolGuard
from llm_firewall.core.streaming import StreamingRedactor

logger = logging.getLogger(__name__)

# Which messages of a conversation are untrusted input. System messages come from the calling
# application, which authenticated with its key; assistant messages are the LLM's own words.
_UNTRUSTED = {"user": Source.USER, "tool": Source.TOOL}


@dataclass
class _Trace:
    """Everything one request learns on its way through, for its event. One per request:
    `self` is shared by every concurrent request, so nothing of this can live there."""

    request_id: str
    client_id: str
    started: float = field(default_factory=time.perf_counter)
    outcome: Outcome = Outcome.ERROR
    error_type: str | None = None
    rule_ids: tuple[str, ...] = ()
    findings: list[Finding] = field(default_factory=list)
    usage: Completion | None = None
    tool_denials: tuple[str, ...] = ()

    def event(self) -> SecurityEvent:
        return SecurityEvent(
            request_id=self.request_id,
            client_id=self.client_id,
            outcome=self.outcome,
            latency_ms=round((time.perf_counter() - self.started) * 1000, 2),
            rule_ids=self.rule_ids,
            entities=dict(Counter(f.entity for f in self.findings)),
            error_type=self.error_type,
            model=self.usage.model if self.usage else None,
            input_tokens=self.usage.input_tokens if self.usage else 0,
            output_tokens=self.usage.output_tokens if self.usage else 0,
            tool_denials=self.tool_denials,
        )


class Firewall:
    def __init__(
        self,
        *,
        llm: LLMProvider,
        input_guard: InputGuard,
        output_guard: OutputGuard,
        sink: EventSink,
        llm_timeout_s: float = 30.0,
        stream_holdback_chars: int = 512,
        tool_guard: ToolGuard | None = None,
    ) -> None:
        self._llm = llm
        self._input_guard = input_guard
        self._output_guard = output_guard
        self._sink = sink
        self._llm_timeout_s = llm_timeout_s
        self._holdback = stream_holdback_chars
        self._tool_guard = tool_guard

    async def check_untrusted(self, text: str, source: Source) -> InputVerdict:
        """Inspect a document or a tool result before adding it to the LLM context."""
        return await self._input_guard.inspect(text, source)

    async def run(self, message: str, *, request_id: str, client_id: str) -> FirewallResult:
        """One message in, one reply out. The simple API, /v1/chat."""
        return await self.run_chat(
            LLMRequest.from_text(message), request_id=request_id, client_id=client_id
        )

    async def run_chat(
        self,
        request: LLMRequest,
        *,
        request_id: str,
        client_id: str,
        subject: str | None = None,
    ) -> FirewallResult:
        """`subject`: who the conversation is on behalf of, for tool-call authorization."""
        trace = _Trace(request_id, client_id)
        try:
            trace.rule_ids = await self._inspect_input(request)
            if trace.rule_ids:
                trace.outcome = Outcome.INPUT_BLOCKED
                return FirewallResult(trace.outcome, finish_reason="content_filter")

            completion = trace.usage = await self._call_llm(request)

            if self._tools_refused(trace, completion.tool_calls, subject):
                return FirewallResult(trace.outcome, finish_reason="content_filter")

            verdict = await self._output_guard.inspect(completion.text)
            trace.findings.extend(verdict.findings)
            if verdict.text is None:
                trace.outcome = Outcome.OUTPUT_BLOCKED
                return FirewallResult(trace.outcome, finish_reason="content_filter")

            trace.outcome = Outcome.MASKED if verdict.findings else Outcome.ALLOWED
            return FirewallResult(
                trace.outcome,
                verdict.text or None,
                completion.tool_calls,
                completion.finish_reason or "stop",
            )
        except Exception as exc:
            trace.error_type = type(exc).__name__
            raise  # fail closed: no guard, no reply
        finally:
            self._record(trace.event())

    async def stream_chat(
        self,
        request: LLMRequest,
        *,
        request_id: str,
        client_id: str,
        subject: str | None = None,
    ) -> AsyncGenerator[StreamItem]:
        """Yields safe text as it comes, then exactly one StreamEnd. Raises like run_chat."""
        trace = _Trace(request_id, client_id)
        try:
            trace.rule_ids = await self._inspect_input(request)
            if trace.rule_ids:
                trace.outcome = Outcome.INPUT_BLOCKED
                yield StreamEnd(trace.outcome, "content_filter")
                return

            redactor = StreamingRedactor(self._output_guard, self._holdback)
            tool_calls: list[ToolCall] = []
            finish_reason = "stop"

            # aclosing: leaving an `async for` early (a break, or the client hanging up) does
            # NOT close an async generator; it would stay open, and the provider's connection
            # with it, until the garbage collector got round to it. This closes it right away.
            async with aclosing(self._stream_llm(request)) as chunks:
                async for chunk in chunks:
                    if chunk.text:
                        safe = await redactor.feed(chunk.text)
                        if redactor.blocked:
                            break  # stop pulling from the LLM: nothing more will be sent
                        if safe:
                            yield StreamDelta(safe)
                    tool_calls.extend(chunk.tool_calls)
                    finish_reason = chunk.finish_reason or finish_reason
                    if chunk.model or chunk.input_tokens or chunk.output_tokens:
                        trace.usage = chunk

            tail = "" if redactor.blocked else await redactor.flush()
            trace.findings = redactor.findings
            # Tool calls arrive whole at the end of a stream, so they are checked here, before
            # anything about them has been sent.
            if not redactor.blocked and self._tools_refused(trace, tuple(tool_calls), subject):
                yield self._end(trace, "content_filter")
                return
            if redactor.blocked:
                trace.outcome = Outcome.OUTPUT_BLOCKED
                yield self._end(trace, "content_filter")
                return
            if tail:
                yield StreamDelta(tail)
            trace.outcome = Outcome.MASKED if trace.findings else Outcome.ALLOWED
            yield self._end(trace, finish_reason, tuple(tool_calls))
        except BaseException as exc:
            # BaseException on purpose: a client that hangs up closes this generator with
            # GeneratorExit, and the event should say so instead of looking like a crash.
            trace.error_type = type(exc).__name__
            raise
        finally:
            self._record(trace.event())

    # --- helpers ---------------------------------------------------------------------------

    def _tools_refused(
        self, trace: _Trace, calls: tuple[ToolCall, ...], subject: str | None
    ) -> bool:
        if not calls or self._tool_guard is None:
            return False
        verdict = self._tool_guard.inspect(calls, subject)
        if not verdict.blocked:
            return False
        trace.tool_denials = verdict.denials
        trace.outcome = Outcome.TOOL_BLOCKED
        return True

    async def _inspect_input(self, request: LLMRequest) -> tuple[str, ...]:
        """Rule ids triggered by any untrusted message, without repeats."""
        rule_ids: dict[str, None] = {}
        for message in request.messages:
            source = _UNTRUSTED.get(message.role)
            if source is not None and message.content:
                verdict = await self._input_guard.inspect(message.content, source)
                rule_ids.update(dict.fromkeys(verdict.rule_ids))
        return tuple(rule_ids)

    async def _call_llm(self, request: LLMRequest) -> Completion:
        try:
            async with asyncio.timeout(self._llm_timeout_s):
                return await self._llm.complete(request)
        except TimeoutError as exc:
            raise UpstreamTimeoutError("LLM provider timed out") from exc
        except Exception as exc:
            # `from exc` keeps the original traceback: "...was the direct cause of..."
            raise UpstreamError("LLM provider failed") from exc

    async def _stream_llm(self, request: LLMRequest) -> AsyncGenerator[Completion]:
        """The provider's stream, with errors translated and a timeout *per chunk*.

        A total timeout would cut long answers short. What signals a hung provider is a long
        silence, so the limit applies to the wait for each chunk, including the first one.
        """
        chunks = aiter(self._llm.stream(request))
        try:
            while True:
                try:
                    async with asyncio.timeout(self._llm_timeout_s):
                        chunk = await anext(chunks)
                except StopAsyncIteration:
                    return
                except TimeoutError as exc:
                    raise UpstreamTimeoutError("LLM provider stopped sending") from exc
                except Exception as exc:
                    raise UpstreamError("LLM provider failed") from exc
                yield chunk
        finally:
            close = getattr(chunks, "aclose", None)
            if close is not None:
                await close()  # stop the provider's stream, and its connection, right away

    @staticmethod
    def _end(trace: _Trace, finish_reason: str, tool_calls: tuple[ToolCall, ...] = ()) -> StreamEnd:
        usage = trace.usage or Completion("")
        return StreamEnd(
            trace.outcome,
            finish_reason,
            tool_calls,
            usage.model,
            usage.input_tokens,
            usage.output_tokens,
        )

    def _record(self, event: SecurityEvent) -> None:
        try:
            self._sink.record(event)
        except Exception:
            # fail open: losing a metric must not take the assistant down
            logger.exception("event sink failed", extra={"request_id": event.request_id})

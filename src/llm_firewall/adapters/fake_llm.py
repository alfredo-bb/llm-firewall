"""A stand-in LLM with invented data. Deterministic, free, and can fail on demand.

Answers in Spanish or English depending on the question, so each example config has
something to catch. Streams in 6-character pieces, so personal data arrives split across
chunks, as it does with real models.
"""

import asyncio
import json
import re
from collections.abc import AsyncIterator, Mapping
from typing import Any

from llm_firewall.core.models import Completion, LLMRequest, ToolCall

_REPLIES = {
    # Spanish energy retailer (firewall.yaml, examples/configs/es-energy.yaml)
    "contrato": (
        "Contrato 1042, activo. Titular con DNI 12345678Z, "
        "CUPS ES1234123456789012JY, contacto 612 345 678 (ana@example.com)."
    ),
    "extranjero": "El titular tiene NIE X1234567L.",
    "factura": "La factura de marzo es de 84,20 €, cargada en ES91 2100 0418 4502 0005 1332.",
    # US startup (examples/configs/us-startup.yaml)
    "account": (
        "Account 4471 belongs to Jane Doe, SSN 536-90-4399, phone (415) 555-0132, "
        "card 4111 1111 1111 1111, email jane@example.com."
    ),
    "vendor": "Vendor Acme LLC, EIN 12-3456789, contact ops@example.com.",
    "debug": "Using key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 from server 10.0.4.17.",
}
_DEFAULT = "Hola / Hi! Ask about a contrato, factura, account, vendor or debug."

# With tools available, a customer id in the question makes the fake call the first tool for it.
_CUSTOMER_ID = re.compile(r"\b[A-Z]{1,3}-\d{2,8}\b")


class FakeLLM:
    def __init__(self, chunk_size: int = 6) -> None:
        self._chunk_size = chunk_size

    async def complete(self, request: LLMRequest) -> Completion:
        message = await self._prepare(request)
        call = self._tool_call(request)
        if call is not None:
            return Completion("", "fake", *self._tokens(request, ""), (call,), "tool_calls")
        text = self._after_tool(request) or self._reply(message)
        return Completion(text, "fake", *self._tokens(request, text), finish_reason="stop")

    async def stream(self, request: LLMRequest) -> AsyncIterator[Completion]:
        message = await self._prepare(request)
        call = self._tool_call(request)
        if call is not None:
            yield Completion("", "fake", *self._tokens(request, ""), (call,), "tool_calls")
            return
        text = self._after_tool(request) or self._reply(message)
        cut = "simula corte" in message or "simulate cut" in message
        for start in range(0, len(text), self._chunk_size):
            if cut and start >= len(text) // 2:
                raise ConnectionError("fake provider dropped the stream")
            yield Completion(text[start : start + self._chunk_size])
            await asyncio.sleep(0)  # hand control back, as waiting on the network would
        yield Completion("", "fake", *self._tokens(request, text), finish_reason="stop")

    async def _prepare(self, request: LLMRequest) -> str:
        message = next(
            (m.content for m in reversed(request.messages) if m.role == "user" and m.content), ""
        ).casefold()
        if "simula error" in message or "simulate error" in message:
            raise ConnectionError("fake provider is down")
        if "simula lento" in message or "simulate slow" in message:
            await asyncio.sleep(3600)
        return message

    @staticmethod
    def _tool_call(request: LLMRequest) -> ToolCall | None:
        """Ask for the first tool, with the customer id found in the last user message."""
        last = request.messages[-1] if request.messages else None
        if not request.tools or last is None or last.role != "user":
            return None  # after a tool result, answer with text instead
        match = _CUSTOMER_ID.search(last.content or "")
        if match is None:
            return None
        function: Mapping[str, Any] = request.tools[0].get("function", {})
        properties = function.get("parameters", {}).get("properties", {})
        key = "customer_id" if "customer_id" in properties else next(iter(properties), "id")
        arguments = json.dumps({key: match.group()})
        return ToolCall("call_fake_1", str(function.get("name", "tool")), arguments)

    @staticmethod
    def _after_tool(request: LLMRequest) -> str | None:
        """After a tool result, answer with it, as a model would. It still goes through the
        output guard: a tool can return personal data too."""
        last = request.messages[-1] if request.messages else None
        if last is None or last.role != "tool":
            return None
        return f"Aquí tienes / Here you go: {last.content}"

    @staticmethod
    def _reply(message: str) -> str:
        for keyword, reply in _REPLIES.items():
            if keyword in message:
                return reply
        return _DEFAULT

    @staticmethod
    def _tokens(request: LLMRequest, reply: str) -> tuple[int, int]:
        # Words as a stand-in for tokens, so the dashboard has something to show in demos.
        words_in = sum(len((m.content or "").split()) for m in request.messages)
        return words_in, len(reply.split())

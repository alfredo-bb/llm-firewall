"""What the core needs from the outside world, as Protocols.

Any object with the right methods fits; it does not have to inherit from anything here.
"""

from collections.abc import AsyncIterator
from typing import Protocol

from llm_firewall.core.models import (
    Completion,
    InputVerdict,
    LLMRequest,
    OutputVerdict,
    SecurityEvent,
    Source,
    ToolCall,
    ToolVerdict,
)


class LLMProvider(Protocol):
    async def complete(self, request: LLMRequest) -> Completion: ...

    # Implemented as an `async def` with `yield`: text deltas, then one final Completion
    # without text that carries tool calls, finish reason and usage.
    def stream(self, request: LLMRequest) -> AsyncIterator[Completion]: ...


class InputGuard(Protocol):
    # async because a future guard may call a classifier over the network
    async def inspect(self, text: str, source: Source) -> InputVerdict: ...


class OutputGuard(Protocol):
    async def inspect(self, text: str) -> OutputVerdict: ...


class ToolGuard(Protocol):
    """Decides whether the tool calls an LLM asked for may reach the application.

    `subject` is who the conversation is on behalf of, as the calling application states it.
    """

    def inspect(self, calls: tuple[ToolCall, ...], subject: str | None) -> ToolVerdict: ...


class EventSink(Protocol):
    # sync: implementations must enqueue and return, never block on the network
    def record(self, event: SecurityEvent) -> None: ...

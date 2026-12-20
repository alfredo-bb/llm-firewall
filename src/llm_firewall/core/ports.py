"""What the core needs from the outside world, as Protocols.

Any object with the right methods fits; it does not have to inherit from anything here.
"""

from typing import Protocol

from llm_firewall.core.models import Completion, InputVerdict, OutputVerdict, SecurityEvent, Source


class LLMProvider(Protocol):
    async def complete(self, message: str) -> Completion: ...


class InputGuard(Protocol):
    # async because a future guard may call a classifier over the network
    async def inspect(self, text: str, source: Source) -> InputVerdict: ...


class OutputGuard(Protocol):
    async def inspect(self, text: str) -> OutputVerdict: ...


class EventSink(Protocol):
    # sync: implementations must enqueue and return, never block on the network
    def record(self, event: SecurityEvent) -> None: ...

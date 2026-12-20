"""Domain types. No FastAPI, no Langfuse, no LLM SDK: only the language of the problem."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal


class Source(StrEnum):
    """Where a piece of text entering the LLM context came from."""

    USER = "user"
    DOCUMENT = "document"  # uploaded invoices, PDFs...
    TOOL = "tool"  # API responses, web search results...


# What a detector finds, such as "EMAIL" or "US_SSN". A plain name rather than an enum: packs and
# company configs add their own entities, and the core must not need editing for that.
EntityName = str


class PiiAction(StrEnum):
    ALLOW = "allow"
    MASK = "mask"
    BLOCK = "block"


class Outcome(StrEnum):
    ALLOWED = "allowed"
    MASKED = "masked"
    INPUT_BLOCKED = "input_blocked"
    OUTPUT_BLOCKED = "output_blocked"
    TOOL_BLOCKED = "tool_blocked"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Finding:
    """A PII hit. Deliberately has no `value` field: what is not stored cannot leak into logs."""

    entity: EntityName
    start: int
    end: int
    # True when a checksum confirmed it, not just a pattern. Decides overlaps between packs.
    checked: bool = False


Role = Literal["system", "user", "assistant", "tool"]


@dataclass(frozen=True, slots=True)
class ToolCall:
    """The LLM asking the application to run a function. The firewall never runs it."""

    id: str
    name: str
    arguments: str  # JSON text, exactly as the model wrote it


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: Role
    content: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()  # on assistant messages
    tool_call_id: str | None = None  # on tool messages: which call this is the result of


@dataclass(frozen=True, slots=True)
class LLMRequest:
    """A whole conversation, plus the tools the LLM may ask for.

    Tool definitions are passed through untouched: the firewall reads tool *calls*, not the
    JSON schemas that describe them.
    """

    messages: tuple[ChatMessage, ...]
    tools: tuple[Mapping[str, Any], ...] = ()
    tool_choice: Any = None

    @classmethod
    def from_text(cls, message: str) -> "LLMRequest":
        return cls((ChatMessage("user", message),))


@dataclass(frozen=True, slots=True)
class Completion:
    """What the LLM answered, and what it cost in tokens. Tokens are what turns into money.

    While streaming, providers yield several of these: text deltas first, then one last
    completion with no text that carries the tool calls, the finish reason and the usage.
    """

    text: str
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    tool_calls: tuple[ToolCall, ...] = ()
    finish_reason: str | None = None


@dataclass(frozen=True, slots=True)
class InputVerdict:
    rule_ids: tuple[str, ...] = ()

    @property
    def blocked(self) -> bool:
        return bool(self.rule_ids)


@dataclass(frozen=True, slots=True)
class OutputVerdict:
    """`text` is None when the reply must not be delivered at all."""

    text: str | None
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolVerdict:
    """Why each refused tool call was refused. Empty means every call may run."""

    denials: tuple[str, ...] = ()

    @property
    def blocked(self) -> bool:
        return bool(self.denials)


@dataclass(frozen=True, slots=True)
class FirewallResult:
    outcome: Outcome
    reply: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()
    finish_reason: str = "stop"


@dataclass(frozen=True, slots=True)
class StreamDelta:
    """A piece of the reply that is safe to send: already inspected and masked."""

    text: str


@dataclass(frozen=True, slots=True)
class StreamEnd:
    """Always the last item of a stream."""

    outcome: Outcome
    finish_reason: str
    tool_calls: tuple[ToolCall, ...] = ()
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0


StreamItem = StreamDelta | StreamEnd


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    """What observability sees. Metadata only, never the prompt or the reply."""

    request_id: str
    client_id: str
    outcome: Outcome
    latency_ms: float
    rule_ids: tuple[str, ...] = ()
    entities: dict[str, int] = field(default_factory=dict)
    error_type: str | None = None
    # Usage of the LLM call, when there was one. No call (blocked input) means no cost.
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    # Refused tool calls: the tool and the broken condition, never the argument values.
    tool_denials: tuple[str, ...] = ()

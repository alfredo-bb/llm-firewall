"""Domain types. No FastAPI, no Langfuse, no LLM SDK: only the language of the problem."""

from dataclasses import dataclass, field
from enum import StrEnum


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
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Finding:
    """A PII hit. Deliberately has no `value` field: what is not stored cannot leak into logs."""

    entity: EntityName
    start: int
    end: int
    # True when a checksum confirmed it, not just a pattern. Decides overlaps between packs.
    checked: bool = False


@dataclass(frozen=True, slots=True)
class Completion:
    """What the LLM answered, and what it cost in tokens. Tokens are what turns into money."""

    text: str
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0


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
class FirewallResult:
    outcome: Outcome
    reply: str | None = None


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

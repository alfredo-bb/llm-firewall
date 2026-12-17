"""Domain types. No FastAPI, no Langfuse, no LLM SDK: only the language of the problem."""

from dataclasses import dataclass, field
from enum import StrEnum


class Source(StrEnum):
    """Where a piece of text entering the LLM context came from."""

    USER = "user"
    DOCUMENT = "document"  # uploaded invoices, PDFs...
    TOOL = "tool"  # API responses, web search results...


class Entity(StrEnum):
    DNI = "DNI"
    NIE = "NIE"
    CIF = "CIF"
    CUPS = "CUPS"
    IBAN = "IBAN"
    PHONE = "PHONE"
    EMAIL = "EMAIL"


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

    entity: Entity
    start: int
    end: int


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

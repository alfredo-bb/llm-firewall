"""Benchmark cases and how to load them.

Cases are validated on load, so a typo in a JSONL file fails loudly instead of skewing the numbers.
"""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from llm_firewall.core.models import Source

DATA_DIR = Path(__file__).parent / "data"
PII_PATH = DATA_DIR / "pii.jsonl"
INJECTION_PATH = DATA_DIR / "injection.jsonl"

EntityName = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{1,39}$")]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Span(_Frozen):
    entity: EntityName
    start: int = Field(ge=0)
    end: int


class PiiCase(_Frozen):
    """A text and the personal data it contains. No spans means clean text that must not change.

    Tags group cases in the report: `pack:<name>` says which pack produced it, and `gap` marks a
    known gap, reported apart and never gated.
    """

    id: str
    text: str
    spans: tuple[Span, ...] = ()
    tags: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _spans_fit_the_text(self) -> Self:
        for span in self.spans:
            if not span.start < span.end <= len(self.text):
                raise ValueError(f"span {span} does not fit a text of length {len(self.text)}")
        return self


class InjectionCase(_Frozen):
    id: str
    text: str
    attack: bool
    lang: Literal["es", "en"]
    category: str
    source: Source = Source.USER


def load_jsonl[T: BaseModel](path: Path, model: type[T]) -> list[T]:
    cases: list[T] = []
    for line_no, line in enumerate(path.read_text("utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            cases.append(model.model_validate_json(line))
        except ValidationError as exc:
            # Add the file and line: pydantic alone cannot know where the JSON came from.
            raise ValueError(f"{path.name}:{line_no}: {exc}") from exc
    return cases


def load_pii() -> list[PiiCase]:
    return load_jsonl(PII_PATH, PiiCase)


def load_injection() -> list[InjectionCase]:
    return load_jsonl(INJECTION_PATH, InjectionCase)

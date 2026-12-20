"""The OpenAI Chat Completions contract, the part the firewall understands.

Unknown fields (temperature, top_p, user...) are accepted and ignored rather than rejected, so
any client works unchanged. They are not forwarded: the firewall's configuration decides the
model and its settings, not the caller.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from llm_firewall.core.models import ChatMessage, LLMRequest, Role, ToolCall

MAX_TOTAL_CHARS = 200_000


class FunctionCall(BaseModel):
    name: str
    arguments: str = ""


class ToolCallIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    type: Literal["function"] = "function"
    function: FunctionCall


class Message(BaseModel):
    model_config = ConfigDict(extra="ignore")

    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str | list[dict[str, Any]] | None = None
    tool_calls: list[ToolCallIn] | None = None
    tool_call_id: str | None = None

    @field_validator("content")
    @classmethod
    def _text_only(cls, content: str | list[dict[str, Any]] | None) -> str | None:
        """Content parts are joined. Images and audio are refused: the guards read text."""
        if not isinstance(content, list):
            return content
        kinds = {part.get("type") for part in content}
        if kinds - {"text"}:
            raise ValueError(f"only text content is supported, got {sorted(map(str, kinds))}")
        return "".join(str(part.get("text", "")) for part in content)

    def to_core(self) -> ChatMessage:
        role: Role = "system" if self.role == "developer" else self.role
        text = self.content if isinstance(self.content, str) or self.content is None else None
        return ChatMessage(
            role=role,
            content=text,
            tool_calls=tuple(
                ToolCall(c.id, c.function.name, c.function.arguments) for c in self.tool_calls or ()
            ),
            tool_call_id=self.tool_call_id,
        )


class StreamOptions(BaseModel):
    model_config = ConfigDict(extra="ignore")
    include_usage: bool = False


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    model: str | None = None
    messages: list[Message] = Field(min_length=1, max_length=500)
    stream: bool = False
    stream_options: StreamOptions | None = None
    tools: list[dict[str, Any]] | None = None
    tool_choice: str | dict[str, Any] | None = None

    @model_validator(mode="after")
    def _bounded(self) -> "ChatCompletionRequest":
        total = sum(len(m.content) for m in self.messages if isinstance(m.content, str))
        if total > MAX_TOTAL_CHARS:
            raise ValueError(f"messages are too long: {total} characters, max {MAX_TOTAL_CHARS}")
        return self

    def to_core(self) -> LLMRequest:
        return LLMRequest(
            messages=tuple(m.to_core() for m in self.messages),
            tools=tuple(self.tools or ()),
            tool_choice=self.tool_choice,
        )

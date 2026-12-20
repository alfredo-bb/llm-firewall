"""The public HTTP contract, kept apart from the domain so each can change on its own."""

from pydantic import BaseModel, Field

from llm_firewall.core.models import Outcome


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8_000)


class ChatResponse(BaseModel):
    request_id: str
    outcome: Outcome
    reply: str | None

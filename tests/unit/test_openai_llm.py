"""The OpenAI adapter, tested with a fake client: no network, no key, no cost.

The fake only has the one method the adapter uses. If the adapter starts calling anything else,
these tests fail, which is exactly what we want to know.
"""

from types import SimpleNamespace
from typing import Any

import pytest

from llm_firewall.adapters.openai_llm import EmptyReplyError, OpenAILLM


class FakeCompletions:
    def __init__(self, content: str | None) -> None:
        self.content = content
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> SimpleNamespace:
        self.calls.append(kwargs)
        message = SimpleNamespace(content=self.content)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


class FakeClient:
    def __init__(self, content: str | None = "hola") -> None:
        self.chat = SimpleNamespace(completions=FakeCompletions(content))
        self.closed = False

    async def close(self) -> None:
        self.closed = True


def make(
    content: str | None = "hola", system_prompt: str | None = None
) -> tuple[OpenAILLM, FakeClient]:
    client = FakeClient(content)
    return OpenAILLM(client, "test-model", system_prompt), client  # type: ignore[arg-type]


async def test_returns_the_reply_text() -> None:
    llm, client = make("¡Hola!")
    assert await llm.complete("hola") == "¡Hola!"
    [call] = client.chat.completions.calls
    assert call["model"] == "test-model"
    assert call["messages"] == [{"role": "user", "content": "hola"}]


async def test_system_prompt_goes_first() -> None:
    llm, client = make(system_prompt="Eres Don Vatio.")
    await llm.complete("hola")
    roles = [m["role"] for m in client.chat.completions.calls[0]["messages"]]
    assert roles == ["system", "user"]


@pytest.mark.parametrize("content", [None, ""])
async def test_empty_reply_is_an_error(content: str | None) -> None:
    llm, _ = make(content)
    with pytest.raises(EmptyReplyError, match="test-model"):
        await llm.complete("hola")


async def test_aclose_closes_the_client() -> None:
    llm, client = make()
    await llm.aclose()
    assert client.closed

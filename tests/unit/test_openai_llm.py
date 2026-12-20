"""The OpenAI adapter, tested with a fake client: no network, no key, no cost.

The fake only has the methods the adapter uses. If the adapter starts calling anything else,
these tests fail, which is exactly what we want to know.
"""

from collections.abc import AsyncIterator
from types import SimpleNamespace as NS
from typing import Any

import pytest

from llm_firewall.adapters.openai_llm import EmptyReplyError, OpenAILLM
from llm_firewall.core.models import ChatMessage, LLMRequest, ToolCall

USAGE = NS(prompt_tokens=12, completion_tokens=7)


def reply(content: str | None, tool_calls: list[Any] | None = None) -> NS:
    message = NS(content=content, tool_calls=tool_calls)
    return NS(
        choices=[NS(message=message, finish_reason="tool_calls" if tool_calls else "stop")],
        model="test-model-2026",
        usage=USAGE,
    )


class FakeStream:
    def __init__(self, chunks: list[NS]) -> None:
        self.chunks = chunks
        self.closed = False

    def __aiter__(self) -> AsyncIterator[NS]:
        return self._gen()

    async def _gen(self) -> AsyncIterator[NS]:
        for chunk in self.chunks:
            yield chunk

    async def close(self) -> None:
        self.closed = True


class FakeCompletions:
    def __init__(self, response: Any) -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        return self.response


class FakeClient:
    def __init__(self, response: Any) -> None:
        self.chat = NS(completions=FakeCompletions(response))
        self.closed = False

    async def close(self) -> None:
        self.closed = True


def make(response: Any, system_prompt: str | None = None) -> tuple[OpenAILLM, FakeClient]:
    client = FakeClient(response)
    return OpenAILLM(client, "test-model", system_prompt), client  # type: ignore[arg-type]


async def test_returns_text_model_and_usage() -> None:
    llm, client = make(reply("¡Hola!"))
    completion = await llm.complete(LLMRequest.from_text("hola"))
    assert completion.text == "¡Hola!"
    assert (completion.model, completion.input_tokens, completion.output_tokens) == (
        "test-model-2026",
        12,
        7,
    )
    [call] = client.chat.completions.calls
    assert call["model"] == "test-model"
    assert call["messages"] == [{"role": "user", "content": "hola"}]
    assert "tools" not in call


async def test_configured_system_prompt_goes_first() -> None:
    llm, client = make(reply("ok"), system_prompt="You are a support assistant.")
    await llm.complete(LLMRequest.from_text("hola"))
    roles = [m["role"] for m in client.chat.completions.calls[0]["messages"]]
    assert roles == ["system", "user"]


async def test_the_callers_system_prompt_wins() -> None:
    llm, client = make(reply("ok"), system_prompt="configured")
    request = LLMRequest((ChatMessage("system", "from the app"), ChatMessage("user", "hola")))
    await llm.complete(request)
    messages = client.chat.completions.calls[0]["messages"]
    assert [m["content"] for m in messages] == ["from the app", "hola"]


async def test_tools_and_tool_messages_are_mapped() -> None:
    call = NS(id="c1", type="function", function=NS(name="get_contract", arguments='{"id": 7}'))
    llm, client = make(reply(None, [call]))
    request = LLMRequest(
        messages=(
            ChatMessage("user", "mi contrato"),
            ChatMessage("assistant", None, (ToolCall("c0", "lookup", "{}"),)),
            ChatMessage("tool", "result", tool_call_id="c0"),
        ),
        tools=({"type": "function", "function": {"name": "get_contract"}},),
        tool_choice="auto",
    )
    completion = await llm.complete(request)
    assert completion.tool_calls == (ToolCall("c1", "get_contract", '{"id": 7}'),)
    assert completion.finish_reason == "tool_calls"
    sent = client.chat.completions.calls[0]
    assert sent["tools"] == [{"type": "function", "function": {"name": "get_contract"}}]
    assert sent["tool_choice"] == "auto"
    assert sent["messages"][1]["tool_calls"][0]["function"]["name"] == "lookup"
    assert sent["messages"][2] == {"role": "tool", "content": "result", "tool_call_id": "c0"}


@pytest.mark.parametrize("content", [None, ""])
async def test_empty_reply_is_an_error(content: str | None) -> None:
    llm, _ = make(reply(content))
    with pytest.raises(EmptyReplyError, match="test-model"):
        await llm.complete(LLMRequest.from_text("hola"))


def chunk(
    content: str | None = None, tool_calls: list[Any] | None = None, finish: str | None = None
) -> NS:
    delta = NS(content=content, tool_calls=tool_calls)
    return NS(choices=[NS(delta=delta, finish_reason=finish)], model="m-2026", usage=None)


async def test_stream_yields_text_then_tool_calls_and_usage() -> None:
    stream = FakeStream(
        [
            chunk("Ho"),
            chunk("la"),
            chunk(tool_calls=[NS(index=0, id="c1", function=NS(name="get_", arguments='{"i'))]),
            chunk(
                tool_calls=[NS(index=0, id=None, function=NS(name="contract", arguments='d": 7}'))]
            ),
            chunk(finish="tool_calls"),
            NS(choices=[], model="m-2026", usage=USAGE),
        ]
    )
    llm, client = make(stream)
    items = [c async for c in llm.stream(LLMRequest.from_text("hola"))]
    assert [c.text for c in items] == ["Ho", "la", ""]
    last = items[-1]
    assert last.tool_calls == (ToolCall("c1", "get_contract", '{"id": 7}'),)
    assert (last.model, last.input_tokens, last.output_tokens, last.finish_reason) == (
        "m-2026",
        12,
        7,
        "tool_calls",
    )
    assert client.chat.completions.calls[0]["stream_options"] == {"include_usage": True}
    assert stream.closed


async def test_aclose_closes_the_client() -> None:
    llm, client = make(reply("x"))
    await llm.aclose()
    assert client.closed

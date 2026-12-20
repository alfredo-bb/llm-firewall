"""LLM provider for OpenAI and any server that speaks its API (Azure OpenAI, Ollama, vLLM...).

Uses Chat Completions rather than the newer Responses API on purpose: it is the dialect that
OpenAI-compatible servers implement, so one adapter covers all of them through `base_url`.

Needs the optional extra: `pip install "llm-firewall[openai]"`.
"""

from collections.abc import AsyncIterator
from typing import Any

from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam

from llm_firewall.core.models import ChatMessage, Completion, LLMRequest, ToolCall


class EmptyReplyError(Exception):
    """The provider answered with neither text nor tool calls."""


class OpenAILLM:
    """Satisfies the `LLMProvider` protocol without importing or inheriting from it."""

    def __init__(self, client: AsyncOpenAI, model: str, system_prompt: str | None = None) -> None:
        # The client is injected, not built here: tests pass a fake, and the app shares one
        # client, with its pool of open connections, across every request.
        self._client = client
        self._model = model
        self._system_prompt = system_prompt

    async def complete(self, request: LLMRequest) -> Completion:
        response = await self._client.chat.completions.create(**self._arguments(request))
        if not response.choices:
            raise EmptyReplyError(f"model {self._model!r} returned no choices")
        choice = response.choices[0]
        tool_calls = tuple(
            ToolCall(call.id, call.function.name, call.function.arguments)
            for call in choice.message.tool_calls or ()
            if call.type == "function"
        )
        content = choice.message.content or ""
        if not content and not tool_calls:
            raise EmptyReplyError(f"model {self._model!r} returned no text")
        usage = response.usage
        return Completion(
            text=content,
            # The model that actually answered, e.g. a dated snapshot of the requested alias.
            model=response.model or self._model,
            input_tokens=usage.prompt_tokens if usage else 0,
            output_tokens=usage.completion_tokens if usage else 0,
            tool_calls=tool_calls,
            finish_reason=choice.finish_reason,
        )

    async def stream(self, request: LLMRequest) -> AsyncIterator[Completion]:
        stream = await self._client.chat.completions.create(
            **self._arguments(request), stream=True, stream_options={"include_usage": True}
        )
        # Tool calls arrive in fragments: the id and name first, the JSON arguments in pieces.
        # They are assembled here and handed over whole, in the final completion.
        calls: dict[int, dict[str, str]] = {}
        model, finish_reason, usage = self._model, None, None
        try:
            async for chunk in stream:
                model = chunk.model or model
                usage = chunk.usage or usage
                for choice in chunk.choices:
                    finish_reason = choice.finish_reason or finish_reason
                    for part in choice.delta.tool_calls or ():
                        call = calls.setdefault(part.index, {"id": "", "name": "", "arguments": ""})
                        call["id"] = part.id or call["id"]
                        if part.function:
                            call["name"] += part.function.name or ""
                            call["arguments"] += part.function.arguments or ""
                    if choice.delta.content:
                        yield Completion(choice.delta.content)
        finally:
            await stream.close()
        yield Completion(
            "",
            model,
            usage.prompt_tokens if usage else 0,
            usage.completion_tokens if usage else 0,
            tuple(ToolCall(c["id"], c["name"], c["arguments"]) for _, c in sorted(calls.items())),
            finish_reason,
        )

    async def aclose(self) -> None:
        await self._client.close()

    # --- request mapping ----------------------------------------------------------------------

    def _arguments(self, request: LLMRequest) -> dict[str, Any]:
        arguments: dict[str, Any] = {"model": self._model, "messages": self._messages(request)}
        if request.tools:
            arguments["tools"] = list(request.tools)
            if request.tool_choice is not None:
                arguments["tool_choice"] = request.tool_choice
        return arguments

    def _messages(self, request: LLMRequest) -> list[ChatCompletionMessageParam]:
        messages = [_to_openai(m) for m in request.messages]
        # The configured system prompt, unless the calling application brought its own.
        if self._system_prompt and not any(m.role == "system" for m in request.messages):
            messages.insert(0, {"role": "system", "content": self._system_prompt})
        return messages


def _to_openai(message: ChatMessage) -> ChatCompletionMessageParam:
    content = message.content or ""
    if message.role == "assistant":
        param: dict[str, Any] = {"role": "assistant", "content": message.content}
        if message.tool_calls:
            param["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {"name": call.name, "arguments": call.arguments},
                }
                for call in message.tool_calls
            ]
        return param  # type: ignore[return-value]
    if message.role == "tool":
        return {"role": "tool", "content": content, "tool_call_id": message.tool_call_id or ""}
    if message.role == "system":
        return {"role": "system", "content": content}
    return {"role": "user", "content": content}

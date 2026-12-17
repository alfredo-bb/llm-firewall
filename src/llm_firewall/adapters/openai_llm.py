"""LLM provider for OpenAI and any server that speaks its API (Azure OpenAI, Ollama, vLLM...).

Uses Chat Completions rather than the newer Responses API on purpose: it is the dialect that
OpenAI-compatible servers implement, so one adapter covers all of them through `base_url`.

Needs the optional extra: `pip install "llm-firewall[openai]"`.
"""

from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam


class EmptyReplyError(Exception):
    """The provider answered, but with no text (for example, only a refusal or a tool call)."""


class OpenAILLM:
    """Satisfies the `LLMProvider` protocol without importing or inheriting from it."""

    def __init__(self, client: AsyncOpenAI, model: str, system_prompt: str | None = None) -> None:
        # The client is injected, not built here: tests pass a fake, and the app shares one
        # client, with its pool of open connections, across every request.
        self._client = client
        self._model = model
        self._system_prompt = system_prompt

    async def complete(self, message: str) -> str:
        messages: list[ChatCompletionMessageParam] = []
        if self._system_prompt:
            messages.append({"role": "system", "content": self._system_prompt})
        messages.append({"role": "user", "content": message})

        response = await self._client.chat.completions.create(model=self._model, messages=messages)
        content = response.choices[0].message.content if response.choices else None
        if not content:
            raise EmptyReplyError(f"model {self._model!r} returned no text")
        return content

    async def aclose(self) -> None:
        await self._client.close()

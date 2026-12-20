import hashlib
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient

from llm_firewall.api.app import create_app
from llm_firewall.config import FirewallConfig, Settings
from llm_firewall.core.models import Completion, LLMRequest, SecurityEvent

API_KEY = "test-key"


class SpyLLM:
    """Returns what it is told to and remembers whether it was called."""

    def __init__(self, reply: str = "ok", error: Exception | None = None) -> None:
        self.reply, self.error = reply, error
        self.calls: list[str] = []
        self.requests: list[LLMRequest] = []

    async def complete(self, request: LLMRequest) -> Completion:
        self.calls.append(request.messages[-1].content or "")
        self.requests.append(request)
        if self.error:
            raise self.error
        return Completion(self.reply, "spy-model", input_tokens=10, output_tokens=5)

    async def stream(self, request: LLMRequest) -> AsyncIterator[Completion]:
        self.calls.append(request.messages[-1].content or "")
        self.requests.append(request)
        if self.error:
            raise self.error
        for start in range(0, len(self.reply), 4):
            yield Completion(self.reply[start : start + 4])
        yield Completion("", "spy-model", 10, 5, finish_reason="stop")


class SpySink:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def record(self, event: SecurityEvent) -> None:
        self.events.append(event)


@pytest.fixture
def sink() -> SpySink:
    return SpySink()


@pytest.fixture
def make_client(sink: SpySink) -> Callable[..., TestClient]:
    def factory(**overrides: Any) -> TestClient:
        settings = Settings(
            _env_file=None,
            api_key_hashes={"acme": hashlib.sha256(API_KEY.encode()).hexdigest()},
        )
        # An explicit config keeps the tests independent of whatever firewall.yaml says.
        config = FirewallConfig(packs=["universal", "es", "es_energy"])
        app = create_app(settings, **{"sink": sink, "config": config, **overrides})
        # Return the 500 response, as a real client would see it, instead of raising.
        return TestClient(app, raise_server_exceptions=False, headers={"X-API-Key": API_KEY})

    return factory

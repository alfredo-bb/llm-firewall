"""Composition root: the only place that knows which concrete classes are in use."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from fastapi import FastAPI, Request

from llm_firewall.adapters.fake_llm import FakeLLM
from llm_firewall.adapters.logging_sink import LoggingSink
from llm_firewall.adapters.sinks import BlockSpikeAlert, MultiSink
from llm_firewall.adapters.stats import LiveStats
from llm_firewall.api import admin, dashboard_routes, errors, openai_proxy
from llm_firewall.api.auth import ClientId
from llm_firewall.api.middleware import RequestIdMiddleware
from llm_firewall.api.schemas import ChatRequest, ChatResponse
from llm_firewall.config import (
    FirewallConfig,
    Settings,
    build_pii_guard,
    build_tool_guard,
    load_config,
)
from llm_firewall.core.firewall import Firewall
from llm_firewall.core.ports import EventSink, InputGuard, LLMProvider, OutputGuard, ToolGuard
from llm_firewall.guards.injection import HeuristicInjectionGuard

if TYPE_CHECKING:  # imported only for type hints: the packages are optional at runtime
    from langfuse import Langfuse

    from llm_firewall.adapters.langfuse_history import LangfuseHistory


def create_app(
    settings: Settings | None = None,
    *,
    config: FirewallConfig | None = None,
    llm: LLMProvider | None = None,
    input_guard: InputGuard | None = None,
    output_guard: OutputGuard | None = None,
    tool_guard: ToolGuard | None = None,
    sink: EventSink | None = None,
) -> FastAPI:
    """Build the app. Tests pass fakes here; production passes nothing."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    settings = settings or Settings()
    # The YAML is read once and feeds both guards. Tests that inject a guard skip the file.
    if config is None and (output_guard is None or tool_guard is None):
        config = load_config(settings.config_path) if output_guard is None else FirewallConfig()
    if output_guard is None:
        assert config is not None  # noqa: S101 - set just above
        output_guard = build_pii_guard(config)
    if tool_guard is None:
        tool_guard = build_tool_guard(config or FirewallConfig())

    if llm is None:
        llm = build_llm(settings)
    stats = LiveStats()
    langfuse = build_langfuse(settings)
    if sink is None:
        sink = build_sink(settings, stats, langfuse)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield  # the app serves requests here
        # On shutdown, close the provider's open connections instead of leaving them to the OS.
        close = getattr(llm, "aclose", None)
        if close is not None:
            await close()
        # Flushing events is blocking network I/O: run it in a thread, not in the event loop.
        flush = getattr(sink, "close", None)
        if flush is not None:
            await asyncio.to_thread(flush)

    app = FastAPI(title="LLM Firewall", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.stats = stats
    app.state.history = build_history(settings, langfuse)
    app.state.firewall = Firewall(
        llm=llm,
        input_guard=input_guard or HeuristicInjectionGuard(),
        output_guard=output_guard,
        sink=sink,
        llm_timeout_s=settings.llm_timeout_s,
        stream_holdback_chars=settings.stream_holdback_chars,
        tool_guard=tool_guard,
    )
    app.add_middleware(RequestIdMiddleware)
    errors.install(app)
    app.include_router(openai_proxy.router)
    app.include_router(admin.router)
    app.include_router(dashboard_routes.router)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/chat")
    async def chat(body: ChatRequest, client_id: ClientId, request: Request) -> ChatResponse:
        firewall: Firewall = request.app.state.firewall
        request_id: str = request.state.request_id
        result = await firewall.run(body.message, request_id=request_id, client_id=client_id)
        return ChatResponse(request_id=request_id, outcome=result.outcome, reply=result.reply)

    return app


def build_llm(settings: Settings) -> LLMProvider:
    """Pick the provider from the settings. Imported lazily, so the OpenAI SDK is only needed
    by those who use it."""
    if settings.llm_provider == "fake":
        return FakeLLM()

    from openai import AsyncOpenAI

    from llm_firewall.adapters.openai_llm import OpenAILLM

    assert settings.openai_api_key is not None  # noqa: S101 - guaranteed by Settings
    assert settings.openai_model is not None  # noqa: S101
    client = AsyncOpenAI(
        api_key=settings.openai_api_key.get_secret_value(),
        base_url=settings.openai_base_url,
        # The firewall already enforces llm_timeout_s around the whole call. This inner limit
        # stops a single attempt from using it all, so the one retry still has time to run.
        timeout=settings.llm_timeout_s / 2,
        max_retries=1,
    )
    return OpenAILLM(client, settings.openai_model, settings.system_prompt)


def build_langfuse(settings: Settings) -> "Langfuse | None":
    """One Langfuse client for the whole app: the sink writes with it, the history reads."""
    if not settings.langfuse_enabled:
        return None
    from langfuse import Langfuse

    assert settings.langfuse_secret_key is not None  # noqa: S101 - checked by Settings
    return Langfuse(
        public_key=settings.langfuse_public_key,
        secret_key=settings.langfuse_secret_key.get_secret_value(),
        base_url=settings.langfuse_base_url,
        environment=settings.langfuse_environment,
    )


def build_history(settings: Settings, langfuse: "Langfuse | None") -> "LangfuseHistory | None":
    if langfuse is None:
        return None
    from llm_firewall.adapters.langfuse_history import LangfuseHistory

    return LangfuseHistory(langfuse.api.metrics, clients=settings.api_key_hashes)


def build_sink(
    settings: Settings, stats: LiveStats | None = None, langfuse: "Langfuse | None" = None
) -> EventSink:
    """Logs and alerts always; live stats for the dashboard; Langfuse when configured."""
    sinks: list[EventSink] = [
        LoggingSink(),
        BlockSpikeAlert(
            settings.alert_block_threshold,
            settings.alert_window_s,
            on_alert=stats.add_alert if stats else None,
        ),
    ]
    if stats is not None:
        sinks.append(stats)
    if langfuse is not None:
        from llm_firewall.adapters.langfuse_sink import LangfuseSink

        sinks.append(LangfuseSink(langfuse))
    return MultiSink(sinks)

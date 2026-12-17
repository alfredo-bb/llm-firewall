"""Composition root: the only place that knows which concrete classes are in use."""

import logging

from fastapi import FastAPI, Request

from llm_firewall.adapters.fake_llm import FakeLLM
from llm_firewall.adapters.logging_sink import LoggingSink
from llm_firewall.api import errors
from llm_firewall.api.auth import ClientId
from llm_firewall.api.middleware import RequestIdMiddleware
from llm_firewall.api.schemas import ChatRequest, ChatResponse
from llm_firewall.config import Settings
from llm_firewall.core.firewall import Firewall
from llm_firewall.core.ports import EventSink, InputGuard, LLMProvider, OutputGuard
from llm_firewall.guards.injection import HeuristicInjectionGuard
from llm_firewall.guards.pii import PiiGuard


def create_app(
    settings: Settings | None = None,
    *,
    llm: LLMProvider | None = None,
    input_guard: InputGuard | None = None,
    output_guard: OutputGuard | None = None,
    sink: EventSink | None = None,
) -> FastAPI:
    """Build the app. Tests pass fakes here; production passes nothing."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    settings = settings or Settings()

    app = FastAPI(title="LLM Firewall", version="0.1.0")
    app.state.settings = settings
    app.state.firewall = Firewall(
        llm=llm or FakeLLM(),
        input_guard=input_guard or HeuristicInjectionGuard(),
        output_guard=output_guard or PiiGuard(settings.pii_policy),
        sink=sink or LoggingSink(),
        llm_timeout_s=settings.llm_timeout_s,
    )
    app.add_middleware(RequestIdMiddleware)
    errors.install(app)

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

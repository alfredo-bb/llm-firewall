"""Translate exceptions into HTTP, in one place (RFC 9457 problem+json).

Responses carry a generic message and the request id. Details stay in the logs.
"""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from llm_firewall.core.errors import UpstreamError, UpstreamTimeoutError

logger = logging.getLogger(__name__)


_OPENAI_PATHS = ("/v1/chat/completions",)
_OPENAI_TYPES = {401: "authentication_error", 403: "permission_error", 422: "invalid_request_error"}


def _problem(request: Request, status: int, title: str, **extra: object) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "unknown")
    if request.url.path in _OPENAI_PATHS:
        # The OpenAI-compatible endpoint answers errors the way OpenAI does, so SDKs show them.
        error = {
            "message": title,
            "type": _OPENAI_TYPES.get(status, "api_error"),
            "code": status,
            "request_id": request_id,
            **extra,
        }
        return JSONResponse(
            {"error": error}, status_code=status, headers={"X-Request-ID": request_id}
        )
    return JSONResponse(
        {"title": title, "status": status, "request_id": request_id, **extra},
        status_code=status,
        media_type="application/problem+json",
        # Set here too: the 500 handler runs *outside* RequestIdMiddleware.
        headers={"X-Request-ID": request_id},
    )


async def _on_http(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, HTTPException)  # noqa: S101 - narrows the type for mypy
    return _problem(request, exc.status_code, str(exc.detail))


async def _on_validation(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)  # noqa: S101
    # FastAPI's default handler echoes the rejected input, which may contain personal data.
    errors = [{"field": ".".join(map(str, e["loc"])), "error": e["msg"]} for e in exc.errors()]
    return _problem(request, 422, "Invalid request", errors=errors)


async def _on_upstream(request: Request, exc: Exception) -> JSONResponse:
    logger.error("upstream failure", exc_info=exc)
    if isinstance(exc, UpstreamTimeoutError):
        return _problem(request, 504, "The LLM provider timed out")
    return _problem(request, 502, "The LLM provider failed")


async def _on_unexpected(request: Request, exc: Exception) -> JSONResponse:
    return _problem(request, 500, "Internal error")  # Starlette re-raises, so uvicorn logs it


def install(app: FastAPI) -> None:
    app.add_exception_handler(HTTPException, _on_http)
    app.add_exception_handler(RequestValidationError, _on_validation)
    app.add_exception_handler(UpstreamError, _on_upstream)
    app.add_exception_handler(Exception, _on_unexpected)

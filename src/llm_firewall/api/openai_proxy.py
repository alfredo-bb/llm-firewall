"""POST /v1/chat/completions: the firewall as a drop-in OpenAI endpoint.

An application that already uses an OpenAI SDK points its base URL here and uses a firewall
API key. Nothing else changes. Both modes are supported:

- `stream: false`: one JSON response.
- `stream: true`: server-sent events, each piece masked before it leaves (see core/streaming.py).

Blocked requests answer like OpenAI's own content filter: `finish_reason: "content_filter"`
and no content. Every response also carries a `firewall` object with the outcome and the
request id, which OpenAI clients ignore and your logs can use.
"""

import json
import logging
import time
from collections.abc import AsyncGenerator, AsyncIterator
from typing import Annotated, Any

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, StreamingResponse

from llm_firewall.api.auth import ClientId
from llm_firewall.api.openai_schemas import ChatCompletionRequest
from llm_firewall.core.firewall import Firewall
from llm_firewall.core.models import StreamDelta, StreamEnd, StreamItem, ToolCall

logger = logging.getLogger(__name__)
router = APIRouter(tags=["openai-compatible"])


def _tool_calls(calls: tuple[ToolCall, ...]) -> list[dict[str, Any]]:
    return [
        {
            "index": i,
            "id": c.id,
            "type": "function",
            "function": {"name": c.name, "arguments": c.arguments},
        }
        for i, c in enumerate(calls)
    ]


def _usage(input_tokens: int, output_tokens: int) -> dict[str, int]:
    return {
        "prompt_tokens": input_tokens,
        "completion_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
    }


@router.post("/v1/chat/completions", response_model=None)
async def chat_completions(
    body: ChatCompletionRequest,
    client_id: ClientId,
    request: Request,
    # Who the conversation is on behalf of, for tool-call authorization. Trusted because the
    # calling application sets it after authenticating with its own key; end users never
    # talk to the firewall directly.
    subject: Annotated[str | None, Header(alias="X-Firewall-Subject", max_length=200)] = None,
) -> JSONResponse | StreamingResponse:
    firewall: Firewall = request.app.state.firewall
    request_id: str = request.state.request_id
    head = {
        "id": f"chatcmpl-{request_id}",
        "created": int(time.time()),
        "model": body.model or "llm-firewall",
    }
    llm_request = body.to_core()

    if not body.stream:
        result = await firewall.run_chat(
            llm_request, request_id=request_id, client_id=client_id, subject=subject
        )
        message: dict[str, Any] = {"role": "assistant", "content": result.reply}
        if result.tool_calls:
            message["tool_calls"] = [
                {k: v for k, v in c.items() if k != "index"} for c in _tool_calls(result.tool_calls)
            ]
        return JSONResponse(
            {
                **head,
                "object": "chat.completion",
                "choices": [
                    {"index": 0, "message": message, "finish_reason": result.finish_reason}
                ],
                "usage": _usage(0, 0),
                "firewall": {"outcome": result.outcome.value, "request_id": request_id},
            }
        )

    items = firewall.stream_chat(
        llm_request, request_id=request_id, client_id=client_id, subject=subject
    )
    # Pull the first item before answering. Until then, failures (input blocked, provider down)
    # can still become a proper HTTP status; once the 200 is sent, they can only be events.
    first = await anext(items)
    include_usage = bool(body.stream_options and body.stream_options.include_usage)
    return StreamingResponse(
        _sse(first, items, head, request_id, include_usage),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _sse(
    first: StreamItem,
    rest: AsyncGenerator[StreamItem],
    head: dict[str, Any],
    request_id: str,
    include_usage: bool,
) -> AsyncIterator[str]:
    def event(choices: list[dict[str, Any]], **extra: Any) -> str:
        chunk = {**head, "object": "chat.completion.chunk", "choices": choices, **extra}
        return f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

    def delta(content: dict[str, Any], finish_reason: str | None = None) -> str:
        return event([{"index": 0, "delta": content, "finish_reason": finish_reason}])

    yield delta({"role": "assistant", "content": ""})
    item = first
    try:
        while True:
            if isinstance(item, StreamDelta):
                yield delta({"content": item.text})
            elif isinstance(item, StreamEnd):
                if item.tool_calls:
                    yield delta({"tool_calls": _tool_calls(item.tool_calls)})
                yield event(
                    [{"index": 0, "delta": {}, "finish_reason": item.finish_reason}],
                    firewall={"outcome": item.outcome.value, "request_id": request_id},
                )
                if include_usage:
                    yield event([], usage=_usage(item.input_tokens, item.output_tokens))
                break
            item = await anext(rest)
    except Exception:
        # Headers are gone: report the failure inside the stream, as OpenAI does.
        logger.exception("stream failed", extra={"request_id": request_id})
        error = {
            "message": "The LLM provider failed",
            "type": "api_error",
            "request_id": request_id,
        }
        yield f"data: {json.dumps({'error': error})}\n\n"
    finally:
        await rest.aclose()
    yield "data: [DONE]\n\n"

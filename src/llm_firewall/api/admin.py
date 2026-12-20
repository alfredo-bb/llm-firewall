"""Admin endpoints: what the dashboard reads. Metadata only, never prompts or replies."""

import asyncio
import logging
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, status

from llm_firewall.adapters.langfuse_history import HistoryUnavailableError, LangfuseHistory
from llm_firewall.adapters.stats import LiveStats
from llm_firewall.api.auth import AdminId

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin", tags=["admin"])


@router.get("/stats")
async def live_stats(_admin: AdminId, request: Request) -> dict[str, Any]:
    """Counters since this process started: outcomes, entities, clients, tokens, latency."""
    stats: LiveStats = request.app.state.stats
    snapshot = stats.snapshot()
    snapshot["history_available"] = request.app.state.history is not None
    return snapshot


@router.get("/history")
async def history(
    _admin: AdminId,
    request: Request,
    days: Annotated[int, Query(ge=1, le=90)] = 7,
) -> dict[str, Any]:
    """Cost, tokens and outcomes per day, by model and by client, read from Langfuse."""
    source: LangfuseHistory | None = request.app.state.history
    if source is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Langfuse is not configured")
    try:
        # The Langfuse client is synchronous: run it in a thread, never in the event loop.
        return await asyncio.to_thread(source.summary, days)
    except HistoryUnavailableError:
        logger.exception("history query failed")
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Langfuse did not answer") from None

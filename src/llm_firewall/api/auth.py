"""API key authentication, as a FastAPI dependency."""

import hashlib
import hmac
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import APIKeyHeader

from llm_firewall.config import Settings

# auto_error=False: we raise our own error, so every client error has the same shape.
_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_client(request: Request, api_key: Annotated[str | None, Depends(_header)]) -> str:
    """Return the id of the calling client, or fail with 401."""
    settings: Settings = request.app.state.settings
    digest = hashlib.sha256((api_key or "").encode()).hexdigest()
    client: str | None = None
    for client_id, expected in settings.api_key_hashes.items():
        # compare_digest takes the same time wherever the strings differ
        if hmac.compare_digest(digest, expected):
            client = client_id
    if client is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid API key")
    return client


ClientId = Annotated[str, Depends(require_client)]

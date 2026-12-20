"""API key authentication and roles, as FastAPI dependencies.

Two roles with separate keys: clients call /v1/chat, admins read /v1/admin/*. A client key must
never open the dashboard: it would show every other client's traffic.

- 401 Unauthorized: we do not know who you are (no key, or an unknown one).
- 403 Forbidden: we know who you are, and this is not for you.
"""

import hashlib
import hmac
from collections.abc import Mapping
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from llm_firewall.config import Settings

# auto_error=False: we raise our own error, so every client error has the same shape.
_header = APIKeyHeader(name="X-API-Key", auto_error=False)
# The OpenAI SDKs send their key as "Authorization: Bearer <key>". Accepting it is what lets an
# application switch to the firewall by changing nothing but its base URL.
_bearer = HTTPBearer(auto_error=False)


def _api_key(
    header: Annotated[str | None, Depends(_header)],
    bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> str | None:
    return header or (bearer.credentials if bearer else None)


def _owner(api_key: str | None, hashes: Mapping[str, str]) -> str | None:
    """Who owns this key, or None. Compares against every hash, so timing reveals nothing."""
    digest = hashlib.sha256((api_key or "").encode()).hexdigest()
    owner: str | None = None
    for name, expected in hashes.items():
        # compare_digest takes the same time wherever the strings differ
        if hmac.compare_digest(digest, expected):
            owner = name
    return owner


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def require_client(request: Request, api_key: Annotated[str | None, Depends(_api_key)]) -> str:
    """Return the id of the calling client, or fail with 401."""
    client = _owner(api_key, _settings(request).api_key_hashes)
    if client is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid API key")
    return client


def require_admin(request: Request, api_key: Annotated[str | None, Depends(_api_key)]) -> str:
    """Return the admin's name, 403 for a valid client key, 401 for anything else."""
    settings = _settings(request)
    admin = _owner(api_key, settings.admin_key_hashes)
    if admin is not None:
        return admin
    if _owner(api_key, settings.api_key_hashes) is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This key cannot access admin endpoints")
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid API key")


ClientId = Annotated[str, Depends(require_client)]
AdminId = Annotated[str, Depends(require_admin)]

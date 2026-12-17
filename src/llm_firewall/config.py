"""Settings from environment variables (or .env), validated once at startup."""

from typing import Annotated

from pydantic import Field, StringConstraints
from pydantic_settings import BaseSettings, SettingsConfigDict

from llm_firewall.core.models import Entity, PiiAction

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FIREWALL_", env_file=".env", extra="ignore")

    # client id -> SHA-256 of its API key. No default: without keys the app refuses to start.
    api_key_hashes: dict[str, Sha256Hex] = Field(min_length=1)
    pii_policy: dict[Entity, PiiAction] = Field(default_factory=dict)
    llm_timeout_s: float = Field(default=30.0, gt=0)

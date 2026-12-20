"""Configuration, in two parts with different owners:

- `Settings`: secrets and deployment values, from environment variables (or `.env`).
- `FirewallConfig`: what to detect and what to do with it, from a YAML file a company edits.

Both are validated once, at startup. A typo must stop the service from starting, not surface as
a leak in production.
"""

import importlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Literal, Self, cast

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict
from stdnum import luhn

from llm_firewall.core.errors import ConfigError
from llm_firewall.core.models import PiiAction
from llm_firewall.guards.pii import PatternDetector, PiiGuard, Validator
from llm_firewall.packs import Pack, available_packs

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
EntityName = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{1,39}$")]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FIREWALL_", env_file=".env", extra="ignore")

    # client id -> SHA-256 of its API key. No default: without keys the app refuses to start.
    api_key_hashes: dict[str, Sha256Hex] = Field(min_length=1)
    # admin name -> SHA-256 of its key. Empty: the admin endpoints and the dashboard are closed.
    admin_key_hashes: dict[str, Sha256Hex] = Field(default_factory=dict)
    config_path: Path = Path("firewall.yaml")
    llm_timeout_s: float = Field(default=30.0, gt=0)
    # Streaming: characters held back so that personal data split across chunks is seen whole.
    # Must exceed the longest entity you need to catch. More means safer and later.
    stream_holdback_chars: int = Field(default=512, ge=64)

    # Which LLM sits behind the firewall. "fake" needs no key and costs nothing.
    llm_provider: Literal["fake", "openai"] = "fake"
    # SecretStr: printing the settings, or a traceback that shows them, reveals "**********".
    openai_api_key: SecretStr | None = None
    # No default model: names change often, and a silent default is a surprise on the invoice.
    openai_model: str | None = None
    # For Azure OpenAI, Ollama, vLLM or any other server with an OpenAI-compatible API.
    openai_base_url: str | None = None
    system_prompt: str | None = None

    # Observability. Langfuse is on when both keys are set; logs and alerts are always on.
    langfuse_public_key: str | None = None
    langfuse_secret_key: SecretStr | None = None
    langfuse_base_url: str | None = None  # Langfuse Cloud when empty, or your own server
    langfuse_environment: str | None = None
    alert_block_threshold: int = Field(default=20, ge=1)
    alert_window_s: float = Field(default=300.0, gt=0)

    @model_validator(mode="after")
    def _provider_is_complete(self) -> Self:
        if self.llm_provider == "openai":
            missing = [
                name
                for name, value in (
                    ("FIREWALL_OPENAI_API_KEY", self.openai_api_key),
                    ("FIREWALL_OPENAI_MODEL", self.openai_model),
                )
                if not value
            ]
            if missing:
                raise ValueError(f"FIREWALL_LLM_PROVIDER=openai needs {', '.join(missing)}")
        shared = set(self.api_key_hashes.values()) & set(self.admin_key_hashes.values())
        if shared:
            raise ValueError("a key cannot be both a client key and an admin key")
        if (self.langfuse_public_key is None) != (self.langfuse_secret_key is None):
            raise ValueError("set both FIREWALL_LANGFUSE_PUBLIC_KEY and _SECRET_KEY, or neither")
        return self

    @property
    def langfuse_enabled(self) -> bool:
        return self.langfuse_public_key is not None


# --- validators that a YAML file may name --------------------------------------------------------

_STDNUM = re.compile(r"stdnum:((?:[a-z]{2}_?\.)?[a-z_]+)")


def resolve_validator(spec: str) -> Validator:
    """Turn 'luhn' or 'stdnum:pt.nif' into a function.

    Only these two forms are accepted. A config file must never be able to import arbitrary
    code, so 'stdnum:' only reaches modules inside the python-stdnum package.
    """
    if spec == "luhn":
        return cast(Validator, luhn.is_valid)
    match = _STDNUM.fullmatch(spec)
    if match is None:
        raise ValueError(f"unknown validator {spec!r}: use 'luhn' or 'stdnum:<module>'")
    try:
        module = importlib.import_module(f"stdnum.{match.group(1)}")
    except ModuleNotFoundError:
        raise ValueError(f"python-stdnum has no module {match.group(1)!r}") from None
    is_valid = getattr(module, "is_valid", None)
    if not callable(is_valid):
        raise ValueError(f"stdnum.{match.group(1)} has no is_valid() function")
    return cast(Validator, is_valid)


class _Strict(BaseModel):
    # extra="forbid": a misspelt key ("polcy:") is an error, not a silently ignored line.
    model_config = ConfigDict(extra="forbid", frozen=True)


class CustomDetector(_Strict):
    """An entity specific to one company, such as an employee or customer number."""

    entity: EntityName
    pattern: str
    validator: str | None = None
    case_sensitive: bool = False

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, pattern: str) -> str:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"invalid regex: {exc}") from exc
        return pattern

    @field_validator("validator")
    @classmethod
    def _resolves(cls, spec: str | None) -> str | None:
        if spec is not None:
            resolve_validator(spec)
        return spec

    def build(self) -> PatternDetector:
        flags = re.ASCII if self.case_sensitive else re.ASCII | re.IGNORECASE
        validator = resolve_validator(self.validator) if self.validator else None
        return PatternDetector(self.entity, re.compile(self.pattern, flags), validator)


class FirewallConfig(_Strict):
    packs: list[str] = Field(default_factory=lambda: ["universal"])
    default_action: PiiAction = PiiAction.MASK
    policy: dict[EntityName, PiiAction] = Field(default_factory=dict)
    custom_detectors: list[CustomDetector] = Field(default_factory=list)


def load_config(path: Path) -> FirewallConfig:
    try:
        raw = yaml.safe_load(path.read_text("utf-8")) or {}  # safe_load: data only, no objects
    except FileNotFoundError:
        raise ConfigError(f"{path}: not found. Start from one in examples/configs/") from None
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    try:
        return FirewallConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def build_pii_guard(config: FirewallConfig, packs: Mapping[str, Pack] | None = None) -> PiiGuard:
    """Assemble the output guard. Checks what each part cannot check alone."""
    packs = available_packs() if packs is None else packs
    unknown = [name for name in config.packs if name not in packs]
    if unknown:
        raise ConfigError(f"unknown packs {unknown}; installed: {sorted(packs)}")

    detectors = [d for name in config.packs for d in packs[name].detectors]
    detectors += [custom.build() for custom in config.custom_detectors]

    known = {detector.entity for detector in detectors}
    orphans = sorted(set(config.policy) - known)
    if orphans:
        # Most likely a typo, such as "US_SNN". Ignoring it would apply the default silently.
        raise ConfigError(f"policy names {orphans}, which nothing detects; known: {sorted(known)}")
    return PiiGuard(detectors, config.policy, config.default_action)

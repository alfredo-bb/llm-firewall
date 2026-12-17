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
from typing import Annotated, cast

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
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
    config_path: Path = Path("firewall.yaml")
    llm_timeout_s: float = Field(default=30.0, gt=0)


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

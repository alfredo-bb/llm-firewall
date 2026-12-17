"""Failures. Note that a *block* is not here: blocking is the firewall working as intended."""


class FirewallError(Exception):
    """Base class, so callers can catch everything we raise on purpose."""


class UpstreamError(FirewallError):
    """The LLM provider failed."""


class UpstreamTimeoutError(UpstreamError):
    """The LLM provider took too long."""


class ConfigError(FirewallError):
    """The firewall configuration is invalid. Raised at startup, never while serving."""

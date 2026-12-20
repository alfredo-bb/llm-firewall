"""How a finding is replaced in the text. One function, so every path masks the same way."""

from collections.abc import Iterable

from llm_firewall.core.models import Finding


def mask_text(text: str, findings: Iterable[Finding]) -> str:
    """Replace each finding with `[ENTITY]`. Findings must not overlap."""
    # Right to left: replacing changes the length of the text, so going the other way
    # would shift the offsets of every finding still to be replaced.
    for finding in sorted(findings, key=lambda f: f.start, reverse=True):
        text = f"{text[: finding.start]}[{finding.entity}]{text[finding.end :]}"
    return text

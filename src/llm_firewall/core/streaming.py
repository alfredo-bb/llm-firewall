"""Masking a reply that arrives in pieces.

The problem: "Su DNI es 1234" may arrive in one chunk and "5678Z" in the next. Inspecting each
chunk alone would let both halves through. So the redactor keeps the last `holdback` characters
of what it has received, and only releases text that no future chunk can still turn into
personal data:

    received:  "...hola, su DNI es 12345678Z y su móvil es 6"
                <------- released ------->|<-- held back -->

An entity no longer than the hold-back window is complete before any of its characters can be
released, so it is always seen whole. A finding that crosses the cut moves the cut to its start,
and so does a word: long values such as tokens never contain spaces, so they wait whole however
long they are (see `_word_boundary`). The price is latency: the user sees text `holdback`
characters late, and the rest at the end.
"""

from llm_firewall.core.models import Finding
from llm_firewall.core.ports import OutputGuard
from llm_firewall.core.redaction import mask_text


class StreamingRedactor:
    def __init__(self, guard: OutputGuard, holdback: int = 512) -> None:
        self._guard = guard
        self._holdback = holdback
        self._buffer = ""
        self.findings: list[Finding] = []
        self.blocked = False

    async def feed(self, text: str) -> str:
        """Add a chunk. Returns the text that is now safe to send, possibly empty."""
        self._buffer += text
        return await self._release(final=False)

    async def flush(self) -> str:
        """The stream ended: everything left is released, masked."""
        return await self._release(final=True)

    async def _release(self, *, final: bool) -> str:
        if self.blocked:
            return ""
        verdict = await self._guard.inspect(self._buffer)
        if verdict.text is None:
            # A blocked entity, even one still in the held-back part: stop before sending it.
            self.blocked = True
            self.findings.extend(verdict.findings)
            self._buffer = ""
            return ""

        cut = (
            len(self._buffer)
            if final
            else self._word_boundary(max(0, len(self._buffer) - self._holdback))
        )
        for finding in verdict.findings:
            if finding.start < cut < finding.end:
                cut = finding.start  # never release half of a finding
        released = [f for f in verdict.findings if f.end <= cut]

        out = mask_text(self._buffer[:cut], released)
        self.findings.extend(released)
        self._buffer = self._buffer[cut:]
        return out

    def _word_boundary(self, cut: int) -> int:
        """Move the cut back to the start of the word it falls in.

        The window alone is not enough for long values: a 1,000-character token would start
        leaving before its end had arrived, and so before it could be recognised. But long
        values (tokens, keys) have no spaces, and values with spaces (IBANs, phone numbers)
        are short. So a run of non-space characters is never split: it waits, whole, for the
        space that ends it, however long it is.
        """
        buffer = self._buffer
        if 0 < cut < len(buffer) and not buffer[cut - 1].isspace() and not buffer[cut].isspace():
            while cut > 0 and not buffer[cut - 1].isspace():
                cut -= 1
        return cut

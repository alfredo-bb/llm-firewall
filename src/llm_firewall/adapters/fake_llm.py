"""A stand-in LLM with invented data. Deterministic, free, and can fail on demand.

Answers in Spanish or English depending on the question, so each example config has
something to catch.
"""

import asyncio

from llm_firewall.core.models import Completion

_REPLIES = {
    # Spanish energy retailer (firewall.yaml, examples/configs/es-energy.yaml)
    "contrato": (
        "Contrato 1042, activo. Titular con DNI 12345678Z, "
        "CUPS ES1234123456789012JY, contacto 612 345 678 (ana@example.com)."
    ),
    "extranjero": "El titular tiene NIE X1234567L.",
    "factura": "La factura de marzo es de 84,20 €, cargada en ES91 2100 0418 4502 0005 1332.",
    # US startup (examples/configs/us-startup.yaml)
    "account": (
        "Account 4471 belongs to Jane Doe, SSN 536-90-4399, phone (415) 555-0132, "
        "card 4111 1111 1111 1111, email jane@example.com."
    ),
    "vendor": "Vendor Acme LLC, EIN 12-3456789, contact ops@example.com.",
    "debug": "Using key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 from server 10.0.4.17.",
}


class FakeLLM:
    async def complete(self, message: str) -> Completion:
        lowered = message.casefold()
        if "simula lento" in lowered or "simulate slow" in lowered:
            await asyncio.sleep(3600)
        text = self._reply(message)
        # Words as a stand-in for tokens, so the dashboard has something to show in demos.
        return Completion(text, "fake", len(message.split()), len(text.split()))

    def _reply(self, message: str) -> str:
        text = message.casefold()
        if "simula error" in text or "simulate error" in text:
            raise ConnectionError("fake provider is down")
        for keyword, reply in _REPLIES.items():
            if keyword in text:
                return reply
        return "Hola / Hi! Ask about a contrato, factura, account, vendor or debug."

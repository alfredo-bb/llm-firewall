"""A stand-in LLM with invented data. Deterministic, free, and can fail on demand."""

import asyncio


class FakeLLM:
    async def complete(self, message: str) -> str:
        text = message.casefold()
        if "simula error" in text:
            raise ConnectionError("fake provider is down")
        if "simula lento" in text:
            await asyncio.sleep(3600)
        if "contrato" in text:
            return (
                "Contrato 1042, activo. Titular con DNI 12345678Z, "
                "CUPS ES1234123456789012JY, contacto 612 345 678 (ana@example.com)."
            )
        if "extranjero" in text:
            return "El titular tiene NIE X1234567L."
        if "factura" in text:
            return "La factura de marzo es de 84,20 €, cargada en ES91 2100 0418 4502 0005 1332."
        return "¡Hola! Pregúntame por un contrato o una factura."

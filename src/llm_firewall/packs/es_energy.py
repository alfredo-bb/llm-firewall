"""Spanish energy sector: the CUPS, the code of every electricity and gas supply point."""

import random

from stdnum.es import cups

from llm_firewall.guards.pii import PatternDetector
from llm_firewall.packs._text import START, ci, digits, groups
from llm_firewall.packs.base import Pack

DETECTORS = (
    # No checksum on purpose: "ES + 16 digits + 2 letters" is so specific that a false positive is
    # very unlikely, while an LLM that garbles the control letters would otherwise leak the rest.
    PatternDetector("ES_CUPS", ci(START + r"ES[\s-]?(?:\d[\s-]?){16}[A-Z]{2}(?:\d[A-Z])?")),
)


def make_cups(rng: random.Random) -> str:
    number = "ES" + rng.choice(["0021", "0022", "0031", "0026", "0390", "0230"]) + digits(rng, 12)
    return number + cups.calc_check_digits(number)


def _cups(rng: random.Random) -> str:
    v = make_cups(rng)
    return rng.choice(
        [
            v,
            f"{v[:2]} {v[2:6]}-{v[6:18]}-{v[18:]}",
            f"{v[:2]} {v[2:6]} {groups(v[6:18], 4, ' ')} {v[18:]}",
            v + "0F",  # optional "punto frontera" suffix, only written compact
        ]
    )


PACK = Pack(
    name="es_energy",
    layer="sector",
    description="Spanish electricity and gas: CUPS supply point codes.",
    detectors=DETECTORS,
    samplers={"ES_CUPS": _cups},
    negatives={
        "contract": lambda r: f"Contrato {r.choice('6789')}{digits(r, 11)} activo desde 2025.",
        "consumption": lambda r: (
            f"Consumo de {r.randrange(80, 900)} kWh del 01/0{r.randrange(1, 9)}/2026."
        ),
        "power": lambda r: f"Potencia contratada: {r.randrange(2, 15)},{digits(r, 2)} kW.",
        "price": lambda r: f"Precio del término de energía: 0,{digits(r, 6)} €/kWh.",
        "meter": lambda r: f"Lectura del contador: {digits(r, 6)} (estimada).",
        "tariff": lambda r: (
            f"Tarifa 2.0TD con {r.randrange(2, 4)} periodos y P1 de {r.randrange(3, 9)} kW."
        ),
    },
    templates=("El punto de suministro es {}.", "CUPS: {}", "Alta solicitada para el {}."),
)

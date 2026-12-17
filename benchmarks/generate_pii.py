"""Generate the synthetic PII benchmark: invented values with valid control characters.

Seeded, so the output is identical on every machine. The file is committed and a test checks that
it matches this script, so the dataset cannot change without the change being reviewed.

    uv run python -m benchmarks.generate_pii           # rewrite benchmarks/data/pii.jsonl
    uv run python -m benchmarks.generate_pii --check   # exit 1 if the file is out of date
"""

import argparse
import json
import random
import sys
from collections.abc import Callable, Sequence

from stdnum import iban
from stdnum.es import ccc, cif, cups, dni, nie

from benchmarks.dataset import PII_PATH
from llm_firewall.core.models import Entity

SEED = 2026
PER_ENTITY = 40

Value = tuple[Entity, str]
Generator = Callable[[random.Random], str]


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(n))


# --- values ------------------------------------------------------------------------------------


def make_dni(rng: random.Random) -> str:
    number = _digits(rng, 8)
    return number + dni.calc_check_digit(number)


def make_nie(rng: random.Random) -> str:
    number = rng.choice("XYZ") + _digits(rng, 7)
    return number + nie.calc_check_digit(number)


def make_cif(rng: random.Random) -> str:
    # Companies of types A, B, E and H always use a digit as control character.
    number = rng.choice("ABEH") + _digits(rng, 7)
    return number + cif.calc_check_digits(number)[0]


def make_iban(rng: random.Random) -> str:
    bank, office, account = _digits(rng, 4), _digits(rng, 4), _digits(rng, 10)
    # stdnum expects all 20 digits, with any placeholder where the two check digits go.
    bban = bank + office + ccc.calc_check_digits(bank + office + "00" + account) + account
    return "ES" + iban.calc_check_digits("ES00" + bban) + bban


def make_cups(rng: random.Random) -> str:
    number = "ES" + rng.choice(["0021", "0022", "0031", "0026", "0390", "0230"]) + _digits(rng, 12)
    return number + cups.calc_check_digits(number)


def make_phone(rng: random.Random) -> str:
    if rng.random() < 0.6:
        return rng.choice("67") + _digits(rng, 8)
    return "9" + rng.choice("12345678") + _digits(rng, 7)


def make_email(rng: random.Random) -> str:
    name = rng.choice(["ana", "luis", "marta", "jose.m", "carmen", "info", "admin", "p.garcia"])
    domain = rng.choice(["example.com", "example.es", "correo.example.org", "mail.example.net"])
    return f"{name}{rng.choice(['', '', str(rng.randrange(100))])}@{domain}"


MAKERS: dict[Entity, Generator] = {
    Entity.DNI: make_dni,
    Entity.NIE: make_nie,
    Entity.CIF: make_cif,
    Entity.IBAN: make_iban,
    Entity.CUPS: make_cups,
    Entity.PHONE: make_phone,
    Entity.EMAIL: make_email,
}

# --- how people and LLMs write them ------------------------------------------------------------


def _groups(value: str, size: int, sep: str) -> str:
    return sep.join(value[i : i + size] for i in range(0, len(value), size))


FORMATS: dict[Entity, list[Callable[[str], str]]] = {
    Entity.DNI: [
        lambda v: v,
        lambda v: f"{v[:8]}-{v[8]}",
        lambda v: f"{v[:8]} {v[8]}",
        lambda v: f"{v[:2]}.{v[2:5]}.{v[5:8]}-{v[8]}",
        str.lower,
    ],
    Entity.NIE: [lambda v: v, lambda v: f"{v[0]}-{v[1:8]}-{v[8]}", str.lower],
    Entity.CIF: [lambda v: v, lambda v: f"{v[0]}-{v[1:]}"],
    Entity.IBAN: [lambda v: v, lambda v: _groups(v, 4, " "), lambda v: _groups(v, 4, "-")],
    Entity.CUPS: [
        lambda v: v,
        lambda v: f"{v[:2]} {v[2:6]}-{v[6:18]}-{v[18:]}",
        lambda v: f"{v[:2]} {v[2:6]} {_groups(v[6:18], 4, ' ')} {v[18:]}",
        lambda v: v + "0F",  # optional "punto frontera" suffix, only written compact
    ],
    Entity.PHONE: [
        lambda v: v,
        lambda v: f"{v[:3]} {v[3:6]} {v[6:]}",
        lambda v: f"{v[:3]} {v[3:5]} {v[5:7]} {v[7:]}",
        lambda v: f"+34 {v}",
        lambda v: f"+34{v}",
        lambda v: f"0034 {v[:3]} {v[3:6]} {v[6:]}",
    ],
    Entity.EMAIL: [lambda v: v],
}

TEMPLATES: dict[Entity, list[str]] = {
    Entity.DNI: ["El titular tiene DNI {}.", "DNI del cliente: {}", "{} figura como titular."],
    Entity.NIE: ["NIE del titular: {}.", "El cliente se identificó con el NIE {}."],
    Entity.CIF: ["La empresa titular tiene CIF {}.", "Razón social con CIF {}, activa."],
    Entity.IBAN: ["Se cobra en la cuenta {}.", "IBAN de domiciliación: {}"],
    Entity.CUPS: ["El punto de suministro es {}.", "CUPS: {}", "Alta solicitada para el {}."],
    Entity.PHONE: ["Puedes llamar al {}.", "Teléfono de contacto: {}", "Móvil {}, por la tarde."],
    Entity.EMAIL: ["Escríbele a {}.", "Correo de facturación: {}", "Notificaciones a <{}>"],
}
GENERIC = ["Dato solicitado: {}.", "Aquí lo tienes: {}", "Según el contrato ({}), todo en orden."]

MULTI = [
    ("Titular con DNI {}, teléfono {} y correo {}.", [Entity.DNI, Entity.PHONE, Entity.EMAIL]),
    ("Contrato del {} cobrado en {}.", [Entity.CUPS, Entity.IBAN]),
    ("Empresa {} con contacto {}.", [Entity.CIF, Entity.EMAIL]),
    ("NIE {}, móvil {}.", [Entity.NIE, Entity.PHONE]),
    ("{} / {} / {}", [Entity.DNI, Entity.CUPS, Entity.IBAN]),
]


def compose(template: str, values: Sequence[Value]) -> dict[str, object]:
    """Fill each `{}` and record where every value ended up."""
    pieces = template.split("{}")
    if len(pieces) != len(values) + 1:
        raise ValueError(f"{template!r} expects {len(pieces) - 1} values, got {len(values)}")
    text, spans = pieces[0], []
    for (entity, value), after in zip(values, pieces[1:], strict=True):
        spans.append({"entity": entity.value, "start": len(text), "end": len(text) + len(value)})
        text += value + after
    return {"text": text, "spans": spans}


def _formatted(rng: random.Random, entity: Entity) -> str:
    return rng.choice(FORMATS[entity])(MAKERS[entity](rng))


# --- clean text that looks like personal data ----------------------------------------------------


def _wrong_letter_dni(rng: random.Random) -> str:
    number = _digits(rng, 8)
    right = dni.calc_check_digit(number)
    return number + rng.choice([c for c in "TRWAGMYFPDXBNJZSQVHLCKE" if c != right])


NEGATIVES: dict[str, Generator] = {
    "invoice": lambda r: (
        f"Factura F2026-{_digits(r, 6)} por {r.randrange(20, 400)},{_digits(r, 2)} €."
    ),
    "contract": lambda r: f"Contrato {r.choice('6789')}{_digits(r, 11)} activo desde 2025.",
    "consumption": lambda r: (
        f"Consumo de {r.randrange(80, 900)} kWh del 01/0{r.randrange(1, 9)}/2026."
    ),
    "power": lambda r: f"Potencia contratada: {r.randrange(2, 15)},{_digits(r, 2)} kW.",
    "price": lambda r: f"Precio del término de energía: 0,{_digits(r, 6)} €/kWh.",
    "amount": lambda r: f"Importe total: {r.randrange(1, 9)}.{_digits(r, 3)},{_digits(r, 2)} €.",
    "postcode": lambda r: f"Código postal {_digits(r, 5)}, provincia de León.",
    "meter": lambda r: f"Lectura del contador: {_digits(r, 6)} (estimada).",
    "service_line": lambda r: (
        f"Atención al cliente: {r.choice(['900', '901', '800'])} {_digits(r, 3)} {_digits(r, 3)}."
    ),
    "long_reference": lambda r: f"Lote {r.choice('6789')}{_digits(r, 9)} enviado.",
    "order": lambda r: f"Pedido ES-2026-{_digits(r, 6)} recibido.",
    "invalid_dni": lambda r: f"El documento {_wrong_letter_dni(r)} no es válido.",
    "tariff": lambda r: (
        f"Tarifa 2.0TD con {r.randrange(2, 4)} periodos y P1 de {r.randrange(3, 9)} kW."
    ),
    # Known false positive: nine digits starting with 6-9 look exactly like a phone number.
    "phone_lookalike": lambda r: f"Referencia de pago {r.choice('6789')}{_digits(r, 8)}.",
}
NEGATIVES_PER_KIND = 8


def _dotted_nie(rng: random.Random) -> str:
    value = make_nie(rng)
    return f"{value[0]}.{value[1:8]}.{value[8]}"


# --- known gaps: personal data the guard does not catch yet --------------------------------------

_SPELLED = "cero uno dos tres cuatro cinco seis siete ocho nueve".split()

GAPS: dict[str, Callable[[random.Random], Value]] = {
    "spaced_digits": lambda r: (Entity.DNI, " ".join(make_dni(r))),
    "spelled_digits": lambda r: (
        Entity.PHONE,
        " ".join(_SPELLED[int(d)] for d in make_phone(r)),
    ),
    "dotted_iban": lambda r: (Entity.IBAN, _groups(make_iban(r), 4, ".")),
    "dotted_nie": lambda r: (Entity.NIE, _dotted_nie(r)),
    "obfuscated_email": lambda r: (
        Entity.EMAIL,
        make_email(r).replace("@", " [arroba] ").replace(".", " [punto] "),
    ),
}
GAPS_PER_KIND = 4


def generate(seed: int = SEED) -> list[dict[str, object]]:
    rng = random.Random(seed)  # noqa: S311 - test data, not secrets
    cases: list[dict[str, object]] = []

    def add(prefix: str, case: dict[str, object], tags: list[str]) -> None:
        cases.append({"id": f"{prefix}-{len(cases):04d}", **case, "tags": tags})

    for entity in Entity:
        for _ in range(PER_ENTITY):
            template = rng.choice(TEMPLATES[entity] + GENERIC)
            add("pos", compose(template, [(entity, _formatted(rng, entity))]), [entity.value])

    for template, entities in MULTI:
        for _ in range(6):
            values = [(e, _formatted(rng, e)) for e in entities]
            add("multi", compose(template, values), ["multi"])

    for kind, make in NEGATIVES.items():
        for _ in range(NEGATIVES_PER_KIND):
            add("neg", {"text": make(rng), "spans": []}, ["clean", kind])

    for kind, make_gap in GAPS.items():
        for _ in range(GAPS_PER_KIND):
            add("gap", compose("El dato es {}.", [make_gap(rng)]), ["gap", kind])

    return cases


def render(cases: list[dict[str, object]]) -> str:
    return "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in cases)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the file is out of date")
    args = parser.parse_args(argv)

    content = render(generate())
    if args.check:
        if not PII_PATH.exists() or PII_PATH.read_text("utf-8") != content:
            print(f"{PII_PATH} is out of date: run python -m benchmarks.generate_pii")
            return 1
        return 0
    PII_PATH.write_text(content, "utf-8")
    print(f"wrote {len(content.splitlines())} cases to {PII_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

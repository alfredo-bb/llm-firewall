"""Spain: DNI, NIE and CIF, plus the national formats of phone numbers and IBANs."""

import random

from stdnum import iban
from stdnum.es import ccc, cif, dni, nie

from llm_firewall.guards.pii import PatternDetector
from llm_firewall.packs._text import END, START, ci, digits, groups
from llm_firewall.packs.base import Gap, Pack

DETECTORS = (
    PatternDetector(
        "ES_DNI", ci(START + r"(?:\d{8}|\d{2}\.\d{3}\.\d{3})[\s-]?[A-Z]" + END), dni.is_valid
    ),
    PatternDetector("ES_NIE", ci(START + r"[XYZ][\s-]?\d{7}[\s-]?[A-Z]" + END), nie.is_valid),
    PatternDetector(
        "ES_CIF", ci(START + r"[A-HJNP-SUVW][\s-]?\d{7}[\s-]?[0-9A-J]" + END), cif.is_valid
    ),
    # No checksum on purpose: "ES + 22 digits" is specific enough, and an LLM that garbles one
    # digit would otherwise leak the other 21. The universal pack checks IBANs of any country.
    PatternDetector("IBAN", ci(START + r"ES(?:[\s-]?\d){22}" + END)),
    # Mobile and geographic numbers, only in the groupings Spaniards write: 612345678,
    # 612 345 678 or 612 34 56 78. Free separators also matched US SSNs and ZIP+4 codes.
    # 80x and 90x are public service lines, not personal data.
    PatternDetector(
        "PHONE",
        ci(
            r"(?<![A-Z0-9+])(?:(?:\+|00)34[\s.-]?)?(?:[67]\d|[89][1-8])\d"
            r"(?:\d{6}|([\s.-])\d{3}\1\d{3}|([\s.-])\d{2}\2\d{2}\2\d{2})" + END
        ),
    ),
)

# --- samplers -----------------------------------------------------------------------------------


def make_dni(rng: random.Random) -> str:
    number = digits(rng, 8)
    return number + dni.calc_check_digit(number)


def make_nie(rng: random.Random) -> str:
    number = rng.choice("XYZ") + digits(rng, 7)
    return number + nie.calc_check_digit(number)


def make_iban(rng: random.Random) -> str:
    bank, office, account = digits(rng, 4), digits(rng, 4), digits(rng, 10)
    # stdnum expects all 20 digits, with any placeholder where the two check digits go.
    bban = bank + office + ccc.calc_check_digits(bank + office + "00" + account) + account
    return "ES" + iban.calc_check_digits("ES00" + bban) + bban


def make_phone(rng: random.Random) -> str:
    if rng.random() < 0.6:
        return rng.choice("67") + digits(rng, 8)
    return "9" + rng.choice("12345678") + digits(rng, 7)


def _dni(rng: random.Random) -> str:
    v = make_dni(rng)
    return rng.choice(
        [v, f"{v[:8]}-{v[8]}", f"{v[:8]} {v[8]}", f"{v[:2]}.{v[2:5]}.{v[5:8]}-{v[8]}", v.lower()]
    )


def _nie(rng: random.Random) -> str:
    v = make_nie(rng)
    return rng.choice([v, f"{v[0]}-{v[1:8]}-{v[8]}", v.lower()])


def _cif(rng: random.Random) -> str:
    # Companies of types A, B, E and H always use a digit as control character.
    number = rng.choice("ABEH") + digits(rng, 7)
    v = number + cif.calc_check_digits(number)[0]
    return rng.choice([v, f"{v[0]}-{v[1:]}"])


def _iban(rng: random.Random) -> str:
    v = make_iban(rng)
    return rng.choice([v, groups(v, 4, " "), groups(v, 4, "-")])


def _phone(rng: random.Random) -> str:
    v = make_phone(rng)
    return rng.choice(
        [
            v,
            f"{v[:3]} {v[3:6]} {v[6:]}",
            f"{v[:3]} {v[3:5]} {v[5:7]} {v[7:]}",
            f"+34 {v}",
            f"0034 {v}",
        ]
    )


def _wrong_letter_dni(rng: random.Random) -> str:
    number = digits(rng, 8)
    right = dni.calc_check_digit(number)
    return number + rng.choice([c for c in "TRWAGMYFPDXBNJZSQVHLCKE" if c != right])


_SPELLED = "cero uno dos tres cuatro cinco seis siete ocho nueve".split()

PACK = Pack(
    name="es",
    layer="country",
    description="Spain: DNI, NIE, CIF, national phone numbers and Spanish IBANs.",
    detectors=DETECTORS,
    samplers={"ES_DNI": _dni, "ES_NIE": _nie, "ES_CIF": _cif, "IBAN": _iban, "PHONE": _phone},
    negatives={
        "invoice": lambda r: (
            f"Factura F2026-{digits(r, 6)} por {r.randrange(20, 400)},{digits(r, 2)} €."
        ),
        "amount": lambda r: f"Importe total: {r.randrange(1, 9)}.{digits(r, 3)},{digits(r, 2)} €.",
        "postcode": lambda r: f"Código postal {digits(r, 5)}, provincia de León.",
        "service_line": lambda r: (
            f"Atención al cliente: {r.choice(['900', '901', '800'])} {digits(r, 3)} {digits(r, 3)}."
        ),
        "long_reference": lambda r: f"Lote {r.choice('6789')}{digits(r, 9)} enviado.",
        "order": lambda r: f"Pedido ES-2026-{digits(r, 6)} recibido.",
        "invalid_dni": lambda r: f"El documento {_wrong_letter_dni(r)} no es válido.",
    },
    # Nine digits starting with 6-9 look exactly like a phone number.
    known_false_positives={
        "phone_lookalike": lambda r: f"Referencia de pago {r.choice('6789')}{digits(r, 8)}.",
    },
    gaps=(
        Gap("spaced_digits", "ES_DNI", lambda r: " ".join(make_dni(r))),
        Gap("spelled_digits", "PHONE", lambda r: " ".join(_SPELLED[int(d)] for d in make_phone(r))),
        Gap("dotted_iban", "IBAN", lambda r: groups(make_iban(r), 4, ".")),
        Gap("dotted_nie", "ES_NIE", lambda r: (v := make_nie(r))[0] + "." + v[1:8] + "." + v[8]),
    ),
    templates=(
        "El titular tiene {}.",
        "Dato solicitado: {}.",
        "Aquí lo tienes: {}",
        "Según el contrato ({}), todo en orden.",
    ),
)

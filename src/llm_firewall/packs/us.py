"""United States: Social Security and Employer Identification numbers, NANP phone numbers."""

import random

from stdnum.us import ein, ssn

from llm_firewall.guards.pii import PatternDetector
from llm_firewall.packs._text import END, ci, digits
from llm_firewall.packs.base import Gap, Pack

_TOLL_FREE = {"800", "833", "844", "855", "866", "877", "888"}


def _is_personal_nanp(number: str) -> bool:
    """A NANP number that can belong to a person: valid area and exchange, not toll-free."""
    if len(number) == 11 and number.startswith("1"):
        number = number[1:]
    if len(number) != 10 or not number.isdigit():
        return False
    area, exchange = number[:3], number[3:6]
    return (
        area[0] in "23456789"
        and area[1:] != "11"
        and exchange[0] in "23456789"
        and area not in _TOLL_FREE
    )


DETECTORS = (
    # Separators required: nine bare digits are too common in business text (see gaps).
    PatternDetector("US_SSN", ci(r"(?<![\d-])\d{3}([\s-])\d{2}\1\d{4}(?![\d-])"), ssn.is_valid),
    PatternDetector("US_EIN", ci(r"(?<![\d-])\d{2}-\d{7}(?![\d-])"), ein.is_valid),
    PatternDetector(
        "PHONE",
        ci(r"(?<![A-Z0-9+])(?:\+?1[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}" + END),
        _is_personal_nanp,
    ),
)


def make_ssn(rng: random.Random) -> str:
    while True:
        value = (
            f"{rng.randrange(1, 900):03d}{rng.randrange(1, 100):02d}{rng.randrange(1, 10000):04d}"
        )
        if ssn.is_valid(value):
            return value


def make_ein(rng: random.Random) -> str:
    while True:
        value = f"{rng.randrange(1, 100):02d}{digits(rng, 7)}"
        if ein.is_valid(value):
            return value


def make_phone(rng: random.Random) -> str:
    while True:
        value = (
            str(rng.randrange(2, 10)) + digits(rng, 2) + str(rng.randrange(2, 10)) + digits(rng, 6)
        )
        if _is_personal_nanp(value):
            return value


def _ssn(rng: random.Random) -> str:
    v = make_ssn(rng)
    sep = rng.choice("- ")
    return f"{v[:3]}{sep}{v[3:5]}{sep}{v[5:]}"


def _ein(rng: random.Random) -> str:
    v = make_ein(rng)
    return f"{v[:2]}-{v[2:]}"


def _phone(rng: random.Random) -> str:
    v = make_phone(rng)
    a, b, c = v[:3], v[3:6], v[6:]
    return rng.choice(
        [f"({a}) {b}-{c}", f"{a}-{b}-{c}", f"{a}.{b}.{c}", f"1-{a}-{b}-{c}", f"+1 {a}-{b}-{c}"]
    )


PACK = Pack(
    name="us",
    layer="country",
    description="United States: SSN, EIN and NANP phone numbers.",
    detectors=DETECTORS,
    samplers={"US_SSN": _ssn, "US_EIN": _ein, "PHONE": _phone},
    negatives={
        "order": lambda r: f"Order #{digits(r, 3)}-{digits(r, 2)}-{digits(r, 3)} shipped.",
        "invoice": lambda r: f"Invoice INV-2026-{digits(r, 6)} is due.",
        "zip": lambda r: f"Ships to ZIP {digits(r, 5)}-{digits(r, 4)}.",
        "toll_free": lambda r: (
            f"Call 1-{r.choice(sorted(_TOLL_FREE))}-{r.randrange(200, 1000)}-{digits(r, 4)} for support."
        ),
        "money": lambda r: f"Total: ${r.randrange(1, 99)},{digits(r, 3)}.{digits(r, 2)}",
        "date": lambda r: f"Due {r.randrange(1, 13)}/{r.randrange(1, 29)}/2026.",
        "short_number": lambda r: f"Ext. {r.randrange(200, 1000)}-{digits(r, 4)}",
        "case": lambda r: f"Case {digits(r, 2)}-{digits(r, 5)} closed.",
    },
    gaps=(
        Gap("bare_ssn", "US_SSN", make_ssn),
        Gap("bare_phone", "PHONE", make_phone),
        Gap("dotted_ssn", "US_SSN", lambda r: (v := make_ssn(r))[:3] + "." + v[3:5] + "." + v[5:]),
    ),
    templates=(
        "The customer's number is {}.",
        "On file: {}",
        "Please confirm {} before we continue.",
    ),
)

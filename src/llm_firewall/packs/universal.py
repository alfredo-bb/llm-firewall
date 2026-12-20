"""Universal: personal data and secrets that look the same in any country."""

import ipaddress
import random
import string

from stdnum import iban, luhn

from llm_firewall.guards.pii import PatternDetector
from llm_firewall.packs._text import END, START, ci, cs, digits, groups
from llm_firewall.packs.base import Gap, Pack


def _is_card(number: str) -> bool:
    return 13 <= len(number) <= 19 and luhn.is_valid(number)


def _is_international_phone(number: str) -> bool:
    return number.isdigit() and 8 <= len(number) <= 15


def _is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


DETECTORS = (
    PatternDetector(
        "EMAIL",
        ci(r"(?<![A-Z0-9._%+-])[A-Z0-9._%+-]{1,64}@[A-Z0-9-]{1,63}(?:\.[A-Z0-9-]{1,63}){1,4}"),
    ),
    # Only numbers with a country code; each country pack adds its national formats.
    PatternDetector(
        "PHONE",
        ci(r"(?<![A-Z0-9+])\+\d{1,3}(?:[\s.()-]{0,2}\d){6,13}" + END),
        _is_international_phone,
        trim_to_valid=True,  # it can run into the digits of whatever follows it
    ),
    # Only the groupings cards are printed with. Free separators would match the digits of UUIDs
    # and other references, and one random number in ten passes the Luhn check.
    PatternDetector("CREDIT_CARD", ci(START + r"[2-6]\d{12,18}" + END), _is_card),
    PatternDetector(
        "CREDIT_CARD",
        ci(START + r"[2-6]\d{3}([\s-])\d{4}\1\d{4}\1\d{4}(?:\1\d{1,3})?" + END),
        _is_card,
        # The optional last group can take the first digits of the next value
        # ("5100 0000 0000 0008 01.000.000-Y"): trimming gets the card back.
        trim_to_valid=True,
    ),
    PatternDetector("CREDIT_CARD", ci(START + r"3[47]\d{2}([\s-])\d{6}\1\d{5}" + END), _is_card),
    # Any country. The checksum is required because the shape alone is too broad.
    PatternDetector(
        "IBAN",
        ci(START + r"[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]){11,30}" + END),
        iban.is_valid,
        trim_to_valid=True,
    ),
    PatternDetector(
        "IP_ADDRESS",
        ci(r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)"),
        _is_ipv4,
        normalize=str,
    ),
    # Secrets: an LLM with tool access can echo them from configs or logs.
    PatternDetector("SECRET", cs(r"(?<![A-Za-z0-9_-])sk-(?:[a-z]+-)?[A-Za-z0-9_-]{20,}")),
    PatternDetector("SECRET", cs(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
    PatternDetector("SECRET", cs(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,}")),
    PatternDetector("SECRET", cs(r"(?<![A-Za-z0-9-])xox[abprs]-[A-Za-z0-9-]{10,}")),
    PatternDetector(
        "SECRET",
        cs(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    PatternDetector("SECRET", cs(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----")),
)

# --- samplers -----------------------------------------------------------------------------------

_B64 = string.ascii_letters + string.digits + "-_"


def _email(rng: random.Random) -> str:
    name = rng.choice(["jane", "j.smith", "maria", "ops", "billing", "li.wei", "omar"])
    domain = rng.choice(["example.com", "example.org", "mail.example.net", "example.co.uk"])
    return f"{name}{rng.choice(['', '', str(rng.randrange(100))])}@{domain}"


def _phone(rng: random.Random) -> str:
    code, size = rng.choice([("1", 10), ("44", 10), ("33", 9), ("49", 10), ("351", 9), ("52", 10)])
    number = str(rng.randrange(2, 10)) + digits(rng, size - 1)
    return rng.choice(
        [
            f"+{code}{number}",
            f"+{code} {number}",
            f"+{code} {groups(number, 3, ' ')}",
            f"+{code} ({number[:3]}) {number[3:6]}-{number[6:]}",
        ]
    )


def _card(rng: random.Random) -> str:
    prefix, length = rng.choice([("4", 16), ("51", 16), ("55", 16), ("37", 15), ("34", 15)])
    body = prefix + digits(rng, length - len(prefix) - 1)
    number = body + luhn.calc_check_digit(body)
    if length == 15:
        return rng.choice([number, f"{number[:4]} {number[4:10]} {number[10:]}"])
    return rng.choice([number, groups(number, 4, " "), groups(number, 4, "-")])


# Country, BBAN shape: "9" = digit, "A" = capital letter.
_IBAN_SHAPES = [
    ("DE", "9" * 18),
    ("GB", "AAAA" + "9" * 14),
    ("FR", "9" * 23),
    ("NL", "AAAA" + "9" * 10),
    ("IT", "A" + "9" * 22),
    ("PT", "9" * 21),
]


def _iban(rng: random.Random) -> str:
    while True:  # some countries add national check digits; retry until valid
        country, shape = rng.choice(_IBAN_SHAPES)
        bban = "".join(
            rng.choice(string.ascii_uppercase) if c == "A" else rng.choice(string.digits)
            for c in shape
        )
        value = country + iban.calc_check_digits(country + "00" + bban) + bban
        if iban.is_valid(value):
            return rng.choice([value, groups(value, 4, " ")])


def _ip(rng: random.Random) -> str:
    return ".".join(str(rng.randrange(1, 255)) for _ in range(4))


def _secret(rng: random.Random) -> str:
    def chunk(n: int) -> str:
        return "".join(rng.choice(_B64) for _ in range(n))

    return rng.choice(
        [
            "sk-" + chunk(40),
            "sk-proj-" + chunk(48),
            f"eyJ{chunk(20)}.eyJ{chunk(30)}.{chunk(40)}",
        ]
    )


PACK = Pack(
    name="universal",
    layer="universal",
    description="Email, international phone, payment card, IBAN, IPv4 and API keys or tokens.",
    detectors=DETECTORS,
    samplers={
        "EMAIL": _email,
        "PHONE": _phone,
        "CREDIT_CARD": _card,
        "IBAN": _iban,
        "IP_ADDRESS": _ip,
        "SECRET": _secret,
    },
    negatives={
        "version": lambda r: (
            f"Version {r.randrange(1, 9)}.{r.randrange(20)}.{r.randrange(40)} released."
        ),
        "short_order": lambda r: f"Order {digits(r, 4)}-{digits(r, 4)} shipped.",
        "uuid": lambda r: (
            f"Request {r.randbytes(16).hex()[:8]}-{digits(r, 4)}-4{digits(r, 3)}-a{digits(r, 3)}-{digits(r, 12)} logged."
        ),
        "timestamp": lambda r: f"Created at {r.randrange(1_600_000_000, 1_800_000_000)}.",
        "price": lambda r: f"Total: ${r.randrange(1, 9)},{digits(r, 3)}.{digits(r, 2)}",
        "url": lambda r: f"See https://example.com/docs/v{r.randrange(1, 4)}/guide",
        "hash": lambda r: f"Commit {r.randbytes(20).hex()}",
        "datetime": lambda r: (
            f"Meeting at {r.randrange(8, 19)}:30 on 2026-{r.randrange(1, 13):02d}-{r.randrange(1, 29):02d}."
        ),
        "decimal": lambda r: f"Score {r.randrange(1, 9)}.{digits(r, 5)}",
    },
    gaps=(
        Gap(
            "obfuscated_email",
            "EMAIL",
            lambda r: _email(r).replace("@", " [at] ").replace(".", " [dot] "),
        ),
        Gap("dotted_card", "CREDIT_CARD", lambda r: groups(_card(r).replace(" ", ""), 4, ".")),
    ),
)

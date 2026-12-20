"""An example third-party pack: Acme Corp's customer numbers.

Format: "ACME-" followed by 8 digits, the last one a Luhn check digit.
"""

import random

from stdnum import luhn

from llm_firewall.guards.pii import PatternDetector
from llm_firewall.packs import Pack
from llm_firewall.packs._text import END, START, ci


def _is_customer_number(value: str) -> bool:
    return luhn.is_valid(value.removeprefix("ACME"))


def _customer_number(rng: random.Random) -> str:
    body = f"{rng.randrange(10**6, 10**7)}"
    return f"ACME-{body}{luhn.calc_check_digit(body)}"


PACK = Pack(
    name="acme",
    layer="company",
    description="Acme Corp customer numbers.",
    detectors=(
        PatternDetector("ACME_CUSTOMER", ci(START + r"ACME-\d{8}" + END), _is_customer_number),
    ),
    samplers={"ACME_CUSTOMER": _customer_number},
    negatives={
        "order": lambda r: f"Order ACME-ORD-{r.randrange(10**5, 10**6)} shipped.",
        "bad_check_digit": lambda r: _customer_number(r)[:-1] + "x",
    },
    templates=("Customer {} renewed.", "Account: {}"),
)

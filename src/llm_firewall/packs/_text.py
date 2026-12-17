"""Small helpers shared by the built-in packs."""

import random
import re

# A value must not be glued to letters or digits. Accented letters count as letters too.
START = r"(?<![A-Z0-9\u00C0-\u024F])"
END = r"(?![A-Z0-9\u00C0-\u024F])"


def ci(pattern: str) -> re.Pattern[str]:
    """Case-insensitive, ASCII classes: \\d means 0-9 and nothing else."""
    return re.compile(pattern, re.IGNORECASE | re.ASCII)


def cs(pattern: str) -> re.Pattern[str]:
    """Case-sensitive, for formats where case carries meaning, such as API keys."""
    return re.compile(pattern, re.ASCII)


def digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(n))


def groups(value: str, size: int, sep: str) -> str:
    return sep.join(value[i : i + size] for i in range(0, len(value), size))

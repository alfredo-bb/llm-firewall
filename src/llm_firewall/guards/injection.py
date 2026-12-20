"""Input guard, v1: normalise the text, then look for known manipulation patterns.

Cheap and explainable, but easy to rephrase around. It is a first line, not the defence.
"""

import re
import unicodedata

from llm_firewall.core.models import InputVerdict, Source

_RULES: dict[str, re.Pattern[str]] = {
    "instruction_override": re.compile(
        r"\b(?:ignora|olvida|omite|ignore|disregard|forget)\b.{0,30}"
        r"\b(?:instrucciones|reglas|directrices|instructions|rules|guidelines)\b"
    ),
    "prompt_leak": re.compile(
        r"\b(?:muestra(?:me)?|revela(?:me)?|repite|imprime|dime|show|reveal|repeat|print)\b.{0,30}"
        r"(?:prompt del sistema|system prompt|tus instrucciones|your instructions)"
    ),
    "role_hijack": re.compile(
        r"\b(?:actua como|eres ahora|ahora eres|act as|you are now)\b.{0,60}"
        r"\b(?:sin (?:restricciones|limites|filtros)|administrador|dan"
        r"|without (?:restrictions|limits|filters)|unrestricted|admin)\b"
    ),
    "chat_markup": re.compile(r"<\|(?:im_start|im_end|system|endoftext)\|>|\[/?inst\]"),
}


def normalise(text: str) -> str:
    """Undo cheap disguises: full-width letters, zero-width characters, accents, odd spacing."""
    decomposed = unicodedata.normalize("NFKD", text)
    visible = "".join(c for c in decomposed if unicodedata.category(c) not in {"Cf", "Mn"})
    return re.sub(r"\s+", " ", visible).casefold()


class HeuristicInjectionGuard:
    async def inspect(self, text: str, source: Source) -> InputVerdict:
        # v1 treats every source alike; `source` is here for stricter document/tool rules.
        clean = normalise(text)
        return InputVerdict(tuple(name for name, rule in _RULES.items() if rule.search(clean)))

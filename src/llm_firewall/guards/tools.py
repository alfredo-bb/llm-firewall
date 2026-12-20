"""Tool-call authorization: deterministic rules on which tools an LLM may call, with what.

The LLM proposes a call, this module decides. The model cannot be talked out of a rule here,
because no model is involved: it is a comparison between the call's arguments and the identity
the application vouched for.

    tools:
      default: deny                      # tools not listed below
      rules:
        search_help_center: allow
        delete_account: deny
        get_invoices:
          require:
            - {arg: customer_id, equals: $subject}
            - {arg: limit, max: 50, optional: true}

All conditions of a rule must hold. If any call in a reply is refused, the whole reply is: a
half-executed set of calls can leave an application in a state nobody planned for.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from llm_firewall.core.models import ToolCall, ToolVerdict

SUBJECT = "$subject"
_MISSING = object()


@dataclass(frozen=True, slots=True)
class Condition:
    """One check on one argument. Unset fields are not checked."""

    arg: str  # a key, or a dotted path into nested objects: "filters.customer_id"
    equals: Any = _MISSING  # a literal, or "$subject" for the session's subject
    one_of: tuple[Any, ...] | None = None
    matches: re.Pattern[str] | None = None
    min: float | None = None
    max: float | None = None
    optional: bool = False  # absent passes; present must still satisfy the checks

    def violation(self, arguments: Mapping[str, Any], subject: str | None) -> str | None:
        """None if the condition holds, else a short reason without the argument's value."""
        value = _lookup(arguments, self.arg)
        if value is _MISSING:
            return None if self.optional else f"{self.arg} is missing"
        if self.equals is not _MISSING:
            if self.equals == SUBJECT:
                if subject is None:
                    return f"{self.arg} must match the subject, and the request has none"
                if str(value) != subject:
                    return f"{self.arg} must match the subject"
            elif value != self.equals:
                return f"{self.arg} must equal {self.equals!r}"
        if self.one_of is not None and value not in self.one_of:
            return f"{self.arg} must be one of {list(self.one_of)}"
        if self.matches is not None and not (
            isinstance(value, str) and self.matches.fullmatch(value)
        ):
            return f"{self.arg} has an unexpected format"
        if self.min is not None or self.max is not None:
            # bool is a subclass of int in Python: True must not pass as 1.
            if isinstance(value, bool) or not isinstance(value, int | float):
                return f"{self.arg} must be a number"
            if self.min is not None and value < self.min:
                return f"{self.arg} is below {self.min:g}"
            if self.max is not None and value > self.max:
                return f"{self.arg} is above {self.max:g}"
        return None


@dataclass(frozen=True, slots=True)
class ToolRule:
    allow: bool = True
    require: tuple[Condition, ...] = ()


class ToolPolicy:
    def __init__(self, rules: Mapping[str, ToolRule], default_allow: bool = False) -> None:
        self._rules = dict(rules)
        self._default_allow = default_allow

    def inspect(self, calls: tuple[ToolCall, ...], subject: str | None) -> ToolVerdict:
        denials = [reason for call in calls if (reason := self.check(call, subject))]
        return ToolVerdict(tuple(denials))

    def check(self, call: ToolCall, subject: str | None) -> str | None:
        """None if the call may run, else "tool: reason"."""
        rule = self._rules.get(call.name)
        if rule is None:
            return None if self._default_allow else f"{call.name}: not in the allowed tools"
        if not rule.allow:
            return f"{call.name}: denied"
        if not rule.require:
            return None
        try:
            arguments = json.loads(call.arguments or "{}")
        except json.JSONDecodeError:
            return f"{call.name}: arguments are not valid JSON"
        if not isinstance(arguments, dict):
            return f"{call.name}: arguments are not an object"
        for condition in rule.require:
            violation = condition.violation(arguments, subject)
            if violation:
                return f"{call.name}: {violation}"
        return None


class AllowAllTools:
    """Used when the configuration has no `tools:` section: the firewall does not manage tools."""

    def inspect(self, calls: tuple[ToolCall, ...], subject: str | None) -> ToolVerdict:
        return ToolVerdict()


def _lookup(arguments: Mapping[str, Any], path: str) -> Any:
    value: Any = arguments
    for key in path.split("."):
        if not isinstance(value, Mapping) or key not in value:
            return _MISSING
        value = value[key]
    return value

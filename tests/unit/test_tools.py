"""Tool-call authorization: the rules, one condition at a time, then whole policies."""

import json
import re

import pytest

from llm_firewall.core.models import ToolCall
from llm_firewall.guards.tools import AllowAllTools, Condition, ToolPolicy, ToolRule

SUBJECT = "C-100"


def call(name: str, **arguments: object) -> ToolCall:
    return ToolCall("c1", name, json.dumps(arguments))


@pytest.mark.parametrize(
    ("condition", "arguments", "reason"),
    [
        (Condition("customer_id", equals="$subject"), {"customer_id": "C-100"}, None),
        (
            Condition("customer_id", equals="$subject"),
            {"customer_id": "C-200"},
            "must match the subject",
        ),
        (Condition("customer_id", equals="$subject"), {}, "customer_id is missing"),
        (Condition("plan", equals="basic"), {"plan": "basic"}, None),
        (Condition("plan", equals="basic"), {"plan": "pro"}, "must equal 'basic'"),
        (Condition("region", one_of=("eu", "us")), {"region": "eu"}, None),
        (Condition("region", one_of=("eu", "us")), {"region": "cn"}, "must be one of"),
        (Condition("id", matches=re.compile(r"C-\d+")), {"id": "C-7"}, None),
        (Condition("id", matches=re.compile(r"C-\d+")), {"id": "C-7; DROP"}, "unexpected format"),
        (Condition("id", matches=re.compile(r"C-\d+")), {"id": 7}, "unexpected format"),
        (Condition("amount", min=0, max=100), {"amount": 99.5}, None),
        (Condition("amount", min=0, max=100), {"amount": 101}, "above 100"),
        (Condition("amount", min=0, max=100), {"amount": -1}, "below 0"),
        (Condition("amount", max=100), {"amount": "50"}, "must be a number"),
        (Condition("amount", max=100), {"amount": True}, "must be a number"),  # bool is an int
        (Condition("limit", max=50, optional=True), {}, None),
        (Condition("limit", max=50, optional=True), {"limit": 80}, "above 50"),
        (
            Condition("filters.customer_id", equals="$subject"),
            {"filters": {"customer_id": "C-100"}},
            None,
        ),
        (Condition("filters.customer_id", equals="$subject"), {"filters": "C-100"}, "is missing"),
    ],
)
def test_conditions(condition: Condition, arguments: dict[str, object], reason: str | None) -> None:
    violation = condition.violation(arguments, SUBJECT)
    if reason is None:
        assert violation is None
    else:
        assert violation is not None and reason in violation


def test_a_subject_rule_without_a_subject_is_refused() -> None:
    violation = Condition("customer_id", equals="$subject").violation({"customer_id": "C-1"}, None)
    assert violation is not None and "has none" in violation


def test_reasons_never_contain_argument_values() -> None:
    """Reasons go to logs and dashboards; arguments may hold personal data."""
    secret = "12345678Z"
    for condition in (
        Condition("doc", equals="$subject"),
        Condition("doc", one_of=("a",)),
        Condition("doc", matches=re.compile("x")),
        Condition("doc", max=1),
    ):
        violation = condition.violation({"doc": secret}, SUBJECT)
        assert violation is not None and secret not in violation


POLICY = ToolPolicy(
    {
        "search": ToolRule(),
        "delete_account": ToolRule(allow=False),
        "get_invoices": ToolRule(require=(Condition("customer_id", equals="$subject"),)),
    }
)


@pytest.mark.parametrize(
    ("tool_call", "reason"),
    [
        (call("search", q="tarifas"), None),
        (call("get_invoices", customer_id="C-100"), None),
        (
            call("get_invoices", customer_id="C-200"),
            "get_invoices: customer_id must match the subject",
        ),
        (call("delete_account", customer_id="C-100"), "delete_account: denied"),
        (call("unknown_tool"), "unknown_tool: not in the allowed tools"),
        (ToolCall("c", "get_invoices", "{not json"), "get_invoices: arguments are not valid JSON"),
        (ToolCall("c", "get_invoices", "[1, 2]"), "get_invoices: arguments are not an object"),
    ],
)
def test_policy(tool_call: ToolCall, reason: str | None) -> None:
    assert POLICY.check(tool_call, SUBJECT) == reason


def test_one_refused_call_refuses_the_reply() -> None:
    verdict = POLICY.inspect((call("search"), call("get_invoices", customer_id="C-200")), SUBJECT)
    assert verdict.blocked
    assert verdict.denials == ("get_invoices: customer_id must match the subject",)


def test_default_allow_lets_unlisted_tools_through() -> None:
    assert ToolPolicy({}, default_allow=True).check(call("anything"), None) is None


def test_without_a_tools_section_everything_passes() -> None:
    assert not AllowAllTools().inspect((call("delete_account"),), None).blocked

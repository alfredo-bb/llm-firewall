from pathlib import Path

import pytest

from llm_firewall.config import FirewallConfig, build_pii_guard, load_config
from llm_firewall.core.errors import ConfigError

ROOT = Path(__file__).parents[2]


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "firewall.yaml"
    path.write_text(text, "utf-8")
    return path


@pytest.mark.parametrize("path", sorted((ROOT / "examples" / "configs").glob("*.yaml")), ids=str)
def test_example_configs_load(path: Path) -> None:
    build_pii_guard(load_config(path))


def test_default_config_loads() -> None:
    build_pii_guard(load_config(ROOT / "firewall.yaml"))


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        ("packs: [universal\n", "invalid YAML"),
        ("pakcs: [universal]\n", "Extra inputs are not permitted"),
        ("policy: {EMAIL: hide}\n", "Input should be 'allow', 'mask' or 'block'"),
        ("policy: {email: mask}\n", "String should match pattern"),
        ("custom_detectors: [{entity: X_ID, pattern: '(['}]\n", "invalid regex"),
        ("custom_detectors: [{entity: X_ID, pattern: x, validator: md5}]\n", "unknown validator"),
        (
            "custom_detectors: [{entity: X_ID, pattern: x, validator: 'stdnum:xx.nope'}]\n",
            "no module",
        ),
        ("custom_detectors: [{entity: X_ID, pattern: x, validator: 'stdnum:os'}]\n", "no module"),
        ("tools: {default: maybe}\n", "Input should be 'allow' or 'deny'"),
        ("tools: {rules: {t: sometimes}}\n", "Input should be 'allow' or 'deny'"),
        ("tools: {rules: {t: {require: []}}}\n", "at least 1 item"),
        ("tools: {rules: {t: {require: [{arg: x}]}}}\n", "checks nothing"),
        ("tools: {rules: {t: {require: [{arg: x, matches: '('}]}}}\n", "invalid regex"),
        ("tools: {rules: {t: {require: [{arg: 'a..b', equals: 1}]}}}\n", "String should match"),
        (
            "tools: {rules: {t: {require: [{arg: x, eqals: 1}]}}}\n",
            "Extra inputs are not permitted",
        ),
    ],
)
def test_invalid_files_name_the_file_and_the_problem(
    tmp_path: Path, yaml_text: str, message: str
) -> None:
    path = write(tmp_path, yaml_text)
    with pytest.raises(ConfigError, match=message) as error:
        load_config(path)
    assert str(path) in str(error.value)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_unknown_pack() -> None:
    with pytest.raises(ConfigError, match=r"unknown packs \['mars'\]"):
        build_pii_guard(FirewallConfig(packs=["mars"]))


def test_policy_typo_is_caught() -> None:
    config = FirewallConfig(packs=["us"], policy={"US_SNN": "block"})  # type: ignore[dict-item]
    with pytest.raises(ConfigError, match=r"policy names \['US_SNN'\], which nothing detects"):
        build_pii_guard(config)


async def test_custom_detector_with_stdnum_validator(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        "packs: []\n"
        "custom_detectors:\n"
        "  - {entity: PT_NIF, pattern: '\\b\\d{9}\\b', validator: 'stdnum:pt.nif'}\n",
    )
    guard = build_pii_guard(load_config(path))
    assert (await guard.inspect("NIF 501964843")).text == "NIF [PT_NIF]"
    assert (await guard.inspect("NIF 501964844")).text == "NIF 501964844"  # bad checksum


async def test_custom_detector_case_sensitivity() -> None:
    config = FirewallConfig.model_validate(
        {
            "packs": [],
            "custom_detectors": [{"entity": "X_ID", "pattern": "ID-\\d+", "case_sensitive": True}],
        }
    )
    guard = build_pii_guard(config)
    assert (await guard.inspect("ID-42 id-42")).text == "[X_ID] id-42"


def test_tool_rules_from_yaml(tmp_path: Path) -> None:
    from llm_firewall.config import build_tool_guard
    from llm_firewall.core.models import ToolCall

    path = write(
        tmp_path,
        "tools:\n"
        "  rules:\n"
        "    search: allow\n"
        "    get_invoices:\n"
        "      require:\n"
        "        - {arg: customer_id, equals: $subject}\n"
        "        - {arg: limit, max: 50, optional: true}\n",
    )
    guard = build_tool_guard(load_config(path))
    ok = ToolCall("c", "get_invoices", '{"customer_id": "C-1"}')
    too_many = ToolCall("c", "get_invoices", '{"customer_id": "C-1", "limit": 500}')
    unlisted = ToolCall("c", "delete_everything", "{}")
    assert not guard.inspect((ok,), "C-1").blocked
    assert guard.inspect((too_many,), "C-1").denials == ("get_invoices: limit is above 50",)
    assert guard.inspect((unlisted,), "C-1").blocked  # default is deny

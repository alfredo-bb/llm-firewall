"""Keep the example plugin working: it is documentation, and documentation rots."""

import importlib.util
import sys
from pathlib import Path

from llm_firewall.packs import Pack
from llm_firewall.packs.testing import assert_pack_is_sound

PLUGIN = Path(__file__).parents[2] / "examples" / "plugin-pack" / "acme_pack.py"


def test_example_plugin_is_sound() -> None:
    spec = importlib.util.spec_from_file_location("acme_pack", PLUGIN)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["acme_pack"] = module
    spec.loader.exec_module(module)
    assert isinstance(module.PACK, Pack)
    assert_pack_is_sound(module.PACK)

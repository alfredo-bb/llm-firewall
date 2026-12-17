from acme_pack import PACK

from llm_firewall.packs.testing import assert_pack_is_sound


def test_acme_pack_is_sound() -> None:
    assert_pack_is_sound(PACK)

"""Packs by layer: universal -> country -> sector -> your company (in config).

Third-party packs are found through the `llm_firewall.packs` entry point group, so installing a
package is enough to make its pack available. See docs/adopting.md.
"""

from importlib.metadata import entry_points

from llm_firewall.packs.base import Gap, Layer, Pack, Sampler

__all__ = ["ENTRY_POINT_GROUP", "Gap", "Layer", "Pack", "Sampler", "available_packs"]

ENTRY_POINT_GROUP = "llm_firewall.packs"


def builtin_packs() -> dict[str, Pack]:
    from llm_firewall.packs import es, es_energy, universal, us

    return {pack.name: pack for pack in (universal.PACK, es.PACK, es_energy.PACK, us.PACK)}


def available_packs() -> dict[str, Pack]:
    """Built-in packs plus every installed plugin."""
    packs = builtin_packs()
    for entry_point in entry_points(group=ENTRY_POINT_GROUP):
        pack = entry_point.load()
        if not isinstance(pack, Pack):
            raise TypeError(
                f"entry point {entry_point.name!r} ({entry_point.value}) must point to a Pack, "
                f"not to {type(pack).__name__}"
            )
        if pack.name in packs:
            raise ValueError(f"two installed packs are called {pack.name!r}")
        packs[pack.name] = pack
    return packs

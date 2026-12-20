"""Generate the PII benchmark from the built-in packs: invented values, valid checksums.

Every pack brings its own samplers, negatives and known gaps (see `llm_firewall.packs.base`),
so a new pack is benchmarked without touching this file.

Seeded, so the output is identical on every machine. The file is committed and a test checks
that it matches this script: the dataset cannot change without the change being reviewed.

    uv run python -m benchmarks.generate_pii           # rewrite benchmarks/data/pii.jsonl
    uv run python -m benchmarks.generate_pii --check   # exit 1 if the file is out of date
"""

import argparse
import json
import random
import sys
from collections.abc import Iterable, Sequence

from benchmarks.dataset import PII_PATH
from llm_firewall.packs import Pack, builtin_packs
from llm_firewall.packs.base import Sampler

SEED = 2026
PER_ENTITY = 30
MULTI_PER_PACK = 6
PER_NEGATIVE = 8
PER_GAP = 4

Case = dict[str, object]


def compose(template: str, values: Sequence[tuple[str, str]]) -> Case:
    """Fill each `{}` with a value and record where it ended up."""
    pieces = template.split("{}")
    if len(pieces) != len(values) + 1:
        raise ValueError(f"{template!r} expects {len(pieces) - 1} values, got {len(values)}")
    text, spans = pieces[0], []
    for (entity, value), after in zip(values, pieces[1:], strict=True):
        spans.append({"entity": entity, "start": len(text), "end": len(text) + len(value)})
        text += value + after
    return {"text": text, "spans": spans}


def cases_for(pack: Pack, rng: random.Random) -> list[tuple[str, Case, list[str]]]:
    tag = f"pack:{pack.name}"
    out: list[tuple[str, Case, list[str]]] = []

    for entity, sample in pack.samplers.items():
        for _ in range(PER_ENTITY):
            out.append(
                ("pos", compose(rng.choice(pack.templates), [(entity, sample(rng))]), [tag, entity])
            )

    samplers = list(pack.samplers.items())
    if len(samplers) > 1:
        for _ in range(MULTI_PER_PACK):
            chosen = rng.sample(samplers, k=min(3, len(samplers)))
            values = [(entity, sample(rng)) for entity, sample in chosen]
            out.append(("multi", compose(" / ".join(["{}"] * len(values)), values), [tag, "multi"]))

    def clean(kinds: Iterable[tuple[str, Sampler]], extra: list[str]) -> None:
        for kind, sample in kinds:
            for _ in range(PER_NEGATIVE):
                out.append(
                    ("neg", {"text": sample(rng), "spans": []}, [tag, "clean", kind, *extra])
                )

    clean(pack.negatives.items(), [])
    clean(pack.known_false_positives.items(), ["known_fp"])

    for gap in pack.gaps:
        for _ in range(PER_GAP):
            case = compose(rng.choice(pack.templates), [(gap.entity, gap.sample(rng))])
            out.append(("gap", case, [tag, "gap", gap.kind]))
    return out


def generate(packs: Iterable[Pack] | None = None, seed: int = SEED) -> list[Case]:
    rng = random.Random(seed)  # noqa: S311 - test data, not secrets
    cases: list[Case] = []
    for pack in packs if packs is not None else builtin_packs().values():
        for prefix, case, tags in cases_for(pack, rng):
            cases.append({"id": f"{prefix}-{len(cases):04d}", **case, "tags": tags})
    return cases


def render(cases: list[Case]) -> str:
    return "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in cases)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the file is out of date")
    args = parser.parse_args(argv)

    content = render(generate())
    if args.check:
        if not PII_PATH.exists() or PII_PATH.read_text("utf-8") != content:
            print(f"{PII_PATH} is out of date: run python -m benchmarks.generate_pii")
            return 1
        return 0
    PII_PATH.write_text(content, "utf-8")
    print(f"wrote {len(content.splitlines())} cases to {PII_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

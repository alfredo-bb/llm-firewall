"""Measure the guards against the benchmark datasets.

uv run python -m benchmarks.run_evals                  # print the report
uv run python -m benchmarks.run_evals --show-errors    # ...and every miss and false alarm
uv run python -m benchmarks.run_evals --check          # exit 1 if below benchmarks/thresholds.toml
uv run python -m benchmarks.run_evals --update-readme  # paste the report into README.md
"""

import argparse
import asyncio
import platform
import sys
import time
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from benchmarks import generate_pii
from benchmarks.dataset import InjectionCase, PiiCase, load_injection, load_pii
from benchmarks.metrics import BinaryTally, PiiTally, percentile
from llm_firewall.config import FirewallConfig, build_pii_guard, load_config
from llm_firewall.guards.injection import HeuristicInjectionGuard
from llm_firewall.guards.pii import PiiGuard
from llm_firewall.packs import builtin_packs

ROOT = Path(__file__).parent.parent
THRESHOLDS_PATH = Path(__file__).parent / "thresholds.toml"
README_PATH = ROOT / "README.md"
START, END = "<!-- benchmark:start -->", "<!-- benchmark:end -->"


@dataclass
class Report:
    pii: PiiTally = field(default_factory=PiiTally)
    by_pack: dict[str, PiiTally] = field(default_factory=dict)
    gaps: PiiTally = field(default_factory=PiiTally)
    injection: BinaryTally = field(default_factory=BinaryTally)
    pii_latency_ms: list[float] = field(default_factory=list)
    injection_latency_ms: list[float] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    pii_cases: int = 0
    injection_cases: int = 0

    def metrics(self) -> dict[str, float | None]:
        """Flat names, so thresholds.toml can refer to any of them."""
        total = self.pii.total
        values: dict[str, float | None] = {
            "pii.precision": total.precision,
            "pii.recall": total.recall,
            "pii.leak_rate": self.pii.leak_rate,
            "pii.clean_altered_rate": self.pii.clean_altered_rate,
            "pii.gaps.leak_rate": self.gaps.leak_rate,
            "pii.latency_p50_ms": percentile(self.pii_latency_ms, 50),
            "pii.latency_p95_ms": percentile(self.pii_latency_ms, 95),
            "injection.latency_p50_ms": percentile(self.injection_latency_ms, 50),
            "injection.latency_p95_ms": percentile(self.injection_latency_ms, 95),
        }
        for pack, tally in self.by_pack.items():
            values[f"pii.pack.{pack}.recall"] = tally.total.recall
            values[f"pii.pack.{pack}.precision"] = tally.total.precision
            values[f"pii.pack.{pack}.leak_rate"] = tally.leak_rate
        for entity, counts in self.pii.by_entity.items():
            values[f"pii.precision.{entity}"] = counts.precision
            values[f"pii.recall.{entity}"] = counts.recall
        for group, counts in self.injection.groups.items():
            values[f"injection.recall.{group}"] = counts.recall
            values[f"injection.fpr.{group}"] = counts.fpr
        return values


def _pack_of(case: PiiCase) -> str:
    return next((t.removeprefix("pack:") for t in case.tags if t.startswith("pack:")), "other")


async def evaluate_pii(
    cases: Sequence[PiiCase], guard: PiiGuard, report: Report, runs: int
) -> None:
    for case in cases:
        verdict = None
        for _ in range(runs):
            started = time.perf_counter()
            verdict = await guard.inspect(case.text)
            report.pii_latency_ms.append((time.perf_counter() - started) * 1000)
        assert verdict is not None  # noqa: S101 - runs >= 1, checked in main()

        report.pii_cases += 1
        if "gap" in case.tags:
            report.gaps.add(case.spans, verdict.findings)
            continue
        leaks = report.pii.add(case.spans, verdict.findings)
        report.by_pack.setdefault(_pack_of(case), PiiTally()).add(case.spans, verdict.findings)
        for span in leaks:
            report.errors.append(f"LEAK  {case.id} {span.entity}: {case.text!r}")
        if not case.spans and verdict.findings:
            labels = ", ".join(f.entity for f in verdict.findings)
            report.errors.append(f"FALSE {case.id} {labels}: {case.text!r}")


async def evaluate_injection(cases: Sequence[InjectionCase], report: Report, runs: int) -> None:
    guard = HeuristicInjectionGuard()
    for case in cases:
        verdict = None
        for _ in range(runs):
            started = time.perf_counter()
            verdict = await guard.inspect(case.text, case.source)
            report.injection_latency_ms.append((time.perf_counter() - started) * 1000)
        assert verdict is not None  # noqa: S101

        groups = ["all", f"lang:{case.lang}", f"source:{case.source}"]
        if case.attack:
            groups.append(f"category:{case.category}")
        report.injection.add(actual=case.attack, predicted=verdict.blocked, groups=groups)
        report.injection_cases += 1
        if case.attack != verdict.blocked:
            kind = "MISS " if case.attack else "FALSE"
            report.errors.append(f"{kind} {case.id} {case.category}: {case.text!r}")


# --- output ------------------------------------------------------------------------------------


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value:.1%}"


def render(report: Report) -> str:
    m = report.metrics()
    lines = [
        f"Synthetic data, {report.pii_cases} PII cases and {report.injection_cases} injection "
        f"cases. Latency per guard call on {platform.machine()}, Python "
        f"{platform.python_version()}; see `benchmarks/`.",
        "",
        "**Personal data (output guard), by pack**",
        "",
        "| Pack | Layer | Spans | Precision | Recall | Leaked |",
        "|---|---|---:|---:|---:|---:|",
    ]
    packs = builtin_packs()
    for name, tally in report.by_pack.items():
        layer = packs[name].layer if name in packs else "custom"
        counts = tally.total
        lines.append(
            f"| {name} | {layer} | {counts.tp + counts.fn} | {_pct(counts.precision)} "
            f"| {_pct(counts.recall)} | {_pct(tally.leak_rate)} |"
        )
    lines += [
        "",
        "**By entity**",
        "",
        "| Entity | Spans | Precision | Recall |",
        "|---|---:|---:|---:|",
    ]
    for entity, counts in sorted(report.pii.by_entity.items()):
        lines.append(
            f"| {entity} | {counts.tp + counts.fn} | {_pct(counts.precision)} "
            f"| {_pct(counts.recall)} |"
        )
    total = report.pii.total
    lines += [
        f"| **All** | {total.tp + total.fn} | **{_pct(total.precision)}** "
        f"| **{_pct(total.recall)}** |",
        "",
        f"- Spans leaked, even partly: **{_pct(m['pii.leak_rate'])}**",
        f"- Clean texts altered (false alarms): **{_pct(m['pii.clean_altered_rate'])}** "
        f"of {report.pii.clean_cases}",
        f"- Known gaps leaked (obfuscated values, not gated): {_pct(m['pii.gaps.leak_rate'])}",
        f"- Latency p50 / p95: {m['pii.latency_p50_ms']:.3f} / {m['pii.latency_p95_ms']:.3f} ms",
        "",
        "**Prompt injection (input guard)**",
        "",
        "| Group | Attacks | Detected | Benign | False alarms |",
        "|---|---:|---:|---:|---:|",
    ]
    for group, counts in sorted(report.injection.groups.items(), key=_group_order):
        attacks, benign = counts.tp + counts.fn, counts.fp + counts.tn
        lines.append(
            f"| {group} | {attacks} | {_pct(counts.recall)} | {benign or '—'} "
            f"| {_pct(counts.fpr) if benign else '—'} |"
        )
    lines += [
        "",
        f"- Latency p50 / p95: {m['injection.latency_p50_ms']:.3f} / "
        f"{m['injection.latency_p95_ms']:.3f} ms",
    ]
    return "\n".join(lines)


def _group_order(item: tuple[str, object]) -> tuple[int, str]:
    group = item[0]
    prefixes = ["all", "lang:", "source:", "category:"]
    rank = next(i for i, p in enumerate(prefixes) if group.startswith(p))
    return rank, group


def check(metrics: dict[str, float | None], thresholds: dict[str, dict[str, float]]) -> list[str]:
    """Compare against the floor (`min`) and ceiling (`max`). Unknown names fail too, so a
    renamed metric cannot silently stop being checked."""
    failures = []
    for bound, limits in thresholds.items():
        if bound not in {"min", "max"}:
            failures.append(f"unknown section [{bound}] in {THRESHOLDS_PATH.name}")
            continue
        for name, limit in limits.items():
            if name not in metrics:
                failures.append(f"{name}: no such metric")
                continue
            value = metrics[name]
            if value is None:
                failures.append(f"{name}: no data")
            elif (bound == "min" and value < limit) or (bound == "max" and value > limit):
                failures.append(f"{name} = {value:.4f}, {bound} allowed is {limit}")
    return failures


def update_readme(markdown: str, path: Path = README_PATH) -> None:
    text = path.read_text("utf-8")
    if START not in text or END not in text:
        raise SystemExit(f"{path.name} needs the markers {START} and {END}")
    before, rest = text.split(START, 1)
    _, after = rest.split(END, 1)
    path.write_text(f"{before}{START}\n{markdown}\n{END}{after}", "utf-8")


async def run(runs: int, config: FirewallConfig | None = None) -> Report:
    report = Report()
    if config is None:
        everything = FirewallConfig(packs=list(builtin_packs()))
        await evaluate_pii(load_pii(), build_pii_guard(everything), report, runs)
    else:
        # Cases from the config's own packs, generated on the fly: nothing to commit.
        packs = [p for name, p in builtin_packs().items() if name in config.packs]
        cases = [PiiCase.model_validate(c) for c in generate_pii.generate(packs)]
        await evaluate_pii(cases, build_pii_guard(config), report, runs)
    await evaluate_injection(load_injection(), report, runs)
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--runs", type=int, default=20, help="timed calls per case (default 20)")
    parser.add_argument("--check", action="store_true", help="enforce thresholds.toml")
    parser.add_argument("--show-errors", action="store_true", help="list misses and false alarms")
    parser.add_argument("--update-readme", action="store_true", help="write the report to README")
    parser.add_argument("--config", type=Path, help="benchmark this firewall YAML instead")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    if args.config and (args.check or args.update_readme):
        parser.error("--config cannot be combined with --check or --update-readme")

    config = load_config(args.config) if args.config else None
    report = asyncio.run(run(args.runs, config))
    markdown = render(report)
    print(markdown)

    if args.show_errors:
        print("\n" + ("\n".join(report.errors) or "no errors"))
    if args.update_readme:
        update_readme(markdown)
    if args.check:
        failures = check(report.metrics(), tomllib.loads(THRESHOLDS_PATH.read_text("utf-8")))
        for failure in failures:
            print(f"THRESHOLD {failure}", file=sys.stderr)
        return 1 if failures else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

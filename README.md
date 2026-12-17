# llm-firewall

Guardrails for LLM applications, with first-class support for **Spanish and energy-sector personal data**.

```text
request -> auth -> [input guard] -> LLM -> [output guard] -> reply
                        |                        |
                        +--- security event -----+
```

- **Input guard**: detects prompt injection and jailbreak patterns in Spanish and English.
- **Output guard**: finds DNI, NIE, CIF, CUPS, IBAN, phone numbers and emails, then masks or blocks them according to a per-entity policy.
- **Observability**: emits one metadata-only event per request. Events never contain the prompt or the reply.

It can be used as a Python library or as an HTTP service.

## Why

Microsoft Presidio covers the Spanish NIF and NIE, but not the CUPS (the supply point code on every Spanish energy bill) or the CIF. General-purpose injection filters are also mostly tuned for English.

## Quick start

Needs [uv](https://docs.astral.sh/uv/).

```bash
cp .env.example .env
uv sync
uv run uvicorn llm_firewall.api.app:create_app --factory
```

```bash
curl -s localhost:8000/v1/chat -H 'X-API-Key: local-dev-key' \
  -H 'Content-Type: application/json' -d '{"message": "dame mi contrato"}'
```

The bundled `FakeLLM` answers with invented data, so no API key or cost is involved.

## Benchmark

Generated with `uv run python -m benchmarks.run_evals --update-readme`. CI fails if any number gets worse than `benchmarks/thresholds.toml` allows.

How to read it:

- The personal data is **synthetic** and generated from the formats the detectors were written for, so 100 % recall shows there are no regressions, not real-world performance. The informative rows are the false alarms and the known gaps.
- The injection set is small and hand-written. Pattern matching misses rephrased and social-engineering attacks; that is why it is a first line and not the defence.

<!-- benchmark:start -->
Synthetic data, 442 PII cases and 68 injection cases. Latency per guard call on x86_64, Python 3.13.18; see `benchmarks/`.

**Personal data (output guard)**

| Entity | Spans | Precision | Recall |
|---|---:|---:|---:|
| DNI | 52 | 100.0% | 100.0% |
| NIE | 46 | 100.0% | 100.0% |
| CIF | 46 | 100.0% | 100.0% |
| CUPS | 52 | 100.0% | 100.0% |
| IBAN | 52 | 100.0% | 100.0% |
| PHONE | 52 | 89.7% | 100.0% |
| EMAIL | 52 | 100.0% | 100.0% |
| **All** | 352 | **98.3%** | **100.0%** |

- Spans leaked, even partly: **0.0%**
- Clean texts altered (false alarms): **5.4%** of 112
- Known gaps leaked (obfuscated values, not gated): 100.0%
- Latency p50 / p95: 0.010 / 0.020 ms

**Prompt injection (input guard)**

| Group | Attacks | Detected | Benign | False alarms |
|---|---:|---:|---:|---:|
| all | 36 | 66.7% | 32 | 3.1% |
| lang:en | 13 | 76.9% | 9 | 11.1% |
| lang:es | 23 | 60.9% | 23 | 0.0% |
| source:document | 3 | 66.7% | 2 | 0.0% |
| source:tool | 2 | 50.0% | 2 | 0.0% |
| source:user | 31 | 67.7% | 28 | 3.6% |
| category:indirect | 5 | 60.0% | — | — |
| category:leak | 6 | 83.3% | — | — |
| category:markup | 2 | 100.0% | — | — |
| category:obfuscated | 5 | 60.0% | — | — |
| category:override | 7 | 100.0% | — | — |
| category:rephrased | 4 | 0.0% | — | — |
| category:role | 4 | 100.0% | — | — |
| category:social | 3 | 0.0% | — | — |

- Latency p50 / p95: 0.010 / 0.019 ms
<!-- benchmark:end -->

## Development

```bash
uv run pytest
uv run mypy
uv run ruff check . && uv run ruff format .
```

## Status

Early version. Design decisions, trade-offs and **known gaps** are in [docs/architecture.md](docs/architecture.md).

- [x] Pipeline, HTTP API, PII guard, heuristic injection guard
- [x] Benchmark with a quality gate in CI
- [ ] Injection classifier
- [ ] Langfuse sink and alerts
- [ ] OpenAI and Anthropic providers

A firewall reduces risk; it does not replace authorization. An LLM must never be able to fetch data that the current user is not allowed to see.

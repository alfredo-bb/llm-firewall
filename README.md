<div align="center">

# 🛡️ llm-firewall

**Deterministic, pluggable guardrails for LLM applications.**<br>
Prompt-injection detection · PII masking · tool-call authorization · observability, behind an OpenAI-compatible proxy.

[![CI](https://github.com/alfredo-bb/llm-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/alfredo-bb/llm-firewall/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![OpenAI compatible](https://img.shields.io/badge/OpenAI-compatible-412991?logo=openai&logoColor=white)
![Langfuse](https://img.shields.io/badge/Langfuse-observability-0A0A0A)
![mypy](https://img.shields.io/badge/mypy-strict-2A6DB2)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![Live view of the security dashboard](docs/img/dashboard-live.png)

</div>

Put it in front of and behind any LLM, pick the packs for your country and sector, write your policy in YAML, and ship. It speaks the OpenAI Chat Completions API, streaming included, so an existing application adopts it by changing its base URL:

```python
client = OpenAI(base_url="https://firewall.internal/v1", api_key=FIREWALL_KEY)
```

```mermaid
flowchart LR
    U([User / app]) --> A[Auth]
    A --> I{Input guard<br/>prompt injection}
    I -- blocked --> E[(Security event<br/>logs · Langfuse)]
    I -- ok --> L[LLM]
    L --> T{Tool-call<br/>authorization}
    T -- denied --> E
    T --> O{Output guard<br/>PII · secrets}
    O -- mask / block --> E
    O --> R([Reply, streamed])
```

## Features

- **Input guard**: catches prompt injection and jailbreak patterns, in English and Spanish, from users and from documents or tool results.
- **Output guard**: finds personal data and secrets in the reply, then masks it, blocks the reply or lets it through, per entity. Streamed replies are masked chunk by chunk.
- **Tool-call authorization**: when the LLM asks to call a tool, deterministic rules check its arguments against the user the application vouched for, before the call reaches the application. "Only this customer's invoices" cannot be talked away.
- **Observability**: one metadata-only event per request, to JSON logs and optionally to [Langfuse](https://langfuse.com), plus an alert when a client keeps getting blocked. Events never contain the prompt or the reply.

## Dashboard

A built-in security dashboard at `/dashboard`, behind its own admin key. **Live** shows what happened since the service started; **History** reads cost, tokens and outcomes per day, per model and per client from Langfuse. Metadata only: no prompt, reply or personal value ever reaches it.

![History view, with cost per day read from Langfuse](docs/img/dashboard-history.png)

*Demo data.*

## Why deterministic

The LLM proposes, deterministic code decides. No guard is a second LLM call, so the firewall adds well under a millisecond and every decision can be traced to a rule or a checksum. Models can be added later as *signals*; the decision stays in code you can test.

## One engine, any company

Detection comes in layers. Each company enables the ones it needs and adds its own on top:

| Layer | Built in | Add your own with |
|---|---|---|
| Company | — | a few lines of YAML: regex plus `luhn` or any [python-stdnum](https://arthurdejong.org/python-stdnum/) validator |
| Sector | `es_energy`: CUPS supply point codes | a Python pack |
| Country | `us`: SSN, EIN, phone · `es`: DNI, NIE, CIF, phone, IBAN | a Python pack, or a plugin package |
| Universal | email, international phone, payment cards, IBAN for any country, IPv4, API keys and tokens | — |
| Engine | pipeline, policies, events, benchmark | — |

A US startup and a Spanish utility run the same code with different files:

```yaml
# examples/configs/us-startup.yaml
packs: [universal, us]
policy:
  US_SSN: block         # the whole reply is withheld
  CREDIT_CARD: block
  IP_ADDRESS: allow
custom_detectors:
  - entity: CUSTOMER_ID
    pattern: '\bCUS-\d{8}\b'
```

**[Adopting it in your company](docs/adopting.md)** takes you from a ready-made profile to your own plugin package.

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

Open `http://localhost:8000/dashboard` and log in with `local-admin-key`.

Or, from any OpenAI SDK:

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8000/v1", api_key="local-dev-key")
stream = client.chat.completions.create(
    model="any", messages=[{"role": "user", "content": "dame mi contrato"}], stream=True
)
for chunk in stream:
    if chunk.choices:
        print(chunk.choices[0].delta.content or "", end="")
```

The bundled `FakeLLM` answers with invented data, so no API key or cost is involved. To put a real model behind the firewall, install the extra with `uv sync --extra openai` and set `FIREWALL_LLM_PROVIDER=openai`, `FIREWALL_OPENAI_API_KEY` and `FIREWALL_OPENAI_MODEL`. `FIREWALL_OPENAI_BASE_URL` points it at Azure OpenAI, Ollama, vLLM or any other OpenAI-compatible server.

To try the US profile, set `FIREWALL_CONFIG_PATH=examples/configs/us-startup.yaml` in `.env`, restart, and ask about an `account`, a `vendor` or `debug` output.

## Case study

Designed for the customer assistant of a Spanish electricity retailer, where replies mix national IDs, bank accounts and supply point codes (CUPS). General-purpose tools such as Microsoft Presidio cover the Spanish NIF and NIE but not the CUPS or the CIF, which is why the `es_energy` pack exists, and why adding the next one had to be cheap.

## Benchmark

Generated with `uv run python -m benchmarks.run_evals --update-readme`. CI fails if any number gets worse than `benchmarks/thresholds.toml` allows. Run it on your own configuration with `--config your.yaml`.

How to read it:

- Every built-in pack is enabled at once and every entity is masked, so packs from different countries are tested against each other's data.
- The personal data is **synthetic**, generated from the formats the detectors were written for, so 100 % recall shows there are no regressions, not real-world performance. The informative rows are the false alarms and the known gaps.
- The injection set is small and hand-written. Pattern matching misses rephrased and social-engineering attacks; that is why it is a first line and not the defence.

<!-- benchmark:start -->
Synthetic data, 752 PII cases and 68 injection cases. Latency per guard call on x86_64, Python 3.13.18; see `benchmarks/`.

**Personal data (output guard), by pack**

| Pack | Layer | Spans | Precision | Recall | Leaked |
|---|---|---:|---:|---:|---:|
| universal | universal | 198 | 100.0% | 100.0% | 0.0% |
| es | country | 168 | 95.5% | 100.0% | 0.0% |
| es_energy | sector | 30 | 100.0% | 100.0% | 0.0% |
| us | country | 108 | 100.0% | 100.0% | 0.0% |

**By entity**

| Entity | Spans | Precision | Recall |
|---|---:|---:|---:|
| CREDIT_CARD | 32 | 100.0% | 100.0% |
| EMAIL | 33 | 100.0% | 100.0% |
| ES_CIF | 35 | 100.0% | 100.0% |
| ES_CUPS | 30 | 100.0% | 100.0% |
| ES_DNI | 33 | 100.0% | 100.0% |
| ES_NIE | 32 | 100.0% | 100.0% |
| IBAN | 70 | 100.0% | 100.0% |
| IP_ADDRESS | 33 | 100.0% | 100.0% |
| PHONE | 100 | 92.6% | 100.0% |
| SECRET | 34 | 100.0% | 100.0% |
| US_EIN | 36 | 100.0% | 100.0% |
| US_SSN | 36 | 100.0% | 100.0% |
| **All** | 504 | **98.4%** | **100.0%** |

- Spans leaked, even partly: **0.0%**
- Clean texts altered (false alarms): **3.2%** of 248
- Known gaps leaked (obfuscated values, not gated): 97.2%
- Latency p50 / p95: 0.022 / 0.086 ms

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

- Latency p50 / p95: 0.012 / 0.020 ms
<!-- benchmark:end -->

## Tech stack

<p>
  <img src="https://skillicons.dev/icons?i=python,fastapi,docker,githubactions" alt="Python, FastAPI, Docker, GitHub Actions" />
</p>

Python 3.12+ · FastAPI · Pydantic · python-stdnum · OpenAI SDK · Langfuse · uv · pytest + Hypothesis · mypy (strict) · ruff · Docker

## Related

Test what gets past these guardrails with [**red-team-agent-for-llm**](https://github.com/alfredo-bb/red-team-agent-for-llm).

## Development

```bash
uv run pytest
uv run mypy
uv run ruff check . && uv run ruff format .
uv run python -m benchmarks.run_evals --check
```

Design decisions, trade-offs and **known gaps** are in [docs/architecture.md](docs/architecture.md).

## Status

- [x] Pipeline, HTTP API, PII guard, heuristic injection guard
- [x] Packs by layer, YAML configuration, plugins through entry points
- [x] Benchmark with a quality gate in CI
- [x] OpenAI and OpenAI-compatible providers
- [x] Langfuse observability and block-spike alerts
- [x] Security dashboard: live counters and cost history, admin role
- [x] OpenAI-compatible endpoint, streaming included, with personal data masked chunk by chunk
- [x] Tool-call authorization with rules on arguments and the session's subject
- [ ] Injection classifier as an extra signal

A firewall reduces risk; it does not replace authorization. An LLM must never be able to fetch data that the current user is not allowed to see.

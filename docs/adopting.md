# Adopting llm-firewall in your company

From a ready-made profile to your own plugin, in the order most teams need it. Each step is optional: stop when the firewall covers your data.

## 1. Start from a profile

Copy the closest file from [`examples/configs/`](../examples/configs) and point the service at it:

| Profile | For |
|---|---|
| `us-startup.yaml` | US company: SSN, EIN, phone, cards, secrets |
| `eu-saas.yaml` | European SaaS: universal and Spanish packs, Portuguese NIF without code |
| `es-energy.yaml` | Spanish electricity or gas retailer |

```bash
# .env
FIREWALL_CONFIG_PATH=config/firewall.yaml
```

The service validates the file when it starts. A typo stops it from starting, with the file name and the reason, instead of failing silently in production.

## 2. Choose your packs

| Pack | Layer | Entities |
|---|---|---|
| `universal` | universal | `EMAIL`, `PHONE` (with country code), `CREDIT_CARD`, `IBAN`, `IP_ADDRESS`, `SECRET` |
| `us` | country | `US_SSN`, `US_EIN`, `PHONE` |
| `es` | country | `ES_DNI`, `ES_NIE`, `ES_CIF`, `PHONE`, `IBAN` |
| `es_energy` | sector | `ES_CUPS` |

Several packs can find the same entity: `PHONE` comes from `universal`, `us` and `es`, each with its own formats. When two detections overlap, both are masked together and the label comes from the one confirmed by a checksum.

## 3. Write the policy

```yaml
default_action: mask      # for every entity not listed below
policy:
  US_SSN: block           # the whole reply is withheld
  IP_ADDRESS: allow       # left as is, and not reported
```

| Action | Effect |
|---|---|
| `mask` | The value is replaced with `[ENTITY]` |
| `block` | Nothing is sent. The response says `output_blocked` |
| `allow` | Left as is |

A policy line for an entity that no enabled pack detects is an error. `US_SNN: block` would otherwise fall back to the default without anyone noticing.

## 4. Add your own entities, without code

```yaml
custom_detectors:
  - entity: EMPLOYEE_ID
    pattern: '\bEMP-\d{6}\b'
  - entity: PT_NIF
    pattern: '\b\d{9}\b'
    validator: stdnum:pt.nif     # checksum: only valid numbers match
  - entity: LOYALTY_CARD
    pattern: '\b\d{16}\b'
    validator: luhn
  - entity: API_TOKEN
    pattern: 'tok_[A-Za-z0-9]{24}'
    case_sensitive: true
```

- Write regexes in **single quotes**, so YAML leaves the backslashes alone.
- `validator` accepts `luhn` or `stdnum:<module>`, where the module is any of the [python-stdnum formats](https://arthurdejong.org/python-stdnum/formats): `stdnum:br.cpf`, `stdnum:in_.aadhaar`, `stdnum:fr.nir`... Nothing else can be imported from a config file.
- A pattern with no validator should be specific. `\b\d{9}\b` alone would mask every nine-digit number.
- Avoid nested quantifiers such as `(a+)+`: they can take exponential time on some inputs.

## 5. Write a pack, when YAML is not enough

Write a pack when the validation needs code, or when you want your entities benchmarked and property-tested like the built-in ones. A pack is detectors plus the data to test them. This is the complete example plugin, [`examples/plugin-pack/acme_pack.py`](../examples/plugin-pack/acme_pack.py):

```python
PACK = Pack(
    name="acme",
    layer="company",
    description="Acme Corp customer numbers.",
    detectors=(
        PatternDetector("ACME_CUSTOMER", ci(START + r"ACME-\d{8}" + END), _is_customer_number),
    ),
    # Valid values written the way people write them. Used by every generic test.
    samplers={"ACME_CUSTOMER": _customer_number},
    # Text that looks similar and must not change.
    negatives={
        "order": lambda r: f"Order ACME-ORD-{r.randrange(10**5, 10**6)} shipped.",
        "bad_check_digit": lambda r: _customer_number(r)[:-1] + "x",
    },
    templates=("Customer {} renewed.", "Account: {}"),
)
```

Test it with one line. It checks that every sample is fully detected and every negative left alone:

```python
from llm_firewall.packs.testing import assert_pack_is_sound


def test_acme_pack_is_sound() -> None:
    assert_pack_is_sound(PACK)
```

For checks a regex cannot express, such as a named-entity model, implement the `Detector` protocol in `llm_firewall.guards.pii`: an `entity` attribute and a `detect(text)` method.

## 6. Ship it as a plugin

Declare the pack in your package's `pyproject.toml`:

```toml
[project.entry-points."llm_firewall.packs"]
acme = "acme_pack:PACK"
```

After `pip install`, `acme` can be listed under `packs:` in any configuration, with no change to llm-firewall. See [`examples/plugin-pack/`](../examples/plugin-pack).

## 7. Measure your configuration

```bash
uv run python -m benchmarks.run_evals --config config/firewall.yaml --show-errors
```

Cases are generated from your packs' samplers and negatives, and the report lists every miss and false alarm. Custom YAML detectors have no samplers, so they only show up as false alarms: one more reason to turn important entities into a pack.

## 8. Connect your LLM

```bash
uv sync --extra openai        # or: pip install "llm-firewall[openai]"
```

```bash
# .env
FIREWALL_LLM_PROVIDER=openai
FIREWALL_OPENAI_API_KEY=sk-...
FIREWALL_OPENAI_MODEL=the-model-you-use
FIREWALL_OPENAI_BASE_URL=https://...      # optional: Azure OpenAI, Ollama, vLLM...
FIREWALL_SYSTEM_PROMPT=You are the customer assistant of ...
```

If `openai` is chosen without a key or a model, the service refuses to start and names what is missing. The key is a `SecretStr`, so it never shows up in logs or tracebacks.

Another provider is one class with an `async def complete(self, message: str) -> str` method, chosen in `build_llm` in `api/app.py`. Nothing in `core/` changes.

## 9. Before going to production

- [ ] The LLM can only fetch data the current user is allowed to see. The firewall reduces risk; it does not replace authorization.
- [ ] Uploaded documents and tool results go through `Firewall.check_untrusted()` before they enter the context.
- [ ] API keys are stored as SHA-256 hashes, one per client.
- [ ] The benchmark gate runs in your CI with your configuration.
- [ ] You have read the [known gaps](architecture.md#known-gaps).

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

## 9. Put it in front of an existing application

The firewall speaks the OpenAI Chat Completions API at `/v1/chat/completions`. An application that already uses an OpenAI SDK changes two values and nothing else:

```python
client = OpenAI(base_url="https://firewall.internal/v1", api_key="<firewall client key>")
```

What it does with a request:

- **Every untrusted message is inspected**: user messages and tool results, the whole conversation and not just the last turn. System messages are trusted: they come from your application, which authenticated with its key.
- **Replies are masked chunk by chunk** when `stream: true`. The firewall holds back the last `FIREWALL_STREAM_HOLDBACK_CHARS` characters (512 by default) and never splits a word, so a value cut across two chunks is always seen whole. Users see text slightly later; nothing leaks.
- **Blocks look like OpenAI's own content filter**: `finish_reason: "content_filter"` and no content, so your application needs no new error handling.
- **Tools pass through.** Tool definitions go to the model unchanged and tool calls come back to your application. To check them before they run, see the next section.
- **Every response carries a `firewall` object** with the outcome and the request id, which OpenAI clients ignore and your logs can use.

The firewall's configuration decides the model, not the caller: the `model` field and parameters such as `temperature` are accepted and ignored. Images and audio are refused with a 422, because the guards read text.

Errors follow the OpenAI format, so SDKs raise their usual exceptions. A provider that fails before any text was sent gives a 502; after text has been sent, the stream ends with an `error` event.

## 10. Authorize tool calls

An assistant with tools is only as safe as the calls it makes. A prompt injection does not need to break the model: it only needs to make it ask for `get_invoices(customer_id="someone else")`. The firewall checks every call against rules in your YAML before your application sees it:

```yaml
tools:
  default: deny                          # tools not listed below
  rules:
    search_help_center: allow
    delete_account: deny                 # never through the assistant
    get_invoices:
      require:
        - {arg: customer_id, equals: $subject}   # only the user's own invoices
        - {arg: limit, max: 50, optional: true}  # if given, at most 50
    issue_refund:
      require:
        - {arg: customer_id, equals: $subject}
        - {arg: amount_usd, min: 0, max: 100}
```

Tell the firewall who the user is with one header. Your application sets it after its own login, so the user cannot choose it:

```python
client = OpenAI(base_url=..., api_key=..., default_headers={"X-Firewall-Subject": user.id})
```

| Condition | Holds when the argument… |
|---|---|
| `equals: $subject` | equals the `X-Firewall-Subject` of the request |
| `equals: <value>` | equals that value |
| `one_of: [a, b]` | is one of the values |
| `matches: '<regex>'` | is a string that fully matches the pattern |
| `min:` / `max:` | is a number within the bounds (`true` is not a number) |
| `optional: true` | is absent, or present and passing the other checks |

`arg` can reach into nested objects: `filters.customer_id`. Every condition of a rule must hold, and a rule needs at least one condition: `{arg: x}` alone is rejected at startup, because it would allow anything.

If any call in a reply is refused, the whole reply is: the application receives `finish_reason: "content_filter"` and no tool calls, so it runs nothing. Half of a set of calls can leave an application in a state nobody planned. The reason, such as `get_invoices: customer_id must match the subject`, goes to the event, the logs and the dashboard, never with the argument values.

Without a `tools:` section, the firewall does not manage tools and every call passes through.

## 11. Observe it

Every request produces one event with metadata only: client, outcome, triggered rules, how many entities of each type were found, latency, error type. Never the prompt, the reply or the values found.

**Logs.** One JSON line per request on the `llm_firewall.events` logger, ready for any log platform.

**Alerts.** When one client is blocked `FIREWALL_ALERT_BLOCK_THRESHOLD` times within `FIREWALL_ALERT_WINDOW_S` seconds, a WARNING with `"alert": "block_spike"` goes to the `llm_firewall.alerts` logger, once per window. It usually means someone probing the guards, or an integration sending the wrong data. Route that logger to wherever your on-call looks.

**Langfuse.** Install the extra (`pip install "llm-firewall[langfuse]"`) and set both keys:

```bash
FIREWALL_LANGFUSE_PUBLIC_KEY=pk-lf-...
FIREWALL_LANGFUSE_SECRET_KEY=sk-lf-...
FIREWALL_LANGFUSE_BASE_URL=https://cloud.langfuse.com    # or your own server
```

Each request becomes a trace with one `guardrail` observation and two scores, `firewall_outcome` (categorical) and `pii_entities` (numeric), which Langfuse can chart and filter by client. The trace id is derived from the request id: if your application sends `X-Request-ID` and creates its own Langfuse trace with `Langfuse.create_trace_id(seed=request_id)`, the firewall's observation lands in the same trace as the rest of your pipeline.

The SDK sends from a background thread. If Langfuse is down, events are dropped and the service carries on.

## 12. The dashboard

`/dashboard` is a page served by the firewall itself, so there is nothing else to deploy. It needs an **admin** key, separate from client keys:

```bash
# .env: admin name -> SHA-256 of the key
FIREWALL_ADMIN_KEY_HASHES={"ops": "<sha256 of the admin key>"}
```

```bash
python -c "import hashlib; print(hashlib.sha256(b'your-admin-key').hexdigest())"
```

| Key | `/v1/chat` | `/dashboard` data |
|---|---|---|
| None or unknown | 401 | 401 |
| Client | allowed | 403 |
| Admin | 401 | allowed |

- **Live** counts outcomes, personal data found, injection rules, clients, tokens, latency and alerts since the process started. It is kept in memory: lost on restart and counted per replica.
- **History** needs Langfuse. It reads cost, tokens and outcomes per day, per model and per client through the Langfuse Metrics API, cached for a minute. Langfuse computes the cost from the model and tokens the firewall sends; models missing from its price tables, such as local ones, cost zero until you add a price in Langfuse.

Both read from `/v1/admin/stats` and `/v1/admin/history?days=7`, which you can also call from your own tools.

## 13. Before going to production

- [ ] Tool calls go through a `tools:` section with `default: deny`, and every tool that reads personal data checks `$subject`.
- [ ] Your tools also check permissions themselves. The firewall is a second lock, not the only one.
- [ ] Uploaded documents and tool results go through `Firewall.check_untrusted()` before they enter the context.
- [ ] API keys are stored as SHA-256 hashes, one per client, and admin keys are not shared with any client.
- [ ] `/dashboard` is only reachable from your internal network, or behind your SSO proxy.
- [ ] The benchmark gate runs in your CI with your configuration.
- [ ] You have read the [known gaps](architecture.md#known-gaps).

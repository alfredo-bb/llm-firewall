# Architecture

```text
api/       HTTP: auth, request ids, error translation, JSON contract
  |
config.py  settings from the environment, firewall YAML, guard assembly
  |
core/      the pipeline, domain types and ports (Protocols)
  ^
guards/    injection guard, PII engine        implement the ports
packs/     what to detect, by layer           universal -> country -> sector
adapters/  LLM providers and event sinks      implement the ports
```

`core` imports nothing from the other packages, nor from FastAPI. `api/app.py` is the composition root: the only module that picks concrete classes. The PII engine in `guards/pii.py` knows no entity: everything it looks for comes from packs and configuration.

## Decisions

### 1. Guards are a pipeline, not HTTP middleware

HTTP middleware sees bytes. To inspect a message it would have to read and re-parse the body, it could not be used without a web server, and it would miss text that enters the context later, such as tool results. Middleware is kept for what applies to every request whatever its content: the request id.

### 2. Being blocked is a result, not an error

A block returns `200` with `outcome: "input_blocked"`. The firewall did its job. Error codes mean that something broke, so a 5xx alert stays meaningful during an attack. The triggered rule is logged but not returned, to avoid coaching the attacker.

### 3. Guards fail closed, observability fails open

| What breaks | Behaviour | Why |
|---|---|---|
| A guard | 500, no reply | An unchecked reply may leak data |
| The LLM | 502 or 504 | Not our fault, and the client may retry |
| The event sink | Logged, request continues | A lost metric should not stop the service |

### 4. Events cannot carry personal data

`Finding` has no field for the matched value and `SecurityEvent` none for the text. Otherwise the observability system would become the largest store of personal data in the company.

### 5. Checksums depend on how specific the pattern is

Eight digits and a letter are common in business text, so DNI, NIE and CIF need a valid control character. `ES` plus 16 digits and 2 letters is almost certainly a CUPS, so it is masked even if the control letters are wrong. The same goes for Spanish IBANs, while the universal IBAN detector, which accepts any country and so a much broader shape, requires the checksum.

Separators follow the same logic: card numbers and Spanish phone numbers are only accepted in the groupings people actually write. Free separators matched the digits of UUIDs, US Social Security numbers and ZIP+4 codes. The pack contract test and the cross-pack benchmark found both problems.

### 6. Documents and tool results are untrusted input

`Firewall.check_untrusted()` exists because an invoice or a web page can contain instructions too (indirect prompt injection). Callers must use it before adding such text to the context.

### 7. Evaluation is a gate, not a slide

`benchmarks/run_evals.py --check` runs in CI and fails when a metric crosses `benchmarks/thresholds.toml`. The limits are a ratchet: whoever improves a number tightens its limit in the same change.

- **Leak rate is the security metric.** Recall asks whether a span got the right label. Leak rate asks whether any of its characters reached the user, whatever the label. A DNI masked as `[PHONE]` is a labelling error, not a leak.
- **Datasets are code.** The PII set comes from a seeded generator, and tests check that the committed file matches it and that every value has valid control characters. Otherwise a "miss" could be the generator's fault.
- **Known gaps are measured, not hidden.** They are reported in their own row and are not gated, so documenting a weakness never breaks the build.
- **Latency limits are loose.** Shared CI machines are noisy; the gate only catches orders of magnitude, such as a regex with catastrophic backtracking.

### 8. Entities are open, packs carry their own test data

An entity is a name such as `US_SSN`, not a member of an enum in the core, so adding one never means editing the engine. Each pack brings detectors *and* samplers, negatives and known gaps. That buys three things for free with every new pack: the contract test (`assert_pack_is_sound`), the property-based tests and a section in the benchmark.

Third-party packs are found through the `llm_firewall.packs` entry point group, the same mechanism pytest uses for its plugins.

### 9. Configuration is data, never code

The YAML file is read with `yaml.safe_load`, and every model forbids unknown keys, so `pakcs:` is an error rather than an ignored line. A validator can only be `luhn` or a module *inside* python-stdnum, so a configuration file cannot import arbitrary code. Checks that need more than one part, such as a policy naming an entity that nothing detects, run when the guard is assembled. All of it happens at startup.

### 10. When detections overlap, a checksum beats a shape

Overlapping findings are merged so that no character of either survives. The label goes to the strictest action first, then to the finding confirmed by a checksum, then to the longest. `762 52 2523` is a valid US SSN; before this rule it could be labelled as a Spanish phone number when both packs were enabled.

### 11. Observability is several sinks, each allowed to fail

`MultiSink` fans every event out to the JSON log, the block-spike alert and, when configured, Langfuse. Each sink is isolated: one failing does not starve the others, and none can fail a request (decision 3). Langfuse receives metadata only, its SDK sends from a background thread, and the remaining queue is flushed on shutdown from a worker thread, so the event loop never waits on the network.

Two details worth knowing:

- **Trace ids come from request ids**, so the firewall and the application can share one Langfuse trace.
- **The Langfuse SDK shares its resources among clients with the same public key.** Shutting one down silences the others, which matters if one process builds the app more than once.

### 12. The firewall reports its own cost, Langfuse prices it

The LLM port returns a `Completion` with the model and tokens, not just text, and every event carries them. The firewall never stores prices: it sends a Langfuse *generation* with model and tokens, and Langfuse applies its price tables. The dashboard's history then asks Langfuse, through its Metrics API, instead of keeping a database of its own. Live counters, which must not depend on Langfuse being configured, are kept in memory.

### 13. Two roles, two sets of keys

Clients and admins have separate keys, and one key cannot hold both roles. Unknown keys get 401 and valid keys in the wrong place get 403, which tells an operator at a glance whether a key is wrong or merely misused. The dashboard page itself holds no data and needs no key; everything it shows comes from `/v1/admin/*`. It is served with a Content-Security-Policy that only allows files and API calls from the same server, and its script inserts data with `textContent`, never as HTML.

### 14. Streaming: hold back a window, never split a word

Masking a stream chunk by chunk would let `"DNI 1234"` and `"5678Z"` through in two harmless-looking pieces. `core/streaming.py` keeps the last `holdback` characters and only releases text that no future chunk can turn into personal data: an entity shorter than the window is always complete before any of it is sent. The cut never falls inside a finding, nor inside a word. The second rule covers values longer than any window: tokens and keys have no spaces, so they wait whole for the space that ends them.

The price is latency, paid once at the start of each reply and bounded by the window. A blocked entity stops the stream before it is sent, and stops pulling from the provider.

Hypothesis drives this: a property test cuts replies with values from every pack at random points, with random separators, and checks that nothing gets out. It found the word rule, and three bugs in the detectors themselves that also affected non-streamed replies: an IBAN followed by a line break, a trimmed candidate hiding the value after it, and a card followed by digits.

### 15. One pipeline, two shapes

`run_chat` and `stream_chat` share the same guards and record the same event. Per-request state lives in a `_Trace` object created for each request, never on the shared `Firewall`. Upstream failures before the first byte become HTTP status codes; after it, they can only be events inside the stream, so the endpoint pulls the first item before sending its headers. Streams from the provider are closed with `contextlib.aclosing`: leaving an `async for` early does not close an async generator, and the provider's connection would otherwise stay open until garbage collection. A test caught this.

### 16. Tool calls: the model proposes, rules decide

The most damaging thing an injected prompt can do in an assistant with tools is not to say something, but to make it *do* something: fetch another customer's data, issue a refund. A system prompt cannot prevent that reliably, because the model is probabilistic. So tool calls are checked by plain code between the model and the application: conditions on the call's arguments, compared with the subject the application vouched for in `X-Firewall-Subject`.

- **Deny by default** once a `tools:` section exists; without one, the firewall stays out of tool calls, so adopting it never breaks an existing application.
- **All or nothing per reply.** Running half of a set of calls is a state nobody designed for.
- **Fail closed on doubt:** unparseable arguments, a missing required argument or a subject rule without a subject are refusals.
- **Reasons, not values,** reach events and dashboards. Arguments are often the most personal data in the conversation.
- **The subject is trusted because of who sends it.** End users never call the firewall; the application does, with its own key, after its own login.

## Known gaps

Some of these are written as `xfail` tests, which start failing the day the gap is closed.

- **Names and addresses** are not detected. This needs named entity recognition. Where possible, drop those fields before they reach the LLM.
- **Obfuscated output**: spelled-out or spaced-out digits are not detected.
- **Rephrased injections** get past the patterns.
- **Phone lookalikes**: a nine-digit reference starting with 6 to 9 is masked as a phone.
- **Glued values**: an ID written straight after a letter, such as `NIF12345678Z`, is not detected.
- **Bare US numbers**: SSNs and phone numbers without separators are not detected, because nine or ten bare digits are too common in business text.
- **Custom regexes** come from configuration and are trusted. A pathological one can be slow; the benchmark's latency gate only covers built-in packs.
- **Tracebacks**: an exception message can contain a fragment of the text being processed, and uvicorn logs it.
- **Streaming latency**: text is held back by up to `FIREWALL_STREAM_HOLDBACK_CHARS` characters. A value that contains spaces and is longer than the window could be split; no built-in entity comes close at 512.
- **Tool call arguments are not masked**: the application needs them intact to run the tool. Tool-call authorization checks them instead.
- **Tool rules see one call at a time.** Limits across calls, such as "at most 3 refunds a day", need state the firewall does not keep; the application's own tools must enforce them.
- **Text only**: images and audio are refused by the OpenAI-compatible endpoint.
- **No rate limiting.** The block-spike alert reports abuse; it does not stop it.
- **Live dashboard counters are per process** and reset on restart; History, from Langfuse, has neither limit.
- **Alert state is per process.** With several workers or replicas, each counts on its own; a shared store such as Redis would be needed for exact counts.

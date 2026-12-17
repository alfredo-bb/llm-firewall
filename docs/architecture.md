# Architecture

```text
api/       HTTP: auth, request ids, error translation, JSON contract
  |
core/      the pipeline, domain types and ports (Protocols)
  ^
guards/    injection and PII detection       implement the ports
adapters/  LLM providers and event sinks     implement the ports
```

`core` imports nothing from the other packages, nor from FastAPI. `api/app.py` is the composition root: the only module that picks concrete classes.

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

Eight digits and a letter are common in business text, so DNI, NIE and CIF need a valid control character. `ES` plus 16 digits and 2 letters is almost certainly a CUPS, so it is masked even if the control letters are wrong. The same goes for IBAN.

### 6. Documents and tool results are untrusted input

`Firewall.check_untrusted()` exists because an invoice or a web page can contain instructions too (indirect prompt injection). Callers must use it before adding such text to the context.

### 7. Evaluation is a gate, not a slide

`benchmarks/run_evals.py --check` runs in CI and fails when a metric crosses `benchmarks/thresholds.toml`. The limits are a ratchet: whoever improves a number tightens its limit in the same change.

- **Leak rate is the security metric.** Recall asks whether a span got the right label. Leak rate asks whether any of its characters reached the user, whatever the label. A DNI masked as `[PHONE]` is a labelling error, not a leak.
- **Datasets are code.** The PII set comes from a seeded generator, and tests check that the committed file matches it and that every value has valid control characters. Otherwise a "miss" could be the generator's fault.
- **Known gaps are measured, not hidden.** They are reported in their own row and are not gated, so documenting a weakness never breaks the build.
- **Latency limits are loose.** Shared CI machines are noisy; the gate only catches orders of magnitude, such as a regex with catastrophic backtracking.

## Known gaps

Some of these are written as `xfail` tests, which start failing the day the gap is closed.

- **Names and addresses** are not detected. This needs named entity recognition. Where possible, drop those fields before they reach the LLM.
- **Obfuscated output**: spelled-out or spaced-out digits are not detected.
- **Rephrased injections** get past the patterns.
- **Phone lookalikes**: a nine-digit reference starting with 6 to 9 is masked as a phone.
- **Glued values**: a DNI written straight after a letter, such as `NIF12345678Z`, is not detected.
- **Tracebacks**: an exception message can contain a fragment of the text being processed, and uvicorn logs it.
- **No streaming**: the output guard needs the whole reply.
- **No rate limiting.**

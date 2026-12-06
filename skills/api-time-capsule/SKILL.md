---
name: tape
description: "Record flaky external HTTP and LLM API responses into sanitized, SHA-256 sealed JSON cassettes and replay them offline with zero network spend. Use when the user asks to freeze API responses, record or replay HTTP mocks, strip leaked API keys from cassettes, enforce offline CI tests, diff cassette schema drift, or run /tape."
---

# API Time Capsule (`/tape`)

*Your flaky API bill just hit zero. Keep the receipts in amber and vaporize every key before disk touch.*

API Time Capsule (`tape`) acts as a stingy vault keeper between your code and paid or flaky HTTP APIs. It captures live responses through a zero-dependency localhost proxy or Python `urllib`/`http.client` context manager, scrubs credentials fail-closed before touching disk, seals the cassette with SHA-256, and replays snapshots offline while rejecting unrecorded calls with structured diffs.

## Short Command and Host Syntax

- **Terminal CLI**: `tape --help` (or `python <skill-dir>/scripts/tape.py --help`)
- **Antigravity**: `/tape`
- **Claude**: `/api-time-capsule:tape`
- **ChatGPT / Codex**: Mention `API Time Capsule` or `$tape` with the target command or cassette path

## Four-Stage Vault Workflow

### 1. Capture and Scrub Fail-Closed (`record`)
Start a sanitized capture run with a strict live request budget:

```shell
python <skill-dir>/scripts/tape.py record \
  --cassette tests/cassettes/eval.json \
  --max-requests 10 \
  --redact-headers x-tenant-secret \
  --redact-keys session_token \
  -- python run_eval.py
```

Every interaction passes through the scrubber before disk write (`references/redaction-policy.md`). If the post-scrub verifier detects an unredacted bearer token, JWT, `sk-...`, `ghp_...`, `AIza...`, `AKIA...`, or custom key, `tape` raises `REDACTION_BLOCKED` and aborts writing the file.

### 2. Replay Offline with Strict Guardrails (`replay`)
Run tests or agents against the sealed cassette with outbound network sockets blocked:

```shell
python <skill-dir>/scripts/tape.py replay \
  --cassette tests/cassettes/eval.json \
  --offline \
  --pricing examples/mock-llm-suite/pricing.json \
  -- pytest -q
```

In Python `unittest` or `pytest` suites, wrap `urllib` or `http.client` calls directly with `use_cassette(path, mode="replay", offline=True)`. Every replayed response carries `X-Tape-Provenance: REPLAYED_SNAPSHOT (NOT LIVE EVALUATION)` so cached snapshots are never reported as fresh live model evaluations. Unexpected requests fail with a structured field-by-field mismatch diff (`method`, `url`, `headers`, `body`).

### 3. Inspect, Scrub, and Detect Drift (`inspect`, `scrub`, `diff`)
Verify cassette integrity, re-sanitize older cassettes, or compare two API snapshots for breaking schema changes:

```shell
python <skill-dir>/scripts/tape.py inspect tests/cassettes/eval.json --format html --output vault-inspector.html
python <skill-dir>/scripts/tape.py scrub tests/cassettes/legacy.json --redact-keys api_secret
python <skill-dir>/scripts/tape.py diff tests/cassettes/v1.json tests/cassettes/v2.json
```

See `references/cassette-spec.md` for canonical fingerprinting, SHA-256 sealing, and the five-state status taxonomy (`PASS`, `FAIL`, `WARNING`, `NOT_RUN`, `UNKNOWN`).

### 4. Offline Demo and Diagnostics (`demo`, `doctor`)
Verify local runtime readiness and run the bundled ephemeral mock LLM suite:

```shell
python <skill-dir>/scripts/tape.py doctor
python <skill-dir>/scripts/tape.py demo --verbose
```

Consult `references/worked-example.md` for full input/output examples and `assets/tape.config.example.json` for reusable configuration defaults.

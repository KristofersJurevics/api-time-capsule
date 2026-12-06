# Cassette Specification (`schema_version: 1.0`)

## 1. JSON Structure

A cassette file is UTF-8 JSON with top-level provenance, matching configuration, tamper-evident SHA-256 seal, and ordered interactions:

```json
{
  "schema_version": "1.0",
  "cassette_id": "mock-llm-demo",
  "created_at": "2026-12-06T16:00:00+00:00",
  "updated_at": "2026-12-06T16:00:01+00:00",
  "provenance": "LIVE_RECORDED_AND_SANITIZED",
  "match_on": ["method", "url", "body"],
  "redaction_policy": {"fail_closed": true},
  "sha256_seal": "<64-hex-sha256>",
  "interactions": [...]
}
```

## 2. Canonical Request Fingerprinting (`--match-on`)

Supported match components: `method`, `url`, `path`, `query`, `headers`, `body`. Default: `["method", "url", "body"]`.

- **URL normalization**: Scheme and host are lowercased, default ports (`:80`, `:443`) are dropped, empty path becomes `/`, sensitive query keys are scrubbed, and query parameters are sorted deterministically.
- **Body normalization**: Valid JSON bodies are serialized with `sort_keys=True` and compact separators `("," , ":")` after secret scrubbing.
- **Header filtering**: When `headers` is included in `--match-on`, volatile transport headers (`host`, `content-length`, `user-agent`, `accept-encoding`, `connection`, `date`, `x-request-id`, `proxy-connection`) are excluded so client library version bumps do not break replay.

## 3. Provenance Guardrail

During replay, every HTTP response returned by `TapeProxyServer` or `use_cassette` injects:

```text
X-Tape-Provenance: REPLAYED_SNAPSHOT (NOT LIVE EVALUATION)
```

Reports display `LIVE` vs `REPLAYED` counts separately and tag replayed runs with `REPLAYED_SNAPSHOT (NOT LIVE EVALUATION)` so cached snapshots are never misrepresented as fresh live API or LLM evaluations.

## 4. Status Taxonomy

| Status | Meaning |
| --- | --- |
| `PASS` | Redaction gate clean, SHA-256 seal valid, and all replay calls matched offline |
| `FAIL` | `REDACTION_BLOCKED`, tampered/invalid seal, unexpected request mismatch, or high-severity breaking drift |
| `WARNING` | Non-breaking response drift or `--allow-live` fell back to live calls during replay |
| `NOT_RUN` | Optional check (for example `cost_savings` without `--pricing`) was not requested |
| `UNKNOWN` | Cassette unreadable, invalid JSON, or missing seal metadata |

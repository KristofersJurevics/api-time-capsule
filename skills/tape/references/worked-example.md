# Worked Example: Sanitized Record to Offline Replay

## Input Scenario

An evaluation script calls two local endpoints with secrets in headers, URL query parameters, and JSON payload:

1. `GET /v1/models?api_key=query-secret-999&env=eval` with header `x-api-key: sk-secret-header-1234567890abcdef`
2. `POST /v1/chat/completions` with header `Authorization: Bearer sk-secret-live-9876543210abcdef` and body field `"client_token": "ghp_sampleclienttoken1234567890"`

## Step 1 — Record and Scrub (`tape demo`)

```text
$ tape demo --verbose
=== API Time Capsule (tape) v0.1.0 — Cassette Integrity & Savings Summary ===
Command:    demo
Cassette:   examples/mock-llm-suite (ephemeral)
Status:     [PASS] Vault Sealed & Verified
Vault Note: Locked in amber, stripped of every secret, and zero cents left on the table.
Provenance: REPLAYED_SNAPSHOT (NOT LIVE EVALUATION)
Seal:       VALID (4f92c81ab3d12099...)

Traffic & Redaction Counts:
  LIVE calls:       2
  REPLAYED calls:   2
  BLOCKED/UNMATCH:  0 (unmatched=0, redaction_blocked=False)
  Secrets Scrubbed: 6
  Cost Estimate:    live=$0.002080 | saved=$0.002080
```

## Step 2 — Sanitized Cassette Snippet on Disk

```json
"request": {
  "method": "POST",
  "url": "http://127.0.0.1:54321/v1/chat/completions",
  "headers": {
    "Content-Type": "application/json",
    "Authorization": "[REDACTED:HEADER]"
  },
  "body": {
    "model": "gpt-4o-mini",
    "messages": [{"role": "user", "content": "Freeze this flaky endpoint in amber"}],
    "client_token": "[REDACTED:BODY_KEY]"
  }
}
```

## Step 3 — Unexpected Request Rejection During Offline Replay

If a test mutates the prompt or calls an unrecorded route while `--offline` is active:

```text
RequestMismatchError: Unexpected request POST http://127.0.0.1:54321/v1/chat/completions
  Closest ix-0002: [{'field': 'body', 'expected': '...', 'actual': '...'}]
```

# Redaction Policy (Fail-Closed Vault Gate)

API Time Capsule strips sensitive credentials **before** any cassette bytes touch disk. If the post-scrub verifier finds any remaining secret pattern or unredacted sensitive field, the write aborts with `REDACTION_BLOCKED`.

## 1. Scrubbed Headers (Case-Insensitive)

Default headers replaced with `[REDACTED:HEADER]`:

- `authorization`
- `proxy-authorization`
- `x-api-key`
- `api-key`
- `x-auth-token`
- `x-openai-api-key`
- `x-anthropic-api-key`
- `x-goog-api-key`
- `cookie`
- `set-cookie`
- `x-csrf-token`

Pass `--redact-headers h1,h2` (or set `redact_headers` in `--config`) to extend this set.

## 2. Scrubbed URL Query Parameters and Userinfo

Query keys replaced with `[REDACTED:QUERY_PARAM]`:

- `api_key`, `apikey`, `key`, `token`, `access_token`, `refresh_token`, `auth`, `secret`, `client_secret`, `password`, `sig`, `signature`, `x-amz-signature`, `x-amz-security-token`
- Any key listed in `--redact-keys`
- Embedded HTTP basic credentials (`https://user:pass@host`) become `[REDACTED:USERINFO]@host`.

## 3. Scrubbed JSON Body Keys

JSON object keys (including JSON strings nested inside text bodies) replaced with `[REDACTED:BODY_KEY]`:

- `api_key`, `apikey`, `secret`, `client_secret`, `password`, `passwd`, `token`, `access_token`, `refresh_token`, `private_key`, `authorization`, `bearer`
- Any key listed in `--redact-keys`

## 4. Inline Secret Regex Patterns

Scrubbed across headers, URLs, and request/response bodies:

| Pattern Label | Prefix / Shape | Replacement |
| --- | --- | --- |
| `BEARER_TOKEN` | `Bearer <token>` | `[REDACTED:BEARER_TOKEN]` |
| `BASIC_AUTH` | `Basic <base64>` | `[REDACTED:BASIC_AUTH]` |
| `JWT` | `eyJ... . eyJ... . ...` | `[REDACTED:JWT]` |
| `SK_SECRET_KEY` | `sk-...` (`sk-proj-`, `sk-ant-`, `sk-secret-`, `sk-live-`) | `[REDACTED:SK_SECRET_KEY]` |
| `GITHUB_TOKEN` / `GITHUB_PAT` | `ghp_...`, `gho_...`, `github_pat_...` | `[REDACTED:GITHUB_TOKEN]` |
| `GOOGLE_API_KEY` | `AIza...` | `[REDACTED:GOOGLE_API_KEY]` |
| `AWS_ACCESS_KEY` | `AKIA...` | `[REDACTED:AWS_ACCESS_KEY]` |
| `SLACK_TOKEN` | `xox[baprs]-...` | `[REDACTED:SLACK_TOKEN]` |

## 5. Post-Scrub Verifier (`REDACTION_BLOCKED`)

Before writing a cassette to disk, `verify_clean_payload()` walks every dict/list node and scans the full serialized JSON string against all secret regexes and sensitive key sets. Any non-empty unredacted match raises `RedactionBlockedError` (`REDACTION_BLOCKED`) and prevents file creation or overwrite.

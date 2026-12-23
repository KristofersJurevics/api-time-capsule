<p align="center"><img src="assets/logo.png" width="220" alt="API Time Capsule logo"></p>

<h1 align="center">API Time Capsule</h1>

<p align="center"><i>Your flaky API bill just hit zero. Freeze responses in amber and vaporize every key before disk touch.</i></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-287c65" alt="MIT License"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/version-0.1.0-4268b2" alt="Version 0.1.0"></a>
  <a href="#install"><img src="https://img.shields.io/badge/platforms-Claude%20%7C%20Antigravity%20%7C%20ChatGPT%20%2F%20Codex-0ea5a4" alt="Supported Platforms"></a>
  <a href="https://github.com/himanshu5trpth/api-time-capsule/actions/workflows/ci.yml"><img src="https://github.com/himanshu5trpth/api-time-capsule/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
</p>

API Time Capsule (`/tape`) captures HTTP and LLM API responses into versioned, SHA-256 sealed JSON cassettes, strips API keys fail-closed before touching disk, and replays snapshots offline with zero network spend. Every replayed response carries an explicit `REPLAYED_SNAPSHOT (NOT LIVE EVALUATION)` tag so cached runs never pose as fresh model evaluations.

## Why it matters and who benefits

Paid model endpoints and external APIs fluctuate across runs, fail under rate limits, and charge per token on repeated CI checks. Recording raw HTTP traffic by hand introduces another hazard when `Authorization` headers, cookies, or query tokens slip into a committed JSON fixture. API Time Capsule stops both failures in one step by scrubbing secrets before disk touch and blocking unexpected outbound requests during replay.

- **Developers and CI engineers** freeze integration test fixtures with a localhost proxy or `use_cassette()` context manager, enforce `--max-requests` capture budgets, and block unrecorded network calls in offline CI.
- **ML and LLM researchers** make evaluation scripts reproducible across machines, compare API versions with `tape diff` for schema drift, and estimate saved USD spend from `--pricing` tables.
- **Students and open-source contributors** inspect recorded interactions, redaction counts, and mismatch diffs inside a single-file offline HTML **Cassette Vault Inspector** with zero external dependencies.

## How it works

![Quick overview of the API Time Capsule workflow](assets/overview.png)

## See it run

![API Time Capsule terminal and Cassette Vault Inspector walkthrough](assets/demo.gif)

[Read the full recorded command transcript](assets/demo-transcript.txt)

## Platform packages

| Platform | Skill location | Invocation |
| --- | --- | --- |
| Claude | `skills/tape/SKILL.md` with `.claude-plugin/plugin.json` | `/api-time-capsule:tape` where plugin skills are supported |
| Antigravity | `skills/tape/SKILL.md` with `plugin.json` | `/tape` where skill slash commands are supported |
| ChatGPT / Codex | `skills/api-time-capsule/SKILL.md` with `plugin.json` | Mention `API Time Capsule` or `$tape` with the target command or cassette |
| GitHub / CLI | `api-time-capsule/SKILL.md` with runtime, launchers, and tests | Run `tape --help` locally or load the skill in a compatible host |

All scripts, reference specs, the bundled `examples/mock-llm-suite/` server, and logo assets ship inside this repository. The core runtime requires Python 3.10 or newer and zero third-party packages, with optional `vcrpy` detection in `tape doctor`.

## Install

### Terminal CLI

```shell
git clone https://github.com/himanshu5trpth/api-time-capsule.git
cd api-time-capsule
python -m pip install .
tape --help
```

### Claude

Install as a Claude Code plugin from GitHub:

```text
/plugin marketplace add himanshu5trpth/api-time-capsule
/plugin install api-time-capsule@api-time-capsule-marketplace
/api-time-capsule:tape
```

Or copy the portable skill into a local workspace (uses `/tape`):

```shell
python api-time-capsule/scripts/tape.py install-host claude --workspace /path/to/your/project
```

### Antigravity

Clone directly as a plugin or install the portable skill into a project workspace (uses `/tape`):

```shell
# Windows PowerShell plugin install
git clone https://github.com/himanshu5trpth/api-time-capsule.git "$HOME\.gemini\config\plugins\api-time-capsule"

# macOS / Linux plugin install
git clone https://github.com/himanshu5trpth/api-time-capsule.git ~/.gemini/config/plugins/api-time-capsule

# Or copy portable skill into a project workspace
python api-time-capsule/scripts/tape.py install-host antigravity --workspace /path/to/your/project
```

### ChatGPT / Codex

Install the portable skill into a Codex workspace (uses `$tape`):

```shell
python api-time-capsule/scripts/tape.py install-host codex --workspace /path/to/your/project
```

For environments that load plugin manifests directly, point to the repository root (`plugin.json`).

### Direct ZIP download

[Download the source ZIP](https://github.com/himanshu5trpth/api-time-capsule/archive/refs/heads/main.zip), extract it, and run `python api-time-capsule/scripts/tape.py --help` or call `tape.cmd` (Windows) and `sh ./tape` (macOS or Linux).

## Quick start

Run the bundled offline demo first, then record and replay your own test commands:

```shell
tape --version
tape doctor
tape demo --verbose
tape demo --format html --output vault-inspector.html
tape record --cassette vault.json --max-requests 10 -- python your_eval.py
tape replay --cassette vault.json --offline --pricing examples/mock-llm-suite/pricing.json -- python your_eval.py
tape inspect vault.json
tape diff v1.cassette.json v2.cassette.json
tape scrub legacy.cassette.json --redact-keys session_secret
```

In Python `unittest` or `pytest` suites, import `use_cassette` directly:

```python
from engine.transport import use_cassette

with use_cassette("tests/cassettes/eval.json", mode="replay", offline=True):
    # urllib.request and http.client calls replay offline with zero socket access
    ...
```

## Detailed workflow

![Full component architecture showing transport interception, fail-closed redactor, offline guard, cassette vault, drift and cost calculator, and Cassette Vault Inspector](assets/architecture.png)

1. **Capture and budget enforcement (`transport.py`)**: `tape record -- <cmd>` launches a zero-dependency localhost `ThreadingHTTPServer` proxy (`HTTP_PROXY` and `TAPE_PROXY_URL`, plus `--upstream` reverse-proxy support), while `use_cassette()` hooks `http.client.HTTPConnection` for `urllib` and `http.client` suites in-process. Passing `--max-requests N` stops runaway capture loops before extra upstream bills accrue.
2. **Fail-closed secret scrubbing (`redactor.py`)**: Before any byte touches disk, the scrubber strips `Authorization`, `Proxy-Authorization`, `x-api-key`, `api-key`, `Cookie`, `Set-Cookie`, URL query tokens (`api_key=`, `token=`), JWTs, `sk-...`, `ghp_...`, `AIza...`, `AKIA...`, and user `--redact-headers` or `--redact-keys`. A post-scrub verifier scans the full serialized JSON payload and aborts the write with `REDACTION_BLOCKED` if any secret pattern survives.
3. **Canonical fingerprinting and SHA-256 sealing (`cassette_store.py`)**: URLs normalize scheme, host, default ports, and sorted query parameters. JSON bodies serialize canonically, volatile transport headers are filtered, and each interaction receives a deterministic fingerprint across `--match-on` fields (`method`, `url`, `body`, `headers`, `path`, `query`). Every cassette carries a tamper-evident `sha256_seal`.
4. **Strict offline replay and provenance (`offline_guard.py`)**: Under `replay` and `--offline`, non-loopback sockets fail at the socket layer (`OFFLINE_BLOCKED`) and unrecorded calls fail with structured field-by-field mismatch diffs unless `--allow-live` is supplied. Every replayed HTTP response injects `X-Tape-Provenance: REPLAYED_SNAPSHOT (NOT LIVE EVALUATION)`.
5. **Drift, cost savings, and Cassette Vault Inspector (`drift_and_cost.py`, `reporters.py`)**: `tape diff` compares two cassette versions for status changes, removed or added JSON fields, type mismatches, and value drift. Passing `--pricing` calculates estimated live spend versus saved replay spend and exports terminal, JSON, Markdown, or offline dark-mode HTML reports.

## Cassette integrity taxonomy

| Status | Meaning |
| --- | --- |
| `PASS` | Redaction verifier clean, SHA-256 seal valid, and all replay requests matched offline |
| `FAIL` | `REDACTION_BLOCKED`, tampered seal, unexpected request mismatch, or breaking high-severity drift |
| `WARNING` | Non-breaking response drift or `--allow-live` fell back to live upstream calls during replay |
| `NOT_RUN` | Optional check (such as `cost_savings` without `--pricing`) was not requested |
| `UNKNOWN` | Cassette unreadable, malformed JSON, or missing seal fields |

## Commands and options

| Command | Purpose |
| --- | --- |
| `tape record -- <cmd>` | Capture live HTTP responses through proxy, scrub secrets, and seal cassette |
| `tape replay -- <cmd>` | Replay sealed cassette offline and reject unexpected calls with diffs |
| `tape inspect [FILE]` | Verify SHA-256 seal, audit redactions, and render Cassette Vault Inspector |
| `tape diff OLD NEW` | Detect status, schema, type, and value drift across two cassette versions |
| `tape scrub [FILE]` | Re-scrub an existing cassette fail-closed and refresh its SHA-256 seal |
| `tape demo` | Run ephemeral mock LLM server -> sanitized capture -> server stop -> offline replay |
| `tape install-host HOST` | Install portable `/tape` skill into `claude`, `antigravity`, `codex`, or `cursor` |
| `tape doctor` | Check Python runtime, loopback socket support, demo suite, and optional `vcrpy` |

For matched requests, `tape diff` reports a warning when recorded tokens or
latency rise by more than 20% from a positive baseline. Use
`--token-increase-pct` and `--latency-increase-pct` to change the thresholds.
With `--pricing`, the report also shows the estimated cost change between
the two cassettes using the same rates.

Supported flags: `--cassette`, `--match-on`, `--redact-headers`, `--redact-keys`, `--max-requests`, `--offline`, `--allow-live`, `--pricing`, `--timeout`, `--config`, `--output`, `--format {terminal,json,markdown,html}`, `--verbose`, `--quiet`, `--dry-run`, `--help`, and `--version`.

## Testing

Run the standard-library test suite and bundled mock LLM suite from the repository root:

```shell
python -m unittest discover -s tests -v
python examples/mock-llm-suite/test_sample_api.py
```

## License

MIT. Copyright (c) 2026 Himanshu Tripathi.

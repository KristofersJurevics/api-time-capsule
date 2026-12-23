"""Comprehensive unit and integration tests for API Time Capsule (`tape`)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = TESTS_DIR.parent

for cand in (PROJECT_ROOT / "src", PROJECT_ROOT / "api-time-capsule" / "scripts", PROJECT_ROOT / "skills" / "tape" / "scripts"):
    if (cand / "tape.py").is_file():
        SCRIPTS_DIR = cand
        break
else:
    raise RuntimeError("Cannot locate src/ or scripts/ containing tape.py")

EXAMPLES_DIR = PROJECT_ROOT / "examples" / "mock-llm-suite"
TAPE_PY = SCRIPTS_DIR / "tape.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

from engine.cassette_store import build_cassette, load_cassette, save_cassette, verify_cassette_seal  # noqa: E402
from engine.models import CassetteInteraction, RecordedRequest, RecordedResponse, REPLAY_PROVENANCE_TAG  # noqa: E402
from engine.offline_guard import OfflineNetworkBlockedError, RequestMismatchError, offline_socket_guard  # noqa: E402
from engine.redactor import RedactionBlockedError, verify_clean_payload  # noqa: E402
from engine.transport import BudgetExceededError, use_cassette  # noqa: E402
from server import EphemeralMockServer  # noqa: E402
from test_sample_api import call_sample_endpoints  # noqa: E402


def direct_urlopen(req: str | urllib.request.Request, timeout: float = 5.0):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(req, timeout=timeout)


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TAPE_PY), *args],
        cwd=str(cwd or PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


class TestRedactorAndSeal(unittest.TestCase):
    def test_strips_all_secret_families_before_disk_touch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_red_") as tmp:
            path = Path(tmp) / "secrets.json"
            ix = CassetteInteraction(
                interaction_id="ix-0001",
                sequence=1,
                recorded_at="2026-12-06T12:00:00+00:00",
                request=RecordedRequest(
                    method="POST",
                    url="https://api.example.com/v1/eval?api_key=qsecret123&token=tok999&mode=test",
                    normalized_url="",
                    headers={
                        "Authorization": "Bearer sk-secret-999999999999",
                        "Proxy-Authorization": "Basic dXNlcjpwYXNzMTIzNA==",
                        "x-api-key": "my-x-api-key-val",
                        "api-key": "my-api-key-val",
                        "Cookie": "sid=abc123",
                        "X-Custom-Vault": "custom-secret-hdr",
                    },
                    body={
                        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sigvalue1234",
                        "gh": "ghp_abcdefghijkl1234567890",
                        "goog": "AIzaSyDummyGoogleKey1234567890",
                        "aws": "AKIAIOSFODNN7EXAMPLE",
                        "nested": '{"secret_field": "do-not-leak"}',
                        "prompt": "hello",
                    },
                ),
                response=RecordedResponse(
                    status=200,
                    reason="OK",
                    headers={"Set-Cookie": "session=secret-cookie-1"},
                    body={"echo": "sk-proj-secret1234567890ab"},
                ),
            )
            cassette = build_cassette("secrets-test", [ix])
            sealed, count = save_cassette(
                path,
                cassette,
                extra_headers={"x-custom-vault"},
                extra_keys={"secret_field"},
            )
            self.assertGreaterEqual(count, 10)
            self.assertTrue(verify_cassette_seal(sealed))
            raw = path.read_text(encoding="utf-8")
            for forbidden in (
                "qsecret123",
                "tok999",
                "sk-secret-999999999999",
                "dXNlcjpwYXNzMTIzNA==",
                "my-x-api-key-val",
                "my-api-key-val",
                "sid=abc123",
                "custom-secret-hdr",
                "eyJhbGciOiJIUzI1NiJ9",
                "ghp_abcdefghijkl1234567890",
                "AIzaSyDummyGoogleKey1234567890",
                "AKIAIOSFODNN7EXAMPLE",
                "do-not-leak",
                "secret-cookie-1",
                "sk-proj-secret1234567890ab",
            ):
                self.assertNotIn(forbidden, raw)

    def test_post_scrub_verifier_blocks_disk_write_on_unredacted_secret(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_blk_") as tmp:
            path = Path(tmp) / "blocked.json"
            bad_payload = {
                "request": {
                    "url": "https://api.example.com/v1/chat",
                    "headers": {"X-Misc": "ok"},
                    "body": "leaked ghp_unredactedtoken1234567890 here",
                }
            }
            with self.assertRaises(RedactionBlockedError) as ctx:
                verify_clean_payload(bad_payload)
            self.assertIn("REDACTION_BLOCKED", str(ctx.exception))
            self.assertFalse(path.exists())

    def test_tampered_cassette_seal_detected_by_inspect(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_tamper_") as tmp:
            path = Path(tmp) / "vault.json"
            ix = CassetteInteraction(
                interaction_id="ix-0001",
                sequence=1,
                recorded_at="2026-12-06T12:00:00+00:00",
                request=RecordedRequest(method="GET", url="http://localhost:8000/ping", normalized_url=""),
                response=RecordedResponse(status=200, body={"ok": True}),
            )
            save_cassette(path, build_cassette("seal-test", [ix]))
            data = json.loads(path.read_text(encoding="utf-8"))
            data["interactions"][0]["response"]["body"]["ok"] = False
            path.write_text(json.dumps(data), encoding="utf-8")

            proc = run_cli("inspect", str(path), "--format", "json")
            self.assertEqual(proc.returncode, 1)
            rep = json.loads(proc.stdout)
            self.assertEqual(rep["status"], "FAIL")
            self.assertEqual(rep["checks"]["cassette_seal"], "FAIL")


class TestRecordReplayAndOfflineGuard(unittest.TestCase):
    def test_sanitized_record_server_stop_and_offline_replay_inprocess(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_e2e_") as tmp:
            cassette_path = Path(tmp) / "e2e.json"
            with EphemeralMockServer() as srv:
                base_url = srv.base_url
                with use_cassette(cassette_path, mode="record") as rec:
                    m1, c1, _ = call_sample_endpoints(base_url)
                    self.assertEqual(rec.live_count, 2)

            # Server stopped; verify offline replay works with zero network
            with use_cassette(cassette_path, mode="replay", offline=True) as rep:
                m2, c2, prov = call_sample_endpoints(base_url)
                self.assertEqual(rep.replayed_count, 2)
                self.assertEqual(rep.live_count, 0)
                self.assertEqual(prov, REPLAY_PROVENANCE_TAG)
                self.assertEqual(m1, m2)
                self.assertEqual(c1, c2)

    def test_unexpected_request_raises_structured_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_mm_") as tmp:
            cassette_path = Path(tmp) / "mm.json"
            with EphemeralMockServer() as srv:
                base_url = srv.base_url
                with use_cassette(cassette_path, mode="record"):
                    call_sample_endpoints(base_url)

            with use_cassette(cassette_path, mode="replay", offline=True):
                with self.assertRaises(RequestMismatchError) as ctx:
                    direct_urlopen(f"{base_url}/v1/unrecorded-endpoint", timeout=2)
                self.assertTrue(len(ctx.exception.mismatches) >= 1)

    def test_offline_socket_guard_blocks_non_loopback_outbound_socket(self) -> None:
        with offline_socket_guard(enabled=True, allow_loopback=True):
            with self.assertRaises(OfflineNetworkBlockedError):
                socket.create_connection(("93.184.216.34", 80), timeout=1)

    def test_max_requests_budget_enforced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_budget_") as tmp:
            cassette_path = Path(tmp) / "budget.json"
            with EphemeralMockServer() as srv:
                base_url = srv.base_url
                with self.assertRaises(BudgetExceededError):
                    with use_cassette(cassette_path, mode="record", max_requests=1):
                        call_sample_endpoints(base_url)

    def test_proxy_cli_record_and_replay_subprocess(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_proxy_") as tmp:
            tmp_dir = Path(tmp)
            cassette_path = tmp_dir / "proxy-vault.json"
            client_script = tmp_dir / "client.py"
            client_script.write_text(
                "import os, json, urllib.request\n"
                "base = os.environ['TARGET_BASE']\n"
                "req = urllib.request.Request(\n"
                "    base + '/v1/models?api_key=proxy-secret-777',\n"
                "    headers={'Authorization': 'Bearer sk-secret-proxy-1234567890'},\n"
                ")\n"
                "with urllib.request.urlopen(req, timeout=5) as r:\n"
                "    data = json.loads(r.read().decode())\n"
                "    print(data['data'][0]['id'])\n"
                "    print(r.getheader('X-Tape-Provenance') or '')\n",
                encoding="utf-8",
            )

            with EphemeralMockServer() as srv:
                env = os.environ.copy()
                env["TARGET_BASE"] = srv.base_url
                rec_proc = subprocess.run(
                    [
                        sys.executable,
                        str(TAPE_PY),
                        "record",
                        "--cassette",
                        str(cassette_path),
                        "--format",
                        "json",
                        "--",
                        sys.executable,
                        str(client_script),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rec_proc.returncode, 0, rec_proc.stderr)
                rec_json = json.loads(rec_proc.stdout)
                self.assertEqual(rec_json["status"], "PASS")
                self.assertEqual(rec_json["counts"]["live"], 1)

            # Ephemeral server is now dead; replay via proxy CLI must still pass
            rep_proc = subprocess.run(
                [
                    sys.executable,
                    str(TAPE_PY),
                    "replay",
                    "--cassette",
                    str(cassette_path),
                    "--offline",
                    "--format",
                    "json",
                    "--",
                    sys.executable,
                    str(client_script),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rep_proc.returncode, 0, rep_proc.stderr)
            rep_json = json.loads(rep_proc.stdout)
            self.assertEqual(rep_json["status"], "PASS")
            self.assertEqual(rep_json["counts"]["replayed"], 1)
            self.assertEqual(rep_json["provenance"], REPLAY_PROVENANCE_TAG)


class TestCLICommandsAndOptions(unittest.TestCase):
    def test_missing_cassette_returns_exit_2(self) -> None:
        proc = run_cli("inspect", "nonexistent-cassette-xyz.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("MISSING_CASSETTE", proc.stderr)

    def test_dry_run_does_not_write_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_dry_") as tmp:
            out_file = Path(tmp) / "should-not-exist.html"
            proc = run_cli("demo", "--format", "html", "--output", str(out_file), "--dry-run")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("[dry-run]", proc.stdout)
            self.assertFalse(out_file.exists())

    def test_diff_and_pricing_detects_drift_and_savings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_diff_") as tmp:
            tmp_dir = Path(tmp)
            c1_path = tmp_dir / "v1.json"
            c2_path = tmp_dir / "v2.json"
            ix1 = CassetteInteraction(
                interaction_id="ix-0001",
                sequence=1,
                recorded_at="2026-12-06T12:00:00+00:00",
                request=RecordedRequest(method="POST", url="https://api.example.com/v1/chat", normalized_url=""),
                response=RecordedResponse(
                    status=200,
                    body={"model": "gpt-4o-mini", "answer": "yes", "legacy_field": 1, "usage": {"prompt_tokens": 1000, "completion_tokens": 500}},
                ),
            )
            ix2 = CassetteInteraction(
                interaction_id="ix-0001",
                sequence=1,
                recorded_at="2026-12-06T12:05:00+00:00",
                request=RecordedRequest(method="POST", url="https://api.example.com/v1/chat", normalized_url=""),
                response=RecordedResponse(
                    status=201,
                    body={"model": "gpt-4o-mini", "answer": 42, "new_field": True, "usage": {"prompt_tokens": 1000, "completion_tokens": 500}},
                ),
            )
            save_cassette(c1_path, build_cassette("v1", [ix1]))
            save_cassette(c2_path, build_cassette("v2", [ix2]))

            proc = run_cli(
                "diff",
                str(c1_path),
                str(c2_path),
                "--pricing",
                '{"prompt_per_1k": 0.005, "completion_per_1k": 0.015}',
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)  # High-severity drift triggers FAIL
            rep = json.loads(proc.stdout)
            drift_types = {d["drift_type"] for d in rep["drifts"]}
            self.assertIn("STATUS_CHANGE", drift_types)
            self.assertIn("REMOVED_FIELD", drift_types)
            self.assertIn("ADDED_FIELD", drift_types)
            self.assertIn("TYPE_CHANGE", drift_types)
            self.assertAlmostEqual(rep["estimated_saved_usd"], 0.0125, places=6)

    def test_diff_reports_usage_latency_and_cost_regressions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_usage_diff_") as tmp:
            old_path = Path(tmp, "old.json")
            new_path = Path(tmp, "new.json")

            def cassette(tokens, latency):
                body = {"usage": {"prompt_tokens": tokens, "total_tokens": tokens}}
                request = RecordedRequest(method="POST", url="https://example.test/answer", normalized_url="")
                response = RecordedResponse(status=200, body=body, latency_ms=latency)
                interaction = CassetteInteraction("sample", 1, "2026-01-01T00:00:00Z", request, response)
                return build_cassette("usage", [interaction])

            save_cassette(old_path, cassette(100, 100))
            save_cassette(new_path, cassette(130, 150))
            options = ("diff", str(old_path), str(new_path), "--pricing", "prompt_per_1k=1")

            json_report = run_cli(*options, "--format", "json")
            self.assertEqual(json_report.returncode, 0, json_report.stderr)
            report = json.loads(json_report.stdout)
            self.assertEqual(report["checks"]["drift_check"], "WARNING")
            self.assertAlmostEqual(report["estimated_cost_delta_usd"], 0.03)
            warnings = {d["drift_type"] for d in report["drifts"] if d["severity"] == "medium"}
            self.assertEqual(warnings, {"TOKEN_INCREASE", "LATENCY_INCREASE"})

            for fmt in ("terminal", "markdown", "html"):
                with self.subTest(format=fmt):
                    result = run_cli(*options, "--format", fmt)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("TOKEN_INCREASE", result.stdout)
                    self.assertIn("LATENCY_INCREASE", result.stdout)
                    self.assertIn("Estimated cost change", result.stdout)
            raised_threshold = run_cli(
                *options, "--format", "json", "--token-increase-pct", "30",
                "--latency-increase-pct", "50",
            )
            self.assertEqual(raised_threshold.returncode, 0, raised_threshold.stderr)
            warnings = {d["drift_type"] for d in json.loads(raised_threshold.stdout)["drifts"]}
            self.assertFalse({"TOKEN_INCREASE", "LATENCY_INCREASE"} & warnings)

            no_pricing = run_cli("diff", str(old_path), str(new_path), "--format", "json")
            self.assertEqual(no_pricing.returncode, 0, no_pricing.stderr)
            self.assertNotIn("estimated_cost_delta_usd", json.loads(no_pricing.stdout))

            save_cassette(old_path, cassette(0, 0))
            zero_baseline = run_cli(*options, "--format", "json")
            self.assertEqual(zero_baseline.returncode, 0, zero_baseline.stderr)
            warnings = {d["drift_type"] for d in json.loads(zero_baseline.stdout)["drifts"]}
            self.assertFalse({"TOKEN_INCREASE", "LATENCY_INCREASE"} & warnings)

            invalid = run_cli(*options, "--token-increase-pct", "nan")
            self.assertEqual(invalid.returncode, 2)
            self.assertIn("finite non-negative percentages", invalid.stderr)

    def test_scrub_subcommand_rescrubs_and_respects_dry_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_scrub_") as tmp:
            path = Path(tmp) / "legacy.json"
            ix = CassetteInteraction(
                interaction_id="ix-0001",
                sequence=1,
                recorded_at="2026-12-06T12:00:00+00:00",
                request=RecordedRequest(
                    method="GET",
                    url="https://api.example.com/data",
                    normalized_url="https://api.example.com/data",
                    headers={"X-Legacy-Token": "top-secret-legacy"},
                    body={"custom_pin": "9988"},
                ),
                response=RecordedResponse(status=200, body={"ok": True}),
            )
            save_cassette(path, build_cassette("legacy", [ix]))
            orig_seal = load_cassette(path).sha256_seal

            dry = run_cli("scrub", str(path), "--redact-headers", "x-legacy-token", "--redact-keys", "custom_pin", "--dry-run")
            self.assertEqual(dry.returncode, 0)
            self.assertIn("top-secret-legacy", path.read_text(encoding="utf-8"))

            real = run_cli("scrub", str(path), "--redact-headers", "x-legacy-token", "--redact-keys", "custom_pin", "--format", "json")
            self.assertEqual(real.returncode, 0)
            rep = json.loads(real.stdout)
            self.assertEqual(rep["status"], "PASS")
            self.assertNotIn("top-secret-legacy", path.read_text(encoding="utf-8"))
            self.assertNotIn("9988", path.read_text(encoding="utf-8"))
            self.assertNotEqual(load_cassette(path).sha256_seal, orig_seal)

    def test_version_help_doctor_demo_and_install_host(self) -> None:
        ver = run_cli("--version")
        self.assertEqual(ver.returncode, 0)
        self.assertIn("0.1.0", ver.stdout)

        hlp = run_cli("--help")
        self.assertEqual(hlp.returncode, 0)
        for flag in ("--cassette", "--match-on", "--redact-headers", "--redact-keys", "--max-requests", "--offline", "--allow-live", "--pricing", "--timeout", "--config", "--output", "--format", "--verbose", "--quiet", "--dry-run"):
            self.assertIn(flag, hlp.stdout)

        doc = run_cli("doctor", "--format", "json")
        self.assertEqual(doc.returncode, 0)
        doc_json = json.loads(doc.stdout)
        self.assertEqual(doc_json["alias"], "tape")

        demo_html = run_cli("demo", "--format", "html")
        self.assertEqual(demo_html.returncode, 0)
        self.assertIn("Cassette Vault Inspector", demo_html.stdout)
        self.assertIn(REPLAY_PROVENANCE_TAG, demo_html.stdout)

        with tempfile.TemporaryDirectory(prefix="tape_host_") as tmp:
            inst = run_cli("install-host", "antigravity", "--workspace", tmp)
            self.assertEqual(inst.returncode, 0, inst.stderr)
            self.assertTrue((Path(tmp) / ".agents" / "skills" / "tape" / "SKILL.md").is_file())
            self.assertTrue((Path(tmp) / ".agents" / "skills" / "tape" / "scripts" / "tape.py").is_file())

    def test_config_markdown_quiet_match_on_and_allow_live(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_opts_") as tmp:
            tmp_dir = Path(tmp)
            cfg_path = tmp_dir / "tape.config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "match_on": ["method", "url", "headers", "body"],
                        "timeout": 8.0,
                        "format": "markdown",
                    }
                ),
                encoding="utf-8",
            )
            md_proc = run_cli("demo", "--config", str(cfg_path))
            self.assertEqual(md_proc.returncode, 0, md_proc.stderr)
            self.assertIn("# API Time Capsule (`tape`)", md_proc.stdout)
            self.assertIn("Request-Match Ledger", md_proc.stdout)

            quiet_proc = run_cli("demo", "--quiet")
            self.assertEqual(quiet_proc.returncode, 0, quiet_proc.stderr)
            self.assertEqual(len(quiet_proc.stdout.strip().splitlines()), 1)
            self.assertIn("[PASS]", quiet_proc.stdout)

            # Verify --allow-live fallback records new call with WARNING status
            cassette_path = tmp_dir / "allow-live.json"
            with EphemeralMockServer() as srv:
                base_url = srv.base_url
                with use_cassette(cassette_path, mode="record"):
                    direct_urlopen(f"{base_url}/v1/models", timeout=5).read()

                # Replay with --allow-live hitting a new endpoint
                with use_cassette(cassette_path, mode="replay", offline=False, allow_live=True) as rep:
                    direct_urlopen(f"{base_url}/v1/models", timeout=5).read()
                    req = urllib.request.Request(
                        f"{base_url}/v1/embeddings",
                        data=json.dumps({"model": "text-embedding-3-small", "input": "amber"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    direct_urlopen(req, timeout=5).read()
                    self.assertEqual(rep.replayed_count, 1)
                    self.assertEqual(rep.live_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Sample API suite demonstrating sanitized live recording, server shutdown, and 0-network offline replay."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent


def _resolve_scripts_dir() -> Path:
    candidates = [
        SUITE_DIR.parents[1] / "src",
        SUITE_DIR.parents[1] / "api-time-capsule" / "scripts",
        SUITE_DIR.parents[1] / "skills" / "tape" / "scripts",
    ]
    for cand in candidates:
        if (cand / "tape.py").is_file():
            return cand
    raise RuntimeError("Could not locate tape scripts directory.")


SCRIPTS_DIR = _resolve_scripts_dir()
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from engine.models import REPLAY_PROVENANCE_TAG  # noqa: E402
from engine.transport import use_cassette  # noqa: E402
from server import EphemeralMockServer  # noqa: E402


def call_sample_endpoints(base_url: str) -> tuple[dict, dict, str]:
    """Send sample GET + POST calls carrying realistic secrets that must be stripped before disk write."""
    # Bypass ambient corporate/sandbox HTTP_PROXY for direct local server calls when using in-process use_cassette
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    models_req = urllib.request.Request(
        f"{base_url}/v1/models?api_key=query-secret-999&env=eval",
        headers={"x-api-key": "sk-secret-header-1234567890abcdef"},
        method="GET",
    )
    with opener.open(models_req, timeout=5) as r1:
        models_data = json.loads(r1.read().decode("utf-8"))
        prov_header = r1.getheader("X-Tape-Provenance") or ""

    chat_payload = json.dumps(
        {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Freeze this flaky endpoint in amber"}],
            "client_token": "ghp_sampleclienttoken1234567890",
        }
    ).encode("utf-8")
    chat_req = urllib.request.Request(
        f"{base_url}/v1/chat/completions",
        data=chat_payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer sk-secret-live-9876543210abcdef",
        },
        method="POST",
    )
    with opener.open(chat_req, timeout=5) as r2:
        chat_data = json.loads(r2.read().decode("utf-8"))

    return models_data, chat_data, prov_header


class MockLLMSuiteTest(unittest.TestCase):
    def test_record_sanitized_then_shutdown_then_offline_replay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tape_suite_") as tmp:
            cassette_path = Path(tmp) / "llm-vault.json"

            # 1. Start ephemeral server and record with live secrets in headers, query, and body
            with EphemeralMockServer() as srv:
                base_url = srv.base_url
                with use_cassette(cassette_path, mode="record") as rec_session:
                    live_models, live_chat, _ = call_sample_endpoints(base_url)
                    self.assertEqual(rec_session.live_count, 2)
                    self.assertGreaterEqual(rec_session.redaction_count, 4)

            # 2. Server is now closed; verify cassette disk contents contain ZERO raw secrets
            raw_disk = cassette_path.read_text(encoding="utf-8")
            self.assertNotIn("sk-secret-live-9876543210abcdef", raw_disk)
            self.assertNotIn("sk-secret-header-1234567890abcdef", raw_disk)
            self.assertNotIn("query-secret-999", raw_disk)
            self.assertNotIn("secret-cookie-token-xyz", raw_disk)
            self.assertNotIn("ghp_sampleclienttoken1234567890", raw_disk)

            # 3. Replay against the dead URL with strict 0-network offline enforcement
            with use_cassette(cassette_path, mode="replay", offline=True) as rep_session:
                rep_models, rep_chat, prov = call_sample_endpoints(base_url)
                self.assertEqual(rep_session.replayed_count, 2)
                self.assertEqual(rep_session.live_count, 0)
                self.assertEqual(prov, REPLAY_PROVENANCE_TAG)
                self.assertEqual(rep_models["data"][0]["id"], live_models["data"][0]["id"])
                self.assertEqual(
                    rep_chat["choices"][0]["message"]["content"],
                    live_chat["choices"][0]["message"]["content"],
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)

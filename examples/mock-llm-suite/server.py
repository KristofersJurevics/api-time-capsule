"""Ephemeral zero-dependency stdlib HTTP sample API server for API Time Capsule demos and tests."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from typing import Any


class _ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class EphemeralMockServer:
    """Starts a deterministic local LLM-like JSON API on 127.0.0.1:0 and shuts down cleanly."""

    def __init__(self) -> None:
        self._server: _ThreadingServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self.request_log: list[dict[str, Any]] = []

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> str:
        outer = self

        class MockHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8", errors="replace"))
                    return data if isinstance(data, dict) else {"raw": data}
                except json.JSONDecodeError:
                    return {}

            def _reply(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Set-Cookie", "vault_session=secret-cookie-token-xyz; HttpOnly")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                outer.request_log.append({"method": "GET", "path": self.path})
                if self.path.startswith("/v1/models"):
                    self._reply(
                        200,
                        {
                            "object": "list",
                            "data": [
                                {"id": "gpt-4o-mini", "owned_by": "mock-vault"},
                                {"id": "text-embedding-3-small", "owned_by": "mock-vault"},
                            ],
                        },
                    )
                    return
                self._reply(404, {"error": "unknown_route", "path": self.path})

            def do_POST(self) -> None:
                outer.request_log.append({"method": "POST", "path": self.path})
                body = self._read_json()
                if self.path.startswith("/v1/chat/completions"):
                    model = str(body.get("model", "gpt-4o-mini"))
                    messages = body.get("messages") or []
                    prompt_text = ""
                    if isinstance(messages, list) and messages:
                        last = messages[-1]
                        if isinstance(last, dict):
                            prompt_text = str(last.get("content", ""))
                    self._reply(
                        200,
                        {
                            "id": "chatcmpl-amber-001",
                            "object": "chat.completion",
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {
                                        "role": "assistant",
                                        "content": f"Amber snapshot for: {prompt_text[:60]}",
                                    },
                                    "finish_reason": "stop",
                                }
                            ],
                            "usage": {
                                "prompt_tokens": 120,
                                "completion_tokens": 45,
                                "total_tokens": 165,
                            },
                        },
                    )
                    return

                if self.path.startswith("/v1/embeddings"):
                    model = str(body.get("model", "text-embedding-3-small"))
                    self._reply(
                        200,
                        {
                            "object": "list",
                            "model": model,
                            "data": [{"object": "embedding", "index": 0, "embedding": [0.12, -0.34, 0.56]}],
                            "usage": {"prompt_tokens": 32, "completion_tokens": 0, "total_tokens": 32},
                        },
                    )
                    return

                self._reply(404, {"error": "unknown_route", "path": self.path})

        self._server = _ThreadingServer(("127.0.0.1", 0), MockHandler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "EphemeralMockServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


if __name__ == "__main__":
    import time

    with EphemeralMockServer() as srv:
        print(f"EphemeralMockServer listening on {srv.base_url}")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass

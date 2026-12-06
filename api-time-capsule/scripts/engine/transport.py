"""Zero-dependency localhost HTTP proxy, in-process urllib/http.client recorder/replayer, and optional vcrpy adapter."""

from __future__ import annotations

import contextlib
import http.client
import http.server
import importlib.metadata
import importlib.util
import io
import json
import os
import socketserver
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterator

from .cassette_store import (
    DEFAULT_MATCH_ON,
    build_cassette,
    compute_request_fingerprint,
    extract_usage,
    load_cassette,
    normalize_url,
    parse_body_payload,
    save_cassette,
    utc_now_iso,
    verify_cassette_seal,
)
from .models import (
    LIVE_PROVENANCE_TAG,
    REPLAY_PROVENANCE_TAG,
    Cassette,
    CassetteInteraction,
    RecordedRequest,
    RecordedResponse,
    RedactionAudit,
)
from .offline_guard import RequestMismatchError, match_cassette_request, offline_socket_guard
from .redactor import RedactionBlockedError, scrub_interaction_dict


class BudgetExceededError(RuntimeError):
    """Raised when live recording exceeds the configured --max-requests budget."""


def detect_vcrpy() -> dict[str, Any]:
    """Detect optional vcrpy installation without making it a hard dependency."""
    spec = importlib.util.find_spec("vcr")
    if spec is None:
        return {"installed": False, "version": None}
    try:
        ver = importlib.metadata.version("vcrpy")
    except Exception:
        ver = "installed"
    return {"installed": True, "version": ver}


def export_to_vcrpy_dict(cassette: Cassette) -> dict[str, Any]:
    """Convert an API Time Capsule cassette into a sanitized vcrpy-compatible dict structure."""
    vcr_interactions: list[dict[str, Any]] = []
    for ix in cassette.interactions:
        body_text = (
            json.dumps(ix.response.body, ensure_ascii=False)
            if isinstance(ix.response.body, (dict, list))
            else str(ix.response.body)
        )
        req_body_text = (
            json.dumps(ix.request.body, ensure_ascii=False)
            if isinstance(ix.request.body, (dict, list))
            else str(ix.request.body)
        )
        vcr_interactions.append(
            {
                "request": {
                    "method": ix.request.method,
                    "uri": ix.request.normalized_url,
                    "body": req_body_text,
                    "headers": {k: [v] for k, v in ix.request.headers.items()},
                },
                "response": {
                    "status": {"code": ix.response.status, "message": ix.response.reason},
                    "headers": {k: [v] for k, v in ix.response.headers.items()},
                    "body": {"string": body_text},
                },
            }
        )
    return {"version": 1, "interactions": vcr_interactions}


def _body_to_bytes(body: Any) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    if isinstance(body, (dict, list)):
        return json.dumps(body, ensure_ascii=False).encode("utf-8")
    return str(body).encode("utf-8")


def _build_http_message(headers: dict[str, str], *, provenance: str) -> http.client.HTTPMessage:
    msg = http.client.HTTPMessage()
    has_prov = False
    for k, v in headers.items():
        kl = k.lower()
        # Strip hop-by-hop transfer headers that confuse buffered synthetic reads
        if kl in ("transfer-encoding", "content-length", "connection"):
            continue
        if kl == "x-tape-provenance":
            has_prov = True
        msg.add_header(k, str(v))
    if not has_prov:
        msg.add_header("X-Tape-Provenance", provenance)
    return msg


class _SyntheticHTTPResponse:
    """Drop-in http.client.HTTPResponse compatible object for urllib/http.client replay."""

    def __init__(
        self,
        status: int,
        reason: str,
        headers: dict[str, str],
        body_bytes: bytes,
        *,
        provenance: str = REPLAY_PROVENANCE_TAG,
    ) -> None:
        self.status = int(status)
        self.code = int(status)
        self.reason = reason or "OK"
        self.version = 11
        self._stream = io.BytesIO(body_bytes)
        self.fp = self._stream
        self._headers = _build_http_message(headers, provenance=provenance)
        self.msg = self._headers
        self.headers = self._headers
        self._closed = False
        self.chunked = False
        self.length = len(body_bytes)

    def read(self, amt: int | None = -1) -> bytes:
        if amt is None or amt < 0:
            return self._stream.read()
        return self._stream.read(amt)

    def read1(self, amt: int = -1) -> bytes:
        return self.read(amt)

    def readline(self, limit: int = -1) -> bytes:
        return self._stream.readline(limit)

    def readlines(self, hint: int = -1) -> list[bytes]:
        return self._stream.readlines(hint)

    def readable(self) -> bool:
        return not self._closed

    def info(self) -> http.client.HTTPMessage:
        return self._headers

    def getheader(self, name: str, default: Any = None) -> Any:
        val = self._headers.get(name)
        return default if val is None else val

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers.items())

    def getcode(self) -> int:
        return self.status

    def isclosed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True
        self._stream.close()

    def __enter__(self) -> "_SyntheticHTTPResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __iter__(self) -> Iterator[bytes]:
        return iter(self._stream)


class CassetteSession:
    """Runtime ledger and session state for record/replay operations."""

    def __init__(
        self,
        cassette_path: Path,
        *,
        mode: str = "replay",
        match_on: list[str] | None = None,
        redact_headers: set[str] | None = None,
        redact_keys: set[str] | None = None,
        max_requests: int | None = None,
        offline: bool = True,
        allow_live: bool = False,
        timeout: float = 15.0,
        dry_run: bool = False,
    ) -> None:
        self.cassette_path = Path(cassette_path)
        self.mode = mode
        self.match_on = list(match_on or DEFAULT_MATCH_ON)
        self.redact_headers = set(redact_headers or set())
        self.redact_keys = set(redact_keys or set())
        self.max_requests = max_requests
        self.offline = offline
        self.allow_live = allow_live
        self.timeout = timeout
        self.dry_run = dry_run

        self.live_count = 0
        self.replayed_count = 0
        self.blocked_count = 0
        self.unmatched_count = 0
        self.redaction_count = 0
        self.redaction_blocked = False
        self.seal_valid: bool | None = None
        self.ledger: list[dict[str, Any]] = []
        self.mismatches: list[dict[str, Any]] = []
        self.used_counts: dict[str, int] = {}
        self._lock = threading.Lock()

        if self.mode == "record":
            self.cassette = build_cassette(
                self.cassette_path.stem,
                match_on=self.match_on,
                redaction_policy={
                    "fail_closed": True,
                    "extra_headers": sorted(self.redact_headers),
                    "extra_keys": sorted(self.redact_keys),
                },
            )
            self.seal_valid = True
        else:
            self.cassette = load_cassette(self.cassette_path)
            self.seal_valid = verify_cassette_seal(self.cassette)

    def record_interaction(
        self,
        *,
        method: str,
        url: str,
        req_headers: dict[str, str],
        req_body: Any,
        status: int,
        reason: str,
        resp_headers: dict[str, str],
        resp_body: Any,
        latency_ms: float,
    ) -> CassetteInteraction:
        with self._lock:
            seq = len(self.cassette.interactions) + 1
            norm = normalize_url(url, extra_keys=self.redact_keys)
            parsed_req = parse_body_payload(req_body)
            parsed_resp = parse_body_payload(resp_body)
            raw_dict = {
                "interaction_id": f"ix-{seq:04d}",
                "sequence": seq,
                "recorded_at": utc_now_iso(),
                "request": {
                    "method": method.upper(),
                    "url": url,
                    "normalized_url": norm,
                    "headers": dict(req_headers),
                    "body": parsed_req,
                    "fingerprint": "",
                },
                "response": {
                    "status": int(status),
                    "reason": reason or "OK",
                    "headers": dict(resp_headers),
                    "body": parsed_resp,
                    "latency_ms": round(latency_ms, 2),
                    "provenance": LIVE_PROVENANCE_TAG,
                },
                "redaction": RedactionAudit().to_dict(),
                "usage": extract_usage(parsed_resp),
            }
            try:
                scrubbed, audit = scrub_interaction_dict(
                    raw_dict,
                    extra_headers=self.redact_headers,
                    extra_keys=self.redact_keys,
                )
            except RedactionBlockedError:
                self.redaction_blocked = True
                self.blocked_count += 1
                raise

            s_req = scrubbed["request"]
            s_req["normalized_url"] = normalize_url(s_req["url"], extra_keys=self.redact_keys)
            s_req["fingerprint"] = compute_request_fingerprint(
                s_req["method"],
                s_req["normalized_url"],
                s_req.get("headers", {}),
                s_req.get("body", ""),
                match_on=self.match_on,
            )
            s_resp = scrubbed["response"]
            ix = CassetteInteraction(
                interaction_id=scrubbed["interaction_id"],
                sequence=seq,
                recorded_at=scrubbed["recorded_at"],
                request=RecordedRequest(
                    method=s_req["method"],
                    url=s_req["url"],
                    normalized_url=s_req["normalized_url"],
                    headers=s_req.get("headers", {}),
                    body=s_req.get("body", ""),
                    fingerprint=s_req["fingerprint"],
                ),
                response=RecordedResponse(
                    status=int(s_resp["status"]),
                    reason=s_resp.get("reason", "OK"),
                    headers=s_resp.get("headers", {}),
                    body=s_resp.get("body", ""),
                    latency_ms=float(s_resp.get("latency_ms", 0.0)),
                    provenance=LIVE_PROVENANCE_TAG,
                ),
                redaction=audit,
                usage=scrubbed.get("usage", {}),
            )
            self.cassette.interactions.append(ix)
            self.live_count += 1
            self.redaction_count += audit.redacted_count
            self.ledger.append(
                {
                    "interaction_id": ix.interaction_id,
                    "mode": "LIVE",
                    "method": ix.request.method,
                    "url": ix.request.normalized_url,
                    "fingerprint": ix.request.fingerprint[:16],
                    "status": ix.response.status,
                    "provenance": LIVE_PROVENANCE_TAG,
                    "redacted_count": audit.redacted_count,
                    "latency_ms": ix.response.latency_ms,
                }
            )
            return ix

    def replay_lookup(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Any,
    ) -> CassetteInteraction:
        with self._lock:
            res = match_cassette_request(
                self.cassette,
                method=method,
                url=url,
                headers=headers,
                body=body,
                match_on=self.match_on,
                used_counts=self.used_counts,
                extra_headers=self.redact_headers,
                extra_keys=self.redact_keys,
            )
            if res.matched and res.interaction is not None:
                ix = res.interaction
                self.replayed_count += 1
                self.ledger.append(
                    {
                        "interaction_id": ix.interaction_id,
                        "mode": "REPLAYED",
                        "method": ix.request.method,
                        "url": ix.request.normalized_url,
                        "fingerprint": ix.request.fingerprint[:16],
                        "status": ix.response.status,
                        "provenance": REPLAY_PROVENANCE_TAG,
                        "redacted_count": ix.redaction.redacted_count,
                        "latency_ms": 0.0,
                    }
                )
                return ix

            self.unmatched_count += 1
            self.blocked_count += 1
            self.mismatches.append(
                {
                    "method": method.upper(),
                    "url": normalize_url(url, extra_keys=self.redact_keys),
                    "reason": res.reason,
                    "candidates": res.mismatches,
                }
            )
            self.ledger.append(
                {
                    "interaction_id": "UNMATCHED",
                    "mode": "BLOCKED",
                    "method": method.upper(),
                    "url": normalize_url(url, extra_keys=self.redact_keys),
                    "fingerprint": "-",
                    "status": 502,
                    "provenance": "REJECTED_UNRECORDED_REQUEST",
                    "redacted_count": 0,
                    "latency_ms": 0.0,
                }
            )
            raise RequestMismatchError(res.reason, mismatches=res.mismatches)

    def save_if_dirty(self) -> int:
        """Persist recorded cassette fail-closed."""
        if self.redaction_blocked:
            raise RedactionBlockedError(
                "REDACTION_BLOCKED: Aborting cassette disk write after post-scrub secret detection."
            )
        if self.mode != "record" and not (self.allow_live and self.live_count > 0):
            return 0
        try:
            sealed, total_red = save_cassette(
                self.cassette_path,
                self.cassette,
                extra_headers=self.redact_headers,
                extra_keys=self.redact_keys,
                dry_run=self.dry_run,
            )
            self.cassette = sealed
            self.seal_valid = True
            return total_red
        except RedactionBlockedError:
            self.redaction_blocked = True
            self.blocked_count += 1
            raise


@contextlib.contextmanager
def use_cassette(
    cassette_path: str | Path,
    *,
    mode: str = "replay",
    match_on: list[str] | None = None,
    redact_headers: set[str] | None = None,
    redact_keys: set[str] | None = None,
    max_requests: int | None = None,
    offline: bool = True,
    allow_live: bool = False,
    timeout: float = 15.0,
    dry_run: bool = False,
) -> Iterator[CassetteSession]:
    """In-process context manager intercepting Python urllib/http.client calls."""
    session = CassetteSession(
        Path(cassette_path),
        mode=mode,
        match_on=match_on,
        redact_headers=redact_headers,
        redact_keys=redact_keys,
        max_requests=max_requests,
        offline=offline,
        allow_live=allow_live,
        timeout=timeout,
        dry_run=dry_run,
    )

    orig_request = http.client.HTTPConnection.request
    orig_getresponse = http.client.HTTPConnection.getresponse

    def _build_full_url(conn: http.client.HTTPConnection, target: str) -> str:
        if target.startswith(("http://", "https://")):
            return target
        scheme = "https" if isinstance(conn, http.client.HTTPSConnection) else "http"
        port = conn.port
        default_port = 443 if scheme == "https" else 80
        host = conn.host
        path = target if target.startswith("/") else f"/{target}"
        if port and port != default_port:
            return f"{scheme}://{host}:{port}{path}"
        return f"{scheme}://{host}{path}"

    def patched_request(
        self: http.client.HTTPConnection,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        *,
        encode_chunked: bool = False,
    ) -> Any:
        full_url = _build_full_url(self, url)
        hdrs = dict(headers or {})
        raw_body = body.read() if hasattr(body, "read") else body
        if isinstance(raw_body, (bytes, bytearray)):
            body_val: Any = bytes(raw_body).decode("utf-8", errors="replace")
        else:
            body_val = raw_body if raw_body is not None else ""

        if session.mode == "replay":
            try:
                ix = session.replay_lookup(method=method, url=full_url, headers=hdrs, body=body_val)
                resp_bytes = _body_to_bytes(ix.response.body)
                self._tape_pending_response = _SyntheticHTTPResponse(  # type: ignore[attr-defined]
                    ix.response.status,
                    ix.response.reason,
                    ix.response.headers,
                    resp_bytes,
                    provenance=REPLAY_PROVENANCE_TAG,
                )
                return None
            except RequestMismatchError:
                if not session.allow_live:
                    raise

        # Live capture path (record mode or allow_live fallback)
        if session.max_requests is not None and session.live_count >= session.max_requests:
            session.blocked_count += 1
            raise BudgetExceededError(
                f"MAX_REQUESTS_EXCEEDED: Refusing live request #{session.live_count + 1} "
                f"(budget is {session.max_requests})."
            )
        self._tape_live_meta = {  # type: ignore[attr-defined]
            "method": method.upper(),
            "url": full_url,
            "headers": hdrs,
            "body": body_val,
            "start": time.perf_counter(),
        }
        return orig_request(self, method, url, body=raw_body, headers=hdrs, encode_chunked=encode_chunked)

    def patched_getresponse(self: http.client.HTTPConnection) -> Any:
        pending = getattr(self, "_tape_pending_response", None)
        if pending is not None:
            delattr(self, "_tape_pending_response")
            return pending

        resp = orig_getresponse(self)
        live_meta = getattr(self, "_tape_live_meta", None)
        if live_meta is not None:
            delattr(self, "_tape_live_meta")
            elapsed_ms = (time.perf_counter() - live_meta["start"]) * 1000.0
            raw_bytes = resp.read()
            resp_headers = {k: v for k, v in resp.getheaders()}
            session.record_interaction(
                method=live_meta["method"],
                url=live_meta["url"],
                req_headers=live_meta["headers"],
                req_body=live_meta["body"],
                status=resp.status,
                reason=resp.reason,
                resp_headers=resp_headers,
                resp_body=raw_bytes,
                latency_ms=elapsed_ms,
            )
            return _SyntheticHTTPResponse(
                resp.status,
                resp.reason,
                resp_headers,
                raw_bytes,
                provenance=LIVE_PROVENANCE_TAG,
            )
        return resp

    guard_enabled = session.mode == "replay" and session.offline and not session.allow_live
    http.client.HTTPConnection.request = patched_request  # type: ignore[method-assign]
    http.client.HTTPConnection.getresponse = patched_getresponse  # type: ignore[method-assign]
    try:
        with offline_socket_guard(enabled=guard_enabled, allow_loopback=True):
            yield session
    finally:
        http.client.HTTPConnection.request = orig_request  # type: ignore[method-assign]
        http.client.HTTPConnection.getresponse = orig_getresponse  # type: ignore[method-assign]
        if session.mode == "record" or (session.allow_live and session.live_count > 0):
            session.save_if_dirty()


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class TapeProxyServer:
    """Zero-dependency localhost HTTP record/replay proxy server."""

    def __init__(self, session: CassetteSession, *, upstream_url: str | None = None) -> None:
        self.session = session
        self.upstream_url = upstream_url.rstrip("/") if upstream_url else None
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> str:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _resolve_target_url(self) -> str | None:
                if self.path.startswith(("http://", "https://")):
                    return self.path
                target_hdr = self.headers.get("X-Tape-Target")
                if target_hdr:
                    base = target_hdr.rstrip("/")
                    suffix = self.path if self.path.startswith("/") else f"/{self.path}"
                    return base + suffix
                if outer.upstream_url:
                    suffix = self.path if self.path.startswith("/") else f"/{self.path}"
                    return outer.upstream_url + suffix
                return None

            def _send_json(self, status: int, payload: dict[str, Any], *, provenance: str) -> None:
                raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Tape-Provenance", provenance)
                self.end_headers()
                self.wfile.write(raw)

            def _handle_any(self) -> None:
                content_len = int(self.headers.get("Content-Length", "0") or "0")
                req_bytes = self.rfile.read(content_len) if content_len > 0 else b""
                req_text = req_bytes.decode("utf-8", errors="replace") if req_bytes else ""
                req_headers = {k: v for k, v in self.headers.items()}
                target_url = self._resolve_target_url()
                if not target_url:
                    self._send_json(
                        400,
                        {"error": "TAPE_MISSING_TARGET", "detail": "Use HTTP_PROXY or set X-Tape-Target / --upstream."},
                        provenance="PROXY_ERROR",
                    )
                    return

                if outer.session.mode == "replay":
                    try:
                        ix = outer.session.replay_lookup(
                            method=self.command,
                            url=target_url,
                            headers=req_headers,
                            body=req_text,
                        )
                        body_bytes = _body_to_bytes(ix.response.body)
                        self.send_response(ix.response.status, ix.response.reason)
                        for hk, hv in ix.response.headers.items():
                            if hk.lower() in ("transfer-encoding", "content-length", "connection", "x-tape-provenance"):
                                continue
                            self.send_header(hk, hv)
                        self.send_header("Content-Length", str(len(body_bytes)))
                        self.send_header("X-Tape-Provenance", REPLAY_PROVENANCE_TAG)
                        self.end_headers()
                        if self.command != "HEAD":
                            self.wfile.write(body_bytes)
                        return
                    except RequestMismatchError as err:
                        if not outer.session.allow_live:
                            self._send_json(
                                502,
                                {
                                    "error": "TAPE_REQUEST_MISMATCH",
                                    "reason": str(err),
                                    "mismatches": err.mismatches,
                                },
                                provenance="REJECTED_UNRECORDED_REQUEST",
                            )
                            return

                # Live record / allow-live forwarding
                if (
                    outer.session.max_requests is not None
                    and outer.session.live_count >= outer.session.max_requests
                ):
                    outer.session.blocked_count += 1
                    self._send_json(
                        429,
                        {
                            "error": "TAPE_BUDGET_EXCEEDED",
                            "detail": f"Max live requests budget ({outer.session.max_requests}) exhausted.",
                        },
                        provenance="BUDGET_BLOCKED",
                    )
                    return

                fwd_headers = {
                    k: v
                    for k, v in req_headers.items()
                    if k.lower() not in ("host", "proxy-connection", "content-length", "x-tape-target")
                }
                req = urllib.request.Request(
                    target_url,
                    data=req_bytes if req_bytes else None,
                    headers=fwd_headers,
                    method=self.command,
                )
                t0 = time.perf_counter()
                try:
                    # Bypass system HTTP_PROXY for upstream call itself
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(req, timeout=outer.session.timeout) as resp:
                        resp_bytes = resp.read()
                        resp_status = resp.status
                        resp_reason = getattr(resp, "reason", "OK")
                        resp_hdrs = {k: v for k, v in resp.headers.items()}
                except urllib.error.HTTPError as err:
                    resp_bytes = err.read()
                    resp_status = err.code
                    resp_reason = err.reason
                    resp_hdrs = {k: v for k, v in err.headers.items()} if err.headers else {}
                except Exception as exc:
                    self._send_json(
                        502,
                        {"error": "TAPE_UPSTREAM_ERROR", "detail": str(exc)},
                        provenance="UPSTREAM_ERROR",
                    )
                    return

                elapsed = (time.perf_counter() - t0) * 1000.0
                try:
                    outer.session.record_interaction(
                        method=self.command,
                        url=target_url,
                        req_headers=req_headers,
                        req_body=req_text,
                        status=resp_status,
                        reason=resp_reason,
                        resp_headers=resp_hdrs,
                        resp_body=resp_bytes,
                        latency_ms=elapsed,
                    )
                except RedactionBlockedError as err:
                    self._send_json(500, {"error": "REDACTION_BLOCKED", "detail": str(err)}, provenance="REDACTION_BLOCKED")
                    return

                self.send_response(resp_status, resp_reason)
                for hk, hv in resp_hdrs.items():
                    if hk.lower() in ("transfer-encoding", "content-length", "connection"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.send_header("X-Tape-Provenance", LIVE_PROVENANCE_TAG)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp_bytes)

            def do_GET(self) -> None:
                self._handle_any()

            def do_POST(self) -> None:
                self._handle_any()

            def do_PUT(self) -> None:
                self._handle_any()

            def do_PATCH(self) -> None:
                self._handle_any()

            def do_DELETE(self) -> None:
                self._handle_any()

            def do_HEAD(self) -> None:
                self._handle_any()

            def do_OPTIONS(self) -> None:
                self._handle_any()

        self._server = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.proxy_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "TapeProxyServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def run_command_with_proxy(
    command: list[str],
    session: CassetteSession,
    *,
    upstream_url: str | None = None,
    cwd: Path | None = None,
) -> tuple[int, str, str]:
    """Run an external command routed through the localhost record/replay proxy."""
    with TapeProxyServer(session, upstream_url=upstream_url) as proxy:
        env = os.environ.copy()
        env["HTTP_PROXY"] = proxy.proxy_url
        env["http_proxy"] = proxy.proxy_url
        env.pop("NO_PROXY", None)
        env.pop("no_proxy", None)
        env["TAPE_PROXY_URL"] = proxy.proxy_url
        env["TAPE_CASSETTE"] = str(session.cassette_path)
        env["TAPE_MODE"] = session.mode
        env["TAPE_OFFLINE"] = "1" if session.offline else "0"
        if upstream_url:
            env["TAPE_UPSTREAM_URL"] = upstream_url
        proc = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    if session.mode == "record" or (session.allow_live and session.live_count > 0):
        session.save_if_dirty()
    return proc.returncode, proc.stdout or "", proc.stderr or ""

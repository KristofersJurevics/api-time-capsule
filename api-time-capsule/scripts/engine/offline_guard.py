"""Strict replay-only matching, structured request-mismatch diffs, and offline socket guard."""

from __future__ import annotations

import contextlib
import ipaddress
import socket
from typing import Any, Iterator

from .cassette_store import (
    DEFAULT_MATCH_ON,
    IGNORED_FINGERPRINT_HEADERS,
    canonical_body_text,
    compute_request_fingerprint,
    normalize_url,
)
from .models import Cassette, CassetteInteraction, MatchResult
from .redactor import scrub_headers, scrub_value


class OfflineNetworkBlockedError(RuntimeError):
    """Raised when outbound non-loopback network traffic is attempted under --offline."""


class RequestMismatchError(RuntimeError):
    """Raised during strict replay when an incoming request does not match any cassette entry."""

    def __init__(self, message: str, mismatches: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self.mismatches = mismatches or []


def _is_loopback_host(host: Any) -> bool:
    if not host:
        return True
    if isinstance(host, bytes):
        host = host.decode("utf-8", errors="ignore")
    h = str(host).strip().lower()
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0", ""):
        return True
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
        return ip.is_loopback
    except ValueError:
        return False


@contextlib.contextmanager
def offline_socket_guard(*, enabled: bool = True, allow_loopback: bool = True) -> Iterator[None]:
    """Block outbound network connections at socket level while --offline is active."""
    if not enabled:
        yield
        return

    orig_create_connection = socket.create_connection
    orig_socket_connect = socket.socket.connect
    orig_socket_connect_ex = socket.socket.connect_ex

    def _check_address(address: Any) -> None:
        if isinstance(address, tuple) and len(address) >= 1:
            host = address[0]
            if allow_loopback and _is_loopback_host(host):
                return
            raise OfflineNetworkBlockedError(
                f"OFFLINE_BLOCKED: Outbound network connection to '{host}' rejected by --offline vault guard."
            )

    def guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        _check_address(address)
        return orig_create_connection(address, *args, **kwargs)

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if self.family in (socket.AF_INET, socket.AF_INET6):
            _check_address(address)
        return orig_socket_connect(self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> Any:
        if self.family in (socket.AF_INET, socket.AF_INET6):
            _check_address(address)
        return orig_socket_connect_ex(self, address)

    socket.create_connection = guarded_create_connection  # type: ignore[assignment]
    socket.socket.connect = guarded_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = guarded_connect_ex  # type: ignore[method-assign]
    try:
        yield
    finally:
        socket.create_connection = orig_create_connection  # type: ignore[assignment]
        socket.socket.connect = orig_socket_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = orig_socket_connect_ex  # type: ignore[method-assign]


def _build_mismatch_diff(
    actual_method: str,
    actual_norm_url: str,
    actual_headers: dict[str, str],
    actual_body: Any,
    candidate: CassetteInteraction,
    match_on: list[str],
) -> dict[str, Any]:
    diffs: list[dict[str, Any]] = []
    if "method" in match_on and actual_method.upper() != candidate.request.method.upper():
        diffs.append(
            {
                "field": "method",
                "expected": candidate.request.method,
                "actual": actual_method.upper(),
            }
        )
    if "url" in match_on and actual_norm_url != candidate.request.normalized_url:
        diffs.append(
            {
                "field": "url",
                "expected": candidate.request.normalized_url,
                "actual": actual_norm_url,
            }
        )
    if "body" in match_on:
        exp_b = canonical_body_text(candidate.request.body)
        act_b = canonical_body_text(scrub_value(actual_body))
        if exp_b != act_b:
            diffs.append(
                {
                    "field": "body",
                    "expected": exp_b[:240],
                    "actual": act_b[:240],
                }
            )
    if "headers" in match_on:
        exp_h = {
            k.lower(): v
            for k, v in candidate.request.headers.items()
            if k.lower() not in IGNORED_FINGERPRINT_HEADERS
        }
        act_h = {
            k.lower(): v
            for k, v in scrub_headers(actual_headers).items()
            if k.lower() not in IGNORED_FINGERPRINT_HEADERS
        }
        if exp_h != act_h:
            diffs.append(
                {
                    "field": "headers",
                    "expected": exp_h,
                    "actual": act_h,
                }
            )
    return {
        "candidate_id": candidate.interaction_id,
        "candidate_method": candidate.request.method,
        "candidate_url": candidate.request.normalized_url,
        "diffs": diffs,
    }


def match_cassette_request(
    cassette: Cassette,
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: Any = "",
    match_on: list[str] | None = None,
    used_counts: dict[str, int] | None = None,
    extra_headers: set[str] | None = None,
    extra_keys: set[str] | None = None,
) -> MatchResult:
    """Match an incoming request against recorded cassette interactions with mismatch diffs."""
    criteria = [c.strip().lower() for c in (match_on or cassette.match_on or DEFAULT_MATCH_ON) if c.strip()]
    clean_headers = scrub_headers(headers or {}, extra_headers=extra_headers)
    clean_body = scrub_value(body, extra_keys=extra_keys)
    norm_url = normalize_url(url, extra_keys=extra_keys)
    fp = compute_request_fingerprint(method, norm_url, clean_headers, clean_body, match_on=criteria)

    counts = used_counts if used_counts is not None else {}
    exact_matches: list[CassetteInteraction] = []
    for ix in cassette.interactions:
        ix_fp = compute_request_fingerprint(
            ix.request.method,
            ix.request.normalized_url,
            ix.request.headers,
            ix.request.body,
            match_on=criteria,
        )
        if ix_fp == fp:
            exact_matches.append(ix)

    if exact_matches:
        # Prefer first unused interaction so repeated identical requests play back in sequence
        chosen = exact_matches[0]
        for ix in exact_matches:
            if counts.get(ix.interaction_id, 0) == 0:
                chosen = ix
                break
        counts[chosen.interaction_id] = counts.get(chosen.interaction_id, 0) + 1
        return MatchResult(
            matched=True,
            interaction=chosen,
            replay_count=counts[chosen.interaction_id],
            reason="Exact canonical fingerprint match.",
        )

    # Build structured mismatch diffs against nearest recorded interactions (same method+path first)
    scored_candidates: list[tuple[int, CassetteInteraction]] = []
    for ix in cassette.interactions:
        score = 0
        if ix.request.method.upper() == method.upper():
            score += 2
        if ix.request.normalized_url == norm_url:
            score += 3
        elif norm_url.split("?")[0] == ix.request.normalized_url.split("?")[0]:
            score += 1
        scored_candidates.append((score, ix))
    scored_candidates.sort(key=lambda pair: pair[0], reverse=True)

    mismatches = [
        _build_mismatch_diff(method, norm_url, clean_headers, clean_body, ix, criteria)
        for _, ix in scored_candidates[:3]
    ]
    if not cassette.interactions:
        reason = f"Cassette '{cassette.cassette_id}' is empty; cannot replay {method.upper()} {norm_url}."
    else:
        reason = (
            f"Unexpected request {method.upper()} {norm_url} (fingerprint {fp[:12]}...) "
            f"did not match any of {len(cassette.interactions)} recorded interaction(s)."
        )
    return MatchResult(matched=False, interaction=None, replay_count=0, reason=reason, mismatches=mismatches)

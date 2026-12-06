"""Versioned JSON cassette vault, canonical request fingerprinting, and SHA-256 sealing."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .models import (
    CASSETTE_SCHEMA_VERSION,
    LIVE_PROVENANCE_TAG,
    Cassette,
    CassetteInteraction,
    RecordedRequest,
    RecordedResponse,
    RedactionAudit,
)
from .redactor import (
    RedactionBlockedError,
    scrub_interaction_dict,
    scrub_url,
    scrub_value,
    verify_clean_payload,
)

DEFAULT_MATCH_ON = ["method", "url", "body"]
IGNORED_FINGERPRINT_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "proxy-connection",
        "keep-alive",
        "accept-encoding",
        "user-agent",
        "date",
        "x-request-id",
        "x-amzn-trace-id",
    }
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_url(
    raw_url: str,
    *,
    extra_keys: set[str] | None = None,
    audit: RedactionAudit | None = None,
) -> str:
    """Scrub secrets and normalize scheme, host, default port, path, and sorted query params."""
    scrubbed = scrub_url(raw_url, extra_keys=extra_keys, audit=audit)
    parts = urlsplit(scrubbed)
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    userinfo = ""
    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0] + "@"
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    netloc = f"{userinfo}{hostname}" + (f":{port}" if port is not None else "")
    path = parts.path or "/"
    query_pairs = sorted(parse_qsl(parts.query, keep_blank_values=True), key=lambda kv: (kv[0], kv[1]))
    query = urlencode(query_pairs, doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


def parse_body_payload(raw_body: Any) -> Any:
    """Decode bytes/JSON strings into canonical Python objects when valid JSON."""
    if raw_body is None:
        return ""
    if isinstance(raw_body, (bytes, bytearray)):
        raw_body = bytes(raw_body).decode("utf-8", errors="replace")
    if isinstance(raw_body, str):
        stripped = raw_body.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                return raw_body
        return raw_body
    return raw_body


def canonical_body_text(body: Any) -> str:
    """Deterministic string serialization for request/response bodies."""
    parsed = parse_body_payload(body)
    if isinstance(parsed, (dict, list)):
        return json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if parsed is None:
        return ""
    return str(parsed)


def extract_usage(body: Any) -> dict[str, Any]:
    """Extract LLM token/model usage metadata from JSON bodies when present."""
    parsed = parse_body_payload(body)
    if not isinstance(parsed, dict):
        return {}
    usage_out: dict[str, Any] = {}
    if isinstance(parsed.get("model"), str):
        usage_out["model"] = parsed["model"]
    usage = parsed.get("usage")
    if isinstance(usage, dict):
        prompt = usage.get("prompt_tokens", usage.get("input_tokens"))
        completion = usage.get("completion_tokens", usage.get("output_tokens"))
        total = usage.get("total_tokens")
        if isinstance(prompt, (int, float)):
            usage_out["prompt_tokens"] = int(prompt)
        if isinstance(completion, (int, float)):
            usage_out["completion_tokens"] = int(completion)
        if isinstance(total, (int, float)):
            usage_out["total_tokens"] = int(total)
        elif "prompt_tokens" in usage_out or "completion_tokens" in usage_out:
            usage_out["total_tokens"] = usage_out.get("prompt_tokens", 0) + usage_out.get("completion_tokens", 0)
    return usage_out


def compute_request_fingerprint(
    method: str,
    normalized_url: str,
    headers: dict[str, str],
    body: Any,
    match_on: list[str] | None = None,
) -> str:
    """Compute SHA-256 fingerprint from selected canonical request components."""
    criteria = [c.strip().lower() for c in (match_on or DEFAULT_MATCH_ON) if c.strip()]
    parts: dict[str, Any] = {}
    parsed_url = urlsplit(normalized_url)

    if "method" in criteria:
        parts["method"] = method.upper()
    if "url" in criteria:
        parts["url"] = normalized_url
    if "path" in criteria:
        parts["path"] = parsed_url.path or "/"
    if "query" in criteria:
        parts["query"] = parsed_url.query
    if "headers" in criteria:
        filtered = {
            k.lower(): str(v)
            for k, v in headers.items()
            if k.lower() not in IGNORED_FINGERPRINT_HEADERS
        }
        parts["headers"] = dict(sorted(filtered.items()))
    if "body" in criteria:
        parts["body"] = canonical_body_text(body)

    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_cassette_seal(cassette_dict: dict[str, Any]) -> str:
    """Compute tamper-evident SHA-256 seal over version, identity, provenance, and interactions."""
    seal_material = {
        "schema_version": cassette_dict.get("schema_version", CASSETTE_SCHEMA_VERSION),
        "cassette_id": cassette_dict.get("cassette_id", ""),
        "provenance": cassette_dict.get("provenance", LIVE_PROVENANCE_TAG),
        "match_on": cassette_dict.get("match_on", DEFAULT_MATCH_ON),
        "interactions": cassette_dict.get("interactions", []),
    }
    blob = json.dumps(seal_material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def verify_cassette_seal(cassette: Cassette) -> bool:
    """Verify cassette SHA-256 seal matches its stored interactions."""
    if not cassette.sha256_seal:
        return False
    expected = compute_cassette_seal(cassette.to_dict())
    return hmac.compare_digest(expected, cassette.sha256_seal)


def _dict_to_interaction(raw: dict[str, Any]) -> CassetteInteraction:
    req_d = raw["request"]
    resp_d = raw["response"]
    red_d = raw.get("redaction") or {}
    return CassetteInteraction(
        interaction_id=str(raw.get("interaction_id", f"ix-{raw.get('sequence', 1):04d}")),
        sequence=int(raw.get("sequence", 1)),
        recorded_at=str(raw.get("recorded_at", "")),
        request=RecordedRequest(
            method=str(req_d["method"]).upper(),
            url=str(req_d["url"]),
            normalized_url=str(req_d.get("normalized_url") or normalize_url(str(req_d["url"]))),
            headers={str(k): str(v) for k, v in (req_d.get("headers") or {}).items()},
            body=req_d.get("body", ""),
            fingerprint=str(req_d.get("fingerprint", "")),
        ),
        response=RecordedResponse(
            status=int(resp_d["status"]),
            reason=str(resp_d.get("reason", "OK")),
            headers={str(k): str(v) for k, v in (resp_d.get("headers") or {}).items()},
            body=resp_d.get("body", ""),
            latency_ms=float(resp_d.get("latency_ms", 0.0)),
            provenance=str(resp_d.get("provenance", LIVE_PROVENANCE_TAG)),
        ),
        redaction=RedactionAudit(
            redacted_count=int(red_d.get("redacted_count", 0)),
            redacted_headers=list(red_d.get("redacted_headers", [])),
            redacted_query_params=list(red_d.get("redacted_query_params", [])),
            redacted_body_keys=list(red_d.get("redacted_body_keys", [])),
            redacted_patterns=list(red_d.get("redacted_patterns", [])),
            blocked=bool(red_d.get("blocked", False)),
            block_reason=str(red_d.get("block_reason", "")),
        ),
        usage=dict(raw.get("usage") or {}),
    )


def build_cassette(
    cassette_id: str,
    interactions: list[CassetteInteraction] | None = None,
    *,
    match_on: list[str] | None = None,
    redaction_policy: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> Cassette:
    now = utc_now_iso()
    return Cassette(
        schema_version=CASSETTE_SCHEMA_VERSION,
        cassette_id=cassette_id,
        created_at=now,
        updated_at=now,
        provenance=LIVE_PROVENANCE_TAG,
        match_on=list(match_on or DEFAULT_MATCH_ON),
        redaction_policy=dict(redaction_policy or {"fail_closed": True}),
        sha256_seal="",
        interactions=list(interactions or []),
        metadata=dict(metadata or {}),
    )


def sanitize_and_seal_cassette(
    cassette: Cassette,
    *,
    extra_headers: set[str] | None = None,
    extra_keys: set[str] | None = None,
) -> tuple[Cassette, int]:
    """Scrub all interactions, recompute fingerprints, verify clean payload, and seal."""
    sanitized_interactions: list[CassetteInteraction] = []
    total_redactions = 0

    for idx, ix in enumerate(cassette.interactions, start=1):
        ix.sequence = idx
        if not ix.interaction_id:
            ix.interaction_id = f"ix-{idx:04d}"
        scrubbed_dict, audit = scrub_interaction_dict(
            ix.to_dict(),
            extra_headers=extra_headers,
            extra_keys=extra_keys,
        )
        req_d = scrubbed_dict["request"]
        req_d["normalized_url"] = normalize_url(req_d["url"], extra_keys=extra_keys)
        req_d["fingerprint"] = compute_request_fingerprint(
            req_d["method"],
            req_d["normalized_url"],
            req_d.get("headers", {}),
            req_d.get("body", ""),
            match_on=cassette.match_on,
        )
        scrubbed_dict["usage"] = extract_usage(scrubbed_dict["response"].get("body"))
        # Re-verify after fingerprint/normalized_url updates
        verify_clean_payload(scrubbed_dict, extra_headers=extra_headers, extra_keys=extra_keys)
        sanitized_interactions.append(_dict_to_interaction(scrubbed_dict))
        total_redactions += audit.redacted_count

    cassette.interactions = sanitized_interactions
    cassette.updated_at = utc_now_iso()
    cassette.metadata = scrub_value(cassette.metadata, extra_keys=extra_keys)
    payload = cassette.to_dict()
    verify_clean_payload(payload, extra_headers=extra_headers, extra_keys=extra_keys)
    cassette.sha256_seal = compute_cassette_seal(payload)
    return cassette, total_redactions


def save_cassette(
    path: Path,
    cassette: Cassette,
    *,
    extra_headers: set[str] | None = None,
    extra_keys: set[str] | None = None,
    dry_run: bool = False,
) -> tuple[Cassette, int]:
    """Fail-closed save: verifies zero unredacted secrets BEFORE touching disk."""
    sealed_cassette, total_redactions = sanitize_and_seal_cassette(
        cassette,
        extra_headers=extra_headers,
        extra_keys=extra_keys,
    )
    payload = sealed_cassette.to_dict()
    verify_clean_payload(payload, extra_headers=extra_headers, extra_keys=extra_keys)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    if dry_run:
        return sealed_cassette, total_redactions

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(serialized, encoding="utf-8")
    return sealed_cassette, total_redactions


def load_cassette(path: Path) -> Cassette:
    """Load and parse a versioned JSON cassette from disk."""
    if not path.is_file():
        raise FileNotFoundError(f"Cassette not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("interactions"), list):
        raise ValueError(f"Invalid cassette format in {path}: expected object with 'interactions' list.")
    interactions = [_dict_to_interaction(item) for item in raw["interactions"]]
    return Cassette(
        schema_version=str(raw.get("schema_version", CASSETTE_SCHEMA_VERSION)),
        cassette_id=str(raw.get("cassette_id", path.stem)),
        created_at=str(raw.get("created_at", "")),
        updated_at=str(raw.get("updated_at", "")),
        provenance=str(raw.get("provenance", LIVE_PROVENANCE_TAG)),
        match_on=list(raw.get("match_on") or DEFAULT_MATCH_ON),
        redaction_policy=dict(raw.get("redaction_policy") or {}),
        sha256_seal=str(raw.get("sha256_seal", "")),
        interactions=interactions,
        metadata=dict(raw.get("metadata") or {}),
    )

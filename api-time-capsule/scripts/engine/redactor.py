"""Fail-closed secret scrubber and post-scrub verifier for API Time Capsule."""

from __future__ import annotations

import copy
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .models import RedactionAudit

DEFAULT_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-openai-api-key",
        "x-anthropic-api-key",
        "x-goog-api-key",
        "cookie",
        "set-cookie",
        "x-csrf-token",
    }
)

DEFAULT_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "key",
        "token",
        "access_token",
        "refresh_token",
        "auth",
        "secret",
        "client_secret",
        "password",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-security-token",
    }
)

DEFAULT_SENSITIVE_BODY_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
        "authorization",
        "bearer",
    }
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE)),
    ("BASIC_AUTH", re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}", re.IGNORECASE)),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")),
    ("SK_SECRET_KEY", re.compile(r"\bsk-(?:proj-|ant-|live-|test-|secret-)?[A-Za-z0-9_-]{10,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{12,}\b")),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{16,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{12,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
)

REDACTED_PREFIX = "[REDACTED:"


class RedactionBlockedError(RuntimeError):
    """Raised when post-scrub verification detects an unredacted secret before disk write."""


def _is_already_redacted(val: Any) -> bool:
    return isinstance(val, str) and val.startswith(REDACTED_PREFIX) and val.endswith("]")


def scrub_text(text: str, audit: RedactionAudit | None = None) -> str:
    """Scrub secret token patterns from an arbitrary string."""
    out = text
    for kind, pattern in SECRET_PATTERNS:
        def _repl(match: re.Match[str], k: str = kind) -> str:
            if audit is not None:
                audit.redacted_count += 1
                if k not in audit.redacted_patterns:
                    audit.redacted_patterns.append(k)
            return f"[REDACTED:{k}]"

        out = pattern.sub(_repl, out)
    return out


def scrub_url(
    raw_url: str,
    *,
    extra_keys: set[str] | None = None,
    audit: RedactionAudit | None = None,
) -> str:
    """Scrub sensitive query parameter values and inline token patterns from a URL."""
    parts = urlsplit(raw_url)
    sensitive_q = set(DEFAULT_SENSITIVE_QUERY_KEYS)
    if extra_keys:
        sensitive_q |= {k.lower() for k in extra_keys}

    if parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        scrubbed_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.lower() in sensitive_q and not _is_already_redacted(v):
                if audit is not None:
                    audit.redacted_count += 1
                    if k not in audit.redacted_query_params:
                        audit.redacted_query_params.append(k)
                scrubbed_pairs.append((k, "[REDACTED:QUERY_PARAM]"))
            else:
                scrubbed_pairs.append((k, scrub_text(v, audit)))
        new_query = urlencode(scrubbed_pairs, doseq=True)
    else:
        new_query = ""

    cleaned_path = scrub_text(parts.path, audit)
    # Strip embedded userinfo if present (user:pass@host)
    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED:USERINFO]@{host_part}"
        if audit is not None:
            audit.redacted_count += 1
            if "USERINFO" not in audit.redacted_patterns:
                audit.redacted_patterns.append("USERINFO")

    return urlunsplit((parts.scheme, netloc, cleaned_path, new_query, parts.fragment))


def scrub_headers(
    headers: dict[str, str],
    *,
    extra_headers: set[str] | None = None,
    audit: RedactionAudit | None = None,
) -> dict[str, str]:
    """Scrub sensitive header values and pattern-matched tokens inside remaining headers."""
    sensitive = set(DEFAULT_SENSITIVE_HEADERS)
    if extra_headers:
        sensitive |= {h.lower() for h in extra_headers}

    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        val_str = str(v)
        if k.lower() in sensitive:
            if _is_already_redacted(val_str):
                cleaned[k] = val_str
            else:
                cleaned[k] = "[REDACTED:HEADER]"
                if audit is not None:
                    audit.redacted_count += 1
                    if k.lower() not in audit.redacted_headers:
                        audit.redacted_headers.append(k.lower())
        else:
            cleaned[k] = scrub_text(val_str, audit)
    return cleaned


def scrub_value(
    value: Any,
    *,
    extra_keys: set[str] | None = None,
    audit: RedactionAudit | None = None,
) -> Any:
    """Recursively scrub structured JSON values or text bodies."""
    sensitive_k = set(DEFAULT_SENSITIVE_BODY_KEYS)
    if extra_keys:
        sensitive_k |= {k.lower() for k in extra_keys}

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in sensitive_k:
                if _is_already_redacted(v):
                    out[key_str] = v
                else:
                    out[key_str] = "[REDACTED:BODY_KEY]"
                    if audit is not None:
                        audit.redacted_count += 1
                        if key_str not in audit.redacted_body_keys:
                            audit.redacted_body_keys.append(key_str)
            else:
                out[key_str] = scrub_value(v, extra_keys=extra_keys, audit=audit)
        return out
    if isinstance(value, list):
        return [scrub_value(item, extra_keys=extra_keys, audit=audit) for item in value]
    if isinstance(value, str):
        # Attempt nested JSON string scrubbing if string looks like JSON object/array
        stripped = value.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                parsed = json.loads(stripped)
                scrubbed_obj = scrub_value(parsed, extra_keys=extra_keys, audit=audit)
                return json.dumps(scrubbed_obj, ensure_ascii=False)
            except json.JSONDecodeError:
                pass
        return scrub_text(value, audit)
    return value


def verify_clean_payload(
    payload: dict[str, Any],
    *,
    extra_headers: set[str] | None = None,
    extra_keys: set[str] | None = None,
) -> None:
    """Fail-closed verifier inspecting serialized JSON and structured fields for leaked secrets.

    Raises RedactionBlockedError if any secret pattern or unredacted sensitive field survives.
    """
    sensitive_h = set(DEFAULT_SENSITIVE_HEADERS)
    if extra_headers:
        sensitive_h |= {h.lower() for h in extra_headers}
    sensitive_k = set(DEFAULT_SENSITIVE_BODY_KEYS)
    sensitive_q = set(DEFAULT_SENSITIVE_QUERY_KEYS)
    if extra_keys:
        lowered = {k.lower() for k in extra_keys}
        sensitive_k |= lowered
        sensitive_q |= lowered

    def _walk(node: Any, ctx: str = "root") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if ctx.endswith(".headers") and kl in sensitive_h:
                    if isinstance(v, str) and v and not _is_already_redacted(v):
                        raise RedactionBlockedError(
                            f"REDACTION_BLOCKED: Unredacted sensitive header '{k}' detected before disk write."
                        )
                if kl in sensitive_k and not ctx.endswith(".redaction") and ctx != "redaction_policy":
                    if isinstance(v, str) and v and not _is_already_redacted(v):
                        raise RedactionBlockedError(
                            f"REDACTION_BLOCKED: Unredacted sensitive body key '{k}' detected before disk write."
                        )
                if kl in ("url", "normalized_url") and isinstance(v, str):
                    parts = urlsplit(v)
                    for qk, qv in parse_qsl(parts.query, keep_blank_values=True):
                        if qk.lower() in sensitive_q and qv and not _is_already_redacted(qv):
                            raise RedactionBlockedError(
                                f"REDACTION_BLOCKED: Unredacted query parameter '{qk}' detected in URL before disk write."
                            )
                _walk(v, f"{ctx}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{ctx}[{idx}]")

    _walk(payload)

    serialized = json.dumps(payload, ensure_ascii=False)
    for kind, pattern in SECRET_PATTERNS:
        m = pattern.search(serialized)
        if m:
            raise RedactionBlockedError(
                f"REDACTION_BLOCKED: Unredacted {kind} pattern detected in serialized payload before disk write."
            )


def scrub_interaction_dict(
    interaction: dict[str, Any],
    *,
    extra_headers: set[str] | None = None,
    extra_keys: set[str] | None = None,
) -> tuple[dict[str, Any], RedactionAudit]:
    """Scrub a full interaction dict and verify it passes the fail-closed verifier."""
    cloned = copy.deepcopy(interaction)
    audit = RedactionAudit()

    req = cloned.get("request", {})
    if isinstance(req, dict):
        if "url" in req and isinstance(req["url"], str):
            req["url"] = scrub_url(req["url"], extra_keys=extra_keys, audit=audit)
        if "normalized_url" in req and isinstance(req["normalized_url"], str):
            req["normalized_url"] = scrub_url(req["normalized_url"], extra_keys=extra_keys, audit=audit)
        if isinstance(req.get("headers"), dict):
            req["headers"] = scrub_headers(req["headers"], extra_headers=extra_headers, audit=audit)
        if "body" in req:
            req["body"] = scrub_value(req["body"], extra_keys=extra_keys, audit=audit)

    resp = cloned.get("response", {})
    if isinstance(resp, dict):
        if isinstance(resp.get("headers"), dict):
            resp["headers"] = scrub_headers(resp["headers"], extra_headers=extra_headers, audit=audit)
        if "body" in resp:
            resp["body"] = scrub_value(resp["body"], extra_keys=extra_keys, audit=audit)

    # Merge any pre-existing audit metadata cleanly
    existing = cloned.get("redaction")
    if isinstance(existing, dict):
        audit.redacted_count += int(existing.get("redacted_count", 0))
        for field_name in ("redacted_headers", "redacted_query_params", "redacted_body_keys", "redacted_patterns"):
            for item in existing.get(field_name, []):
                lst = getattr(audit, field_name)
                if item not in lst:
                    lst.append(item)

    cloned["redaction"] = audit.to_dict()
    verify_clean_payload(cloned, extra_headers=extra_headers, extra_keys=extra_keys)
    return cloned, audit

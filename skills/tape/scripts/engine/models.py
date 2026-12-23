"""Shared data structures, constants, and status taxonomy for API Time Capsule (`tape`)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

PROJECT_NAME = "API Time Capsule"
ALIAS = "tape"
VERSION = "0.1.0"
CASSETTE_SCHEMA_VERSION = "1.0"

REPLAY_PROVENANCE_TAG = "REPLAYED_SNAPSHOT (NOT LIVE EVALUATION)"
LIVE_PROVENANCE_TAG = "LIVE_RECORDED_AND_SANITIZED"

VALID_STATUSES = ("PASS", "FAIL", "WARNING", "NOT_RUN", "UNKNOWN")

VAULT_QUIPS = {
    "PASS": "Locked in amber, stripped of every secret, and zero cents left on the table.",
    "FAIL": "Vault alarm tripped. Either a secret tried to sneak onto disk or your code went off-script.",
    "WARNING": "The capsule opened, though the API drifted or someone cracked a window to live traffic.",
    "NOT_RUN": "Vault stayed bolted. Give me a cassette or pricing sheet worth guarding.",
    "UNKNOWN": "Cannot verify what I cannot parse. Check the cassette seal or file format.",
}


@dataclass
class RedactionAudit:
    redacted_count: int = 0
    redacted_headers: list[str] = field(default_factory=list)
    redacted_query_params: list[str] = field(default_factory=list)
    redacted_body_keys: list[str] = field(default_factory=list)
    redacted_patterns: list[str] = field(default_factory=list)
    blocked: bool = False
    block_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecordedRequest:
    method: str
    url: str
    normalized_url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = ""
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecordedResponse:
    status: int
    reason: str = "OK"
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = ""
    latency_ms: float = 0.0
    provenance: str = LIVE_PROVENANCE_TAG

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CassetteInteraction:
    interaction_id: str
    sequence: int
    recorded_at: str
    request: RecordedRequest
    response: RecordedResponse
    redaction: RedactionAudit = field(default_factory=RedactionAudit)
    usage: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "interaction_id": self.interaction_id,
            "sequence": self.sequence,
            "recorded_at": self.recorded_at,
            "request": self.request.to_dict(),
            "response": self.response.to_dict(),
            "redaction": self.redaction.to_dict(),
            "usage": dict(self.usage),
        }


@dataclass
class Cassette:
    schema_version: str
    cassette_id: str
    created_at: str
    updated_at: str
    provenance: str = LIVE_PROVENANCE_TAG
    match_on: list[str] = field(default_factory=lambda: ["method", "url", "body"])
    redaction_policy: dict[str, Any] = field(default_factory=dict)
    sha256_seal: str = ""
    interactions: list[CassetteInteraction] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "cassette_id": self.cassette_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "provenance": self.provenance,
            "match_on": list(self.match_on),
            "redaction_policy": dict(self.redaction_policy),
            "sha256_seal": self.sha256_seal,
            "interactions": [item.to_dict() for item in self.interactions],
            "metadata": dict(self.metadata),
        }


@dataclass
class MatchResult:
    matched: bool
    interaction: CassetteInteraction | None = None
    replay_count: int = 0
    reason: str = ""
    mismatches: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "interaction_id": self.interaction.interaction_id if self.interaction else None,
            "replay_count": self.replay_count,
            "reason": self.reason,
            "mismatches": list(self.mismatches),
        }


@dataclass
class DriftItem:
    interaction_key: str
    drift_type: str
    severity: str
    path: str
    old_value: Any = None
    new_value: Any = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VaultReport:
    command: str
    cassette_path: str
    status: str
    verdict: str
    quip: str
    live_count: int = 0
    replayed_count: int = 0
    blocked_count: int = 0
    unmatched_count: int = 0
    redaction_count: int = 0
    redaction_blocked: bool = False
    seal_valid: bool | None = None
    seal_sha256: str = ""
    provenance: str = REPLAY_PROVENANCE_TAG
    estimated_live_cost_usd: float | None = None
    estimated_saved_usd: float | None = None
    checks: dict[str, str] = field(default_factory=dict)
    ledger: list[dict[str, Any]] = field(default_factory=list)
    drifts: list[DriftItem] = field(default_factory=list)
    mismatches: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    estimated_cost_delta_usd: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "command": self.command,
            "cassette_path": self.cassette_path,
            "status": self.status,
            "verdict": self.verdict,
            "quip": self.quip,
            "counts": {
                "live": self.live_count,
                "replayed": self.replayed_count,
                "blocked": self.blocked_count,
                "unmatched": self.unmatched_count,
                "redactions": self.redaction_count,
            },
            "redaction_blocked": self.redaction_blocked,
            "seal_valid": self.seal_valid,
            "seal_sha256": self.seal_sha256,
            "provenance": self.provenance,
            "estimated_live_cost_usd": self.estimated_live_cost_usd,
            "estimated_saved_usd": self.estimated_saved_usd,
            **(
                {"estimated_cost_delta_usd": self.estimated_cost_delta_usd}
                if self.estimated_cost_delta_usd is not None else {}
            ),
            "checks": dict(self.checks),
            "ledger": list(self.ledger),
            "drifts": [d.to_dict() for d in self.drifts],
            "mismatches": list(self.mismatches),
            "notes": list(self.notes),
        }

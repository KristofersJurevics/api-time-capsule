"""Cassette version drift detector and API spend savings calculator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .cassette_store import parse_body_payload
from .models import Cassette, CassetteInteraction, DriftItem


def _interaction_key(ix: CassetteInteraction, index_for_key: int) -> str:
    return f"{ix.request.method.upper()} {ix.request.normalized_url}#{index_for_key}"


def _index_interactions(cassette: Cassette) -> dict[str, CassetteInteraction]:
    seen: dict[str, int] = {}
    indexed: dict[str, CassetteInteraction] = {}
    for ix in cassette.interactions:
        base = f"{ix.request.method.upper()} {ix.request.normalized_url}"
        idx = seen.get(base, 0) + 1
        seen[base] = idx
        indexed[_interaction_key(ix, idx)] = ix
    return indexed


def _diff_json_nodes(
    interaction_key: str,
    old_val: Any,
    new_val: Any,
    path: str,
    drifts: list[DriftItem],
) -> None:
    if type(old_val) is not type(new_val):
        # Allow int/float comparison without false type break unless desired? Actually report TYPE_CHANGE for schema clarity
        if isinstance(old_val, (int, float)) and isinstance(new_val, (int, float)) and not isinstance(old_val, bool) and not isinstance(new_val, bool):
            if old_val != new_val:
                drifts.append(
                    DriftItem(
                        interaction_key=interaction_key,
                        drift_type="VALUE_CHANGE",
                        severity="low",
                        path=path or "$",
                        old_value=old_val,
                        new_value=new_val,
                        detail=f"Numeric value changed at {path or '$'}: {old_val} -> {new_val}",
                    )
                )
            return
        drifts.append(
            DriftItem(
                interaction_key=interaction_key,
                drift_type="TYPE_CHANGE",
                severity="high",
                path=path or "$",
                old_value=type(old_val).__name__,
                new_value=type(new_val).__name__,
                detail=f"Type changed at {path or '$'}: {type(old_val).__name__} -> {type(new_val).__name__}",
            )
        )
        return

    if isinstance(old_val, dict):
        old_keys = set(old_val.keys())
        new_keys = set(new_val.keys())
        for k in sorted(old_keys - new_keys):
            p = f"{path}.{k}" if path else k
            drifts.append(
                DriftItem(
                    interaction_key=interaction_key,
                    drift_type="REMOVED_FIELD",
                    severity="high",
                    path=p,
                    old_value=old_val[k],
                    new_value=None,
                    detail=f"Field '{p}' was removed from response payload.",
                )
            )
        for k in sorted(new_keys - old_keys):
            p = f"{path}.{k}" if path else k
            drifts.append(
                DriftItem(
                    interaction_key=interaction_key,
                    drift_type="ADDED_FIELD",
                    severity="medium",
                    path=p,
                    old_value=None,
                    new_value=new_val[k],
                    detail=f"New field '{p}' appeared in response payload.",
                )
            )
        for k in sorted(old_keys & new_keys):
            p = f"{path}.{k}" if path else k
            _diff_json_nodes(interaction_key, old_val[k], new_val[k], p, drifts)
        return

    if isinstance(old_val, list):
        if len(old_val) != len(new_val):
            drifts.append(
                DriftItem(
                    interaction_key=interaction_key,
                    drift_type="VALUE_CHANGE",
                    severity="medium",
                    path=f"{path}.length" if path else "$.length",
                    old_value=len(old_val),
                    new_value=len(new_val),
                    detail=f"Array length changed at {path or '$'}: {len(old_val)} -> {len(new_val)}",
                )
            )
        for i in range(min(len(old_val), len(new_val))):
            _diff_json_nodes(interaction_key, old_val[i], new_val[i], f"{path}[{i}]", drifts)
        return

    if old_val != new_val:
        drifts.append(
            DriftItem(
                interaction_key=interaction_key,
                drift_type="VALUE_CHANGE",
                severity="low",
                path=path or "$",
                old_value=old_val,
                new_value=new_val,
                detail=f"Value changed at {path or '$'}",
            )
        )


def diff_cassettes(old_cassette: Cassette, new_cassette: Cassette) -> list[DriftItem]:
    """Compare two cassette versions for status, interaction set, and JSON schema/field drift."""
    old_map = _index_interactions(old_cassette)
    new_map = _index_interactions(new_cassette)
    drifts: list[DriftItem] = []

    for key in sorted(set(old_map.keys()) - set(new_map.keys())):
        drifts.append(
            DriftItem(
                interaction_key=key,
                drift_type="REMOVED_INTERACTION",
                severity="high",
                path="$",
                old_value=old_map[key].interaction_id,
                new_value=None,
                detail=f"Recorded call '{key}' is missing from new cassette.",
            )
        )

    for key in sorted(set(new_map.keys()) - set(old_map.keys())):
        drifts.append(
            DriftItem(
                interaction_key=key,
                drift_type="ADDED_INTERACTION",
                severity="medium",
                path="$",
                old_value=None,
                new_value=new_map[key].interaction_id,
                detail=f"New recorded call '{key}' appeared in new cassette.",
            )
        )

    for key in sorted(set(old_map.keys()) & set(new_map.keys())):
        o = old_map[key]
        n = new_map[key]
        if o.response.status != n.response.status:
            drifts.append(
                DriftItem(
                    interaction_key=key,
                    drift_type="STATUS_CHANGE",
                    severity="high",
                    path="response.status",
                    old_value=o.response.status,
                    new_value=n.response.status,
                    detail=f"HTTP status changed from {o.response.status} to {n.response.status}.",
                )
            )
        old_body = parse_body_payload(o.response.body)
        new_body = parse_body_payload(n.response.body)
        _diff_json_nodes(key, old_body, new_body, "body", drifts)

    return drifts


def load_pricing_spec(pricing_arg: str | None) -> dict[str, Any] | None:
    """Parse --pricing from a JSON file path, inline JSON string, or key=val pairs."""
    if not pricing_arg:
        return None
    raw = pricing_arg.strip()
    p = Path(raw)
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    if raw.startswith("{"):
        return json.loads(raw)
    # Support compact syntax like "prompt_per_1k=0.005,completion_per_1k=0.015,per_request=0.001"
    parsed: dict[str, Any] = {}
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            try:
                parsed[k.strip()] = float(v.strip())
            except ValueError:
                parsed[k.strip()] = v.strip()
    if parsed:
        return parsed
    raise ValueError(f"Unsupported --pricing specification: {pricing_arg}")


def estimate_cost_and_savings(
    cassette: Cassette,
    pricing_spec: dict[str, Any] | None,
    *,
    replayed_calls: int | None = None,
    live_calls: int = 0,
) -> tuple[float | None, float | None]:
    """Estimate live API spend and saved replay spend when --pricing is supplied."""
    if pricing_spec is None:
        return None, None

    default_prompt_1k = float(pricing_spec.get("prompt_per_1k", pricing_spec.get("input_per_1k", 0.0)))
    default_completion_1k = float(pricing_spec.get("completion_per_1k", pricing_spec.get("output_per_1k", 0.0)))
    default_per_req = float(pricing_spec.get("per_request", 0.0))
    models_map = pricing_spec.get("models") if isinstance(pricing_spec.get("models"), dict) else {}

    def _cost_for_ix(ix: CassetteInteraction) -> float:
        usage = ix.usage or {}
        model_name = str(usage.get("model", ""))
        m_cfg = models_map.get(model_name, {}) if isinstance(models_map, dict) else {}
        p_1k = float(m_cfg.get("prompt_per_1k", m_cfg.get("input_per_1k", default_prompt_1k)))
        c_1k = float(m_cfg.get("completion_per_1k", m_cfg.get("output_per_1k", default_completion_1k)))
        per_req = float(m_cfg.get("per_request", default_per_req))
        prompt_tok = float(usage.get("prompt_tokens", 0))
        comp_tok = float(usage.get("completion_tokens", 0))
        return per_req + (prompt_tok / 1000.0) * p_1k + (comp_tok / 1000.0) * c_1k

    per_ix_costs = [_cost_for_ix(ix) for ix in cassette.interactions]
    cassette_total = sum(per_ix_costs)
    avg_cost = (cassette_total / len(per_ix_costs)) if per_ix_costs else default_per_req

    if replayed_calls is None:
        saved = cassette_total
    else:
        saved = avg_cost * max(0, replayed_calls)

    live_spend = avg_cost * max(0, live_calls)
    return round(live_spend, 6), round(saved, 6)

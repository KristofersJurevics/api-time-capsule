"""Cassette Integrity & Savings Summary scoring and terminal/JSON/Markdown/HTML reporters."""

from __future__ import annotations

import html
import json
from typing import Any

from .models import (
    ALIAS,
    PROJECT_NAME,
    REPLAY_PROVENANCE_TAG,
    VAULT_QUIPS,
    VERSION,
    VaultReport,
)


def compute_summary_status(
    *,
    redaction_blocked: bool,
    seal_valid: bool | None,
    unmatched_count: int,
    blocked_count: int,
    drifts: list[Any],
    live_count: int,
    replayed_count: int,
    allow_live: bool = False,
    offline: bool = True,
    pricing_supplied: bool = False,
    drift_ran: bool = False,
    command: str = "inspect",
) -> tuple[str, dict[str, str], str]:
    """Compute overall status and per-check 5-state taxonomy (PASS/FAIL/WARNING/NOT_RUN/UNKNOWN)."""
    checks: dict[str, str] = {}

    if redaction_blocked:
        checks["redaction_gate"] = "FAIL"
    else:
        checks["redaction_gate"] = "PASS"

    if seal_valid is None:
        checks["cassette_seal"] = "UNKNOWN"
    elif seal_valid:
        checks["cassette_seal"] = "PASS"
    else:
        checks["cassette_seal"] = "FAIL"

    if command in ("replay", "demo"):
        if unmatched_count > 0 or (blocked_count > 0 and not redaction_blocked):
            checks["replay_integrity"] = "FAIL"
        elif replayed_count == 0 and live_count == 0:
            checks["replay_integrity"] = "NOT_RUN"
        elif allow_live and live_count > 0:
            checks["replay_integrity"] = "WARNING"
        else:
            checks["replay_integrity"] = "PASS"
    elif command == "record":
        checks["replay_integrity"] = "PASS" if live_count > 0 else "NOT_RUN"
    else:
        checks["replay_integrity"] = "NOT_RUN"

    if command in ("replay", "demo"):
        if not offline or allow_live:
            checks["offline_isolation"] = "WARNING"
        elif unmatched_count > 0:
            checks["offline_isolation"] = "FAIL"
        else:
            checks["offline_isolation"] = "PASS"
    else:
        checks["offline_isolation"] = "NOT_RUN"

    if drift_ran:
        high_drifts = [d for d in drifts if getattr(d, "severity", "") == "high"]
        if high_drifts:
            checks["drift_check"] = "FAIL"
        elif drifts:
            checks["drift_check"] = "WARNING"
        else:
            checks["drift_check"] = "PASS"
    else:
        checks["drift_check"] = "NOT_RUN"

    checks["cost_savings"] = "PASS" if pricing_supplied else "NOT_RUN"

    vals = set(checks.values())
    if "FAIL" in vals:
        overall = "FAIL"
    elif "UNKNOWN" in vals:
        overall = "UNKNOWN"
    elif "WARNING" in vals:
        overall = "WARNING"
    elif all(v == "NOT_RUN" for v in vals):
        overall = "NOT_RUN"
    else:
        overall = "PASS"

    verdicts = {
        "PASS": "Vault Sealed & Verified",
        "FAIL": "Vault Integrity Failure",
        "WARNING": "Vault Verified With Warnings",
        "NOT_RUN": "Vault Audit Not Executed",
        "UNKNOWN": "Vault State Unverified",
    }
    return overall, checks, verdicts[overall]


def render_terminal(report: VaultReport, *, verbose: bool = False, quiet: bool = False) -> str:
    if quiet:
        saved_s = (
            f" | saved=${report.estimated_saved_usd:.4f}"
            if report.estimated_saved_usd is not None
            else ""
        )
        return (
            f"[{report.status}] {report.command} | live={report.live_count} "
            f"replayed={report.replayed_count} redactions={report.redaction_count}{saved_s}\n"
        )

    lines = [
        f"=== {PROJECT_NAME} ({ALIAS}) v{VERSION} — Cassette Integrity & Savings Summary ===",
        f"Command:    {report.command}",
        f"Cassette:   {report.cassette_path}",
        f"Status:     [{report.status}] {report.verdict}",
        f"Vault Note: {report.quip}",
        f"Provenance: {report.provenance}",
        f"Seal:       {'VALID' if report.seal_valid else ('TAMPERED/INVALID' if report.seal_valid is False else 'UNKNOWN')} "
        f"({report.seal_sha256[:16] + '...' if report.seal_sha256 else 'none'})",
        "",
        "Traffic & Redaction Counts:",
        f"  LIVE calls:       {report.live_count}",
        f"  REPLAYED calls:   {report.replayed_count}",
        f"  BLOCKED/UNMATCH:  {report.blocked_count} (unmatched={report.unmatched_count}, redaction_blocked={report.redaction_blocked})",
        f"  Secrets Scrubbed: {report.redaction_count}",
    ]
    if report.estimated_saved_usd is not None:
        lines.append(
            f"  Cost Estimate:    live=${report.estimated_live_cost_usd or 0.0:.6f} | "
            f"saved=${report.estimated_saved_usd:.6f}"
        )
    else:
        lines.append("  Cost Estimate:    NOT_RUN (supply --pricing to calculate USD savings)")

    lines.append("")
    if report.estimated_cost_delta_usd is not None:
        lines.append(f"Estimated cost change (USD): {report.estimated_cost_delta_usd:+.6f}")
    lines.append("Checks Taxonomy:")
    for k, v in report.checks.items():
        lines.append(f"  - {k:<20} [{v}]")

    if report.ledger:
        lines.append("")
        lines.append(f"Request-Match Ledger ({len(report.ledger)} entry/entries):")
        for row in report.ledger:
            lines.append(
                f"  [{row.get('mode', '?'):<8}] {row.get('interaction_id', '-')} "
                f"{row.get('method', '')} {row.get('url', '')} -> HTTP {row.get('status', '?')} "
                f"(redactions={row.get('redacted_count', 0)}, tag={row.get('provenance', '')})"
            )

    if report.drifts:
        lines.append("")
        lines.append(f"Schema & Response Drifts ({len(report.drifts)}):")
        for d in report.drifts:
            lines.append(
                f"  [{d.severity.upper():<6}] {d.drift_type} {d.interaction_key} ({d.path}): {d.detail}"
            )

    if report.mismatches:
        lines.append("")
        lines.append(f"Unmatched Request Mismatch Diffs ({len(report.mismatches)}):")
        for mm in report.mismatches:
            lines.append(f"  [MISS] {mm.get('method')} {mm.get('url')} — {mm.get('reason')}")
            for cand in mm.get("candidates", [])[:2]:
                lines.append(f"         Closest {cand.get('candidate_id')}: {cand.get('diffs')}")

    if verbose and report.notes:
        lines.append("")
        lines.append("Vault Keeper Notes:")
        for note in report.notes:
            lines.append(f"  * {note}")

    return "\n".join(lines) + "\n"


def render_json(report: VaultReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: VaultReport) -> str:
    saved_line = (
        f"${report.estimated_saved_usd:.6f} (live=${report.estimated_live_cost_usd or 0.0:.6f})"
        if report.estimated_saved_usd is not None
        else "NOT_RUN (no `--pricing` supplied)"
    )
    lines = [
        f"# {PROJECT_NAME} (`{ALIAS}`) — Cassette Integrity & Savings Summary",
        "",
        f"- **Status**: `{report.status}` ({report.verdict})",
        f"- **Cassette**: `{report.cassette_path}`",
        f"- **Provenance**: `{report.provenance}`",
        f"- **SHA-256 Seal**: `{report.seal_sha256 or 'none'}` (valid={report.seal_valid})",
        f"- **Counts**: LIVE={report.live_count}, REPLAYED={report.replayed_count}, BLOCKED={report.blocked_count}, Secrets Scrubbed={report.redaction_count}",
        f"- **Estimated Savings**: {saved_line}",
        *(
            [f"- **Estimated cost change (USD)**: {report.estimated_cost_delta_usd:+.6f}"]
            if report.estimated_cost_delta_usd is not None else []
        ),
        "",
        "## Checks",
        "",
        "| Check | Status |",
        "| --- | --- |",
    ]
    for k, v in report.checks.items():
        lines.append(f"| `{k}` | `{v}` |")

    if report.ledger:
        lines.extend(
            [
                "",
                "## Request-Match Ledger",
                "",
                "| ID | Mode | Method | URL | Status | Redactions | Provenance |",
                "| --- | --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for row in report.ledger:
            lines.append(
                f"| `{row.get('interaction_id')}` | `{row.get('mode')}` | `{row.get('method')}` | "
                f"`{row.get('url')}` | {row.get('status')} | {row.get('redacted_count', 0)} | `{row.get('provenance')}` |"
            )

    if report.drifts:
        lines.extend(["", "## Schema & Response Drift", ""])
        for d in report.drifts:
            lines.append(f"- **[{d.severity.upper()}] `{d.drift_type}`** `{d.interaction_key}` (`{d.path}`): {d.detail}")

    return "\n".join(lines) + "\n"


def render_html(report: VaultReport) -> str:
    """Single-file offline dark-mode Cassette Vault Inspector (zero external CDN requests)."""
    data_json = json.dumps(report.to_dict(), ensure_ascii=False).replace("</", "<\\/")
    status_colors = {
        "PASS": "#10b981",
        "FAIL": "#ef4444",
        "WARNING": "#f59e0b",
        "NOT_RUN": "#64748b",
        "UNKNOWN": "#a855f7",
    }
    badge_col = status_colors.get(report.status, "#38bdf8")
    esc_cassette = html.escape(report.cassette_path)
    esc_prov = html.escape(report.provenance)
    esc_quip = html.escape(report.quip)
    esc_verdict = html.escape(report.verdict)
    saved_display = (
        f"${report.estimated_saved_usd:.4f}"
        if report.estimated_saved_usd is not None
        else "NOT_RUN"
    )
    cost_delta_card = ""
    if report.estimated_cost_delta_usd is not None:
        cost_delta_card = (
            '<div class="card"><div class="lbl">Estimated cost change (USD)</div>'
            f'<div class="val">{report.estimated_cost_delta_usd:+.6f}</div></div>'
        )
    redaction_badge = "REDACTION_BLOCKED" if report.redaction_blocked else f"SCRUBBED ({report.redaction_count})"
    redaction_col = "#ef4444" if report.redaction_blocked else "#10b981"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{PROJECT_NAME} — Cassette Vault Inspector</title>
<style>
  :root {{
    --bg: #090d16; --panel: #111827; --panel2: #161f32; --border: #243047;
    --text: #f1f5f9; --muted: #94a3b8; --amber: #f59e0b; --cyan: #22d3ee;
    --pass: #10b981; --fail: #ef4444; --warn: #f59e0b; --notrun: #64748b; --unk: #a855f7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  header {{ padding: 22px 30px; border-bottom: 1px solid var(--border); background: linear-gradient(135deg, #0f172a 0%, #111827 65%, #1e1b12 100%); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; }}
  .brand h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; color: var(--amber); }}
  .brand p {{ margin: 4px 0 0; font-size: 0.88rem; color: var(--muted); }}
  .prov-banner {{ background: #1e293b; border: 1px solid var(--cyan); color: #cffafe; padding: 6px 12px; border-radius: 8px; font-size: 0.78rem; font-family: ui-monospace, monospace; margin-top: 8px; display: inline-block; }}
  .status-pill {{ display: flex; align-items: center; gap: 14px; background: var(--panel); border: 1px solid var(--border); padding: 12px 18px; border-radius: 12px; }}
  .status-tag {{ font-weight: 800; font-size: 1.05rem; padding: 4px 12px; border-radius: 999px; background: {badge_col}22; color: {badge_col}; border: 1px solid {badge_col}; }}
  main {{ max-width: 1220px; margin: 0 auto; padding: 24px 30px 56px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 22px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 15px 16px; }}
  .card .lbl {{ font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .card .val {{ font-size: 1.6rem; font-weight: 800; margin-top: 4px; }}
  .card .sub {{ font-size: 0.78rem; color: var(--muted); margin-top: 2px; }}
  .section-title {{ font-size: 1rem; font-weight: 700; margin: 22px 0 10px; color: #e2e8f0; display: flex; align-items: center; justify-content: space-between; }}
  .checks {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 20px; }}
  .chk {{ background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 0.82rem; display: flex; align-items: center; gap: 8px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 5px; font-size: 0.72rem; font-weight: 700; text-transform: uppercase; }}
  .PASS {{ background: #10b98122; color: #34d399; border: 1px solid #10b98166; }}
  .FAIL {{ background: #ef444422; color: #f87171; border: 1px solid #ef444466; }}
  .WARNING {{ background: #f59e0b22; color: #fbbf24; border: 1px solid #f59e0b66; }}
  .NOT_RUN {{ background: #64748b22; color: #94a3b8; border: 1px solid #64748b66; }}
  .UNKNOWN {{ background: #a855f722; color: #c084fc; border: 1px solid #a855f766; }}
  .filters {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }}
  .filters button {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 5px 12px; border-radius: 999px; cursor: pointer; font-size: 0.82rem; }}
  .filters button.active {{ border-color: var(--amber); color: var(--amber); }}
  table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 0.86rem; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }}
  th {{ background: var(--panel2); color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; color: #e2e8f0; }}
  .drift-card {{ background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--amber); border-radius: 8px; padding: 12px 14px; margin-bottom: 10px; }}
  .drift-card.high {{ border-left-color: var(--fail); }}
  .seal-box {{ font-family: ui-monospace, monospace; font-size: 0.78rem; color: var(--muted); word-break: break-all; margin-top: 6px; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>{PROJECT_NAME} — Cassette Vault Inspector</h1>
    <p>Cassette: <code>{esc_cassette}</code> &middot; {esc_quip}</p>
    <div class="prov-banner">Provenance: {esc_prov}</div>
  </div>
  <div class="status-pill">
    <span class="status-tag">{report.status}</span>
    <div>
      <strong>{esc_verdict}</strong>
      <div class="seal-box">SHA-256 Seal: {html.escape(report.seal_sha256[:24] + '...' if report.seal_sha256 else 'none')}</div>
    </div>
  </div>
</header>
<main>
  <section class="kpis">
    <div class="card">
      <div class="lbl">LIVE Calls</div>
      <div class="val" style="color:var(--amber);">{report.live_count}</div>
      <div class="sub">Sanitized upstream captures</div>
    </div>
    <div class="card">
      <div class="lbl">REPLAYED Calls</div>
      <div class="val" style="color:var(--cyan);">{report.replayed_count}</div>
      <div class="sub">0-network amber snapshots</div>
    </div>
    <div class="card">
      <div class="lbl">Redaction Audit</div>
      <div class="val" style="color:{redaction_col};font-size:1.25rem;">{redaction_badge}</div>
      <div class="sub">Fail-closed post-scrub verified</div>
    </div>
    <div class="card">
      <div class="lbl">Blocked / Unmatched</div>
      <div class="val" style="color:{'#ef4444' if report.blocked_count else '#10b981'};">{report.blocked_count}</div>
      <div class="sub">Strict offline rejections</div>
    </div>
    <div class="card">
      <div class="lbl">Estimated Savings</div>
      <div class="val" style="color:var(--pass);">{saved_display}</div>
      <div class="sub">vs. live API spend</div>
    </div>
    {cost_delta_card}
  </section>

  <div class="section-title">Cassette Integrity Checks</div>
  <section class="checks" id="checks"></section>

  <div class="section-title">Request-Match Ledger</div>
  <div class="filters" id="filters"></div>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Mode</th>
        <th>Method</th>
        <th>Normalized URL</th>
        <th>Fingerprint</th>
        <th>Status</th>
        <th>Redactions</th>
        <th>Provenance Tag</th>
      </tr>
    </thead>
    <tbody id="ledger-body"></tbody>
  </table>

  <div class="section-title">Schema &amp; Response Drift Diffs</div>
  <section id="drifts"></section>
</main>
<script>
const REPORT = {data_json};
const checksEl = document.getElementById('checks');
for (const [k, v] of Object.entries(REPORT.checks || {{}})) {{
  const el = document.createElement('div');
  el.className = 'chk';
  el.innerHTML = `<span>${{esc(k)}}</span><span class="badge ${{esc(v)}}">${{esc(v)}}</span>`;
  checksEl.appendChild(el);
}}

const ledger = REPORT.ledger || [];
const modes = ['ALL', ...new Set(ledger.map(r => r.mode))];
let activeMode = 'ALL';
const filtersEl = document.getElementById('filters');
const tbody = document.getElementById('ledger-body');

function renderLedger() {{
  filtersEl.innerHTML = '';
  modes.forEach(m => {{
    const btn = document.createElement('button');
    btn.textContent = m === 'ALL' ? `All (${{ledger.length}})` : m;
    if (m === activeMode) btn.className = 'active';
    btn.onclick = () => {{ activeMode = m; renderLedger(); }};
    filtersEl.appendChild(btn);
  }});
  const rows = activeMode === 'ALL' ? ledger : ledger.filter(r => r.mode === activeMode);
  if (!rows.length) {{
    tbody.innerHTML = '<tr><td colspan="8" style="color:var(--muted);">No ledger entries in this filter.</td></tr>';
    return;
  }}
  tbody.innerHTML = rows.map(r => `
    <tr>
      <td><code>${{esc(r.interaction_id)}}</code></td>
      <td><span class="badge ${{r.mode === 'REPLAYED' ? 'PASS' : (r.mode === 'LIVE' ? 'WARNING' : 'FAIL')}}">${{esc(r.mode)}}</span></td>
      <td><code>${{esc(r.method)}}</code></td>
      <td><code>${{esc(r.url)}}</code></td>
      <td><code>${{esc(r.fingerprint)}}</code></td>
      <td>${{esc(r.status)}}</td>
      <td>${{esc(r.redacted_count)}}</td>
      <td><code>${{esc(r.provenance)}}</code></td>
    </tr>
  `).join('');
}}

const driftsEl = document.getElementById('drifts');
const drifts = REPORT.drifts || [];
if (!drifts.length) {{
  driftsEl.innerHTML = '<div class="card" style="color:var(--muted);">No schema or status drifts reported in this view.</div>';
}} else {{
  driftsEl.innerHTML = drifts.map(d => `
    <div class="drift-card ${{esc(d.severity)}}">
      <div><span class="badge ${{d.severity === 'high' ? 'FAIL' : 'WARNING'}}">${{esc(d.drift_type)}}</span>
      <strong>${{esc(d.interaction_key)}}</strong> &middot; <code>${{esc(d.path)}}</code></div>
      <div style="margin-top:6px;font-size:0.86rem;color:#cbd5e1;">${{esc(d.detail)}}</div>
    </div>
  `).join('');
}}

function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));
}}
renderLedger();
</script>
</body>
</html>
"""

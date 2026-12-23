#!/usr/bin/env python3
"""API Time Capsule (`tape`) — CLI for recording, scrubbing, replaying, and diffing API cassettes."""

from __future__ import annotations

import argparse
import json
from math import isfinite
import platform
import shutil
import socket
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

# Ensure sibling `engine` package is importable whether invoked directly or via launcher
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from engine.cassette_store import (
    DEFAULT_MATCH_ON,
    load_cassette,
    save_cassette,
    verify_cassette_seal,
)
from engine.drift_and_cost import DEFAULT_INCREASE_PCT, diff_cassettes, estimate_cost_and_savings, load_pricing_spec
from engine.models import (
    ALIAS,
    LIVE_PROVENANCE_TAG,
    PROJECT_NAME,
    REPLAY_PROVENANCE_TAG,
    VAULT_QUIPS,
    VERSION,
    VaultReport,
)
from engine.offline_guard import OfflineNetworkBlockedError, RequestMismatchError
from engine.redactor import RedactionBlockedError
from engine.reporters import (
    compute_summary_status,
    render_html,
    render_json,
    render_markdown,
    render_terminal,
)
from engine.transport import (
    BudgetExceededError,
    CassetteSession,
    detect_vcrpy,
    run_command_with_proxy,
    use_cassette,
)


def _find_examples_dir() -> Path | None:
    candidates = [
        SCRIPT_DIR.parent / "examples" / "mock-llm-suite",
        SCRIPT_DIR.parent.parent / "examples" / "mock-llm-suite",
        SCRIPT_DIR.parent.parent.parent / "examples" / "mock-llm-suite",
    ]
    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def _find_skill_source_dir() -> Path:
    candidates = [
        SCRIPT_DIR.parent / "skill",
        SCRIPT_DIR.parent,
    ]
    for cand in candidates:
        if (cand / "SKILL.md").is_file():
            return cand
    return SCRIPT_DIR.parent


def _load_config(config_path: str | None) -> dict[str, Any]:
    if not config_path:
        return {}
    p = Path(config_path)
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a JSON object: {p}")
    return data


def _parse_csv_arg(val: str | list[str] | None) -> list[str]:
    if not val:
        return []
    items = val if isinstance(val, list) else [val]
    out: list[str] = []
    for item in items:
        for part in str(item).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return out


def _write_or_print(text: str, output_path: str | None, *, dry_run: bool = False) -> None:
    if output_path:
        if dry_run:
            sys.stdout.write(f"[dry-run] Would write {len(text)} bytes to {output_path}\n")
            return
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        sys.stdout.write(f"Wrote report to {out}\n")
    else:
        sys.stdout.write(text)


def _format_report(report: VaultReport, fmt: str, *, verbose: bool = False, quiet: bool = False) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    return render_terminal(report, verbose=verbose, quiet=quiet)


def _add_common_flags(p: argparse.ArgumentParser, *, is_subparser: bool = False) -> None:
    def d(val: Any) -> Any:
        return argparse.SUPPRESS if is_subparser else val

    p.add_argument("--cassette", metavar="FILE", default=d(None), help="Path to JSON cassette file.")
    p.add_argument(
        "--match-on",
        metavar="FIELDS",
        default=d(None),
        help="Comma-separated request matching fields (default: method,url,body; supports method,url,path,query,headers,body).",
    )
    p.add_argument(
        "--redact-headers",
        metavar="NAMES",
        default=d(None),
        help="Comma-separated extra header names to redact before disk write.",
    )
    p.add_argument(
        "--redact-keys",
        metavar="KEYS",
        default=d(None),
        help="Comma-separated extra JSON body or query keys to redact before disk write.",
    )
    p.add_argument(
        "--max-requests",
        type=int,
        metavar="N",
        default=d(None),
        help="Maximum number of live upstream requests allowed during record.",
    )
    p.add_argument(
        "--offline",
        action="store_true",
        default=d(False),
        help="Enforce strict 0-network replay mode (default for replay).",
    )
    p.add_argument(
        "--allow-live",
        action="store_true",
        default=d(False),
        help="Allow unrecorded requests during replay to fall through to live upstream.",
    )
    p.add_argument(
        "--pricing",
        metavar="SPEC",
        default=d(None),
        help="Pricing JSON file, JSON string, or key=value list for cost savings estimate.",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=d(None),
        help="HTTP upstream request timeout in seconds (default: 15.0).",
    )
    p.add_argument("--config", metavar="FILE", default=d(None), help="Load default options from a JSON config file.")
    p.add_argument("--output", "-o", metavar="FILE", default=d(None), help="Write output report to FILE instead of stdout.")
    p.add_argument(
        "--format",
        "-f",
        choices=["terminal", "json", "markdown", "html"],
        default=d(None),
        help="Report output format (default: terminal).",
    )
    p.add_argument("--verbose", "-v", action="store_true", default=d(False), help="Include detailed vault keeper notes.")
    p.add_argument("--quiet", "-q", action="store_true", default=d(False), help="Print single-line status summary.")
    p.add_argument("--dry-run", action="store_true", default=d(False), help="Preview actions without modifying cassettes or disk.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=ALIAS,
        description=(
            f"{PROJECT_NAME} ({ALIAS}) v{VERSION} — Stingy vault keeper freezing flaky API responses "
            "in amber while vaporizing leaked keys before disk touch."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROJECT_NAME} ({ALIAS}) {VERSION}")
    _add_common_flags(parser, is_subparser=False)

    sub_common = argparse.ArgumentParser(add_help=False)
    _add_common_flags(sub_common, is_subparser=True)

    sub = parser.add_subparsers(dest="command", required=True)

    p_rec = sub.add_parser("record", parents=[sub_common], help="Record live HTTP calls into a sanitized, sealed cassette.")
    p_rec.add_argument("--upstream", metavar="URL", default=None, help="Optional upstream base URL for reverse-proxy requests.")
    p_rec.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute under the proxy (prefix with --).")

    p_rep = sub.add_parser("replay", parents=[sub_common], help="Replay a sealed cassette offline and reject unexpected calls.")
    p_rep.add_argument("--upstream", metavar="URL", default=None, help="Optional upstream base URL when --allow-live is used.")
    p_rep.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute under the replay proxy (prefix with --).")

    p_ins = sub.add_parser("inspect", parents=[sub_common], help="Verify seal, audit redactions, and inspect a cassette.")
    p_ins.add_argument("target", nargs="?", default=None, help="Path to cassette JSON file (or pass --cassette).")

    p_diff = sub.add_parser("diff", parents=[sub_common], help="Compare two cassette versions for schema, status, and field drift.")
    p_diff.add_argument("old_cassette", help="Baseline/older cassette JSON path.")
    p_diff.add_argument("new_cassette", help="Newer cassette JSON path.")
    for metric in ("token", "latency"):
        p_diff.add_argument(
            f"--{metric}-increase-pct", type=float, default=DEFAULT_INCREASE_PCT,
            help=f"Warn above this {metric} increase percentage (default: %(default)g).",
        )

    p_scrub = sub.add_parser("scrub", parents=[sub_common], help="Re-scrub a cassette fail-closed and refresh its SHA-256 seal.")
    p_scrub.add_argument("target", nargs="?", default=None, help="Path to cassette JSON file (or pass --cassette).")

    sub.add_parser("demo", parents=[sub_common], help="Run end-to-end record -> server stop -> offline replay demo.")

    p_inst = sub.add_parser("install-host", parents=[sub_common], help="Install portable /tape skill into a host workspace.")
    p_inst.add_argument("host", choices=["claude", "antigravity", "codex", "cursor"], help="Target host platform.")
    p_inst.add_argument("--workspace", default=".", help="Workspace directory where the skill folder is installed (default: .).")

    sub.add_parser("doctor", parents=[sub_common], help="Check Python runtime, localhost socket support, demo suite, and optional vcrpy.")

    return parser


def _clean_remainder(cmd: list[str]) -> list[str]:
    if cmd and cmd[0] == "--":
        return cmd[1:]
    return cmd


def _build_session_report(
    command: str,
    session: CassetteSession,
    *,
    pricing_spec: dict[str, Any] | None,
    notes: list[str] | None = None,
) -> VaultReport:
    live_cost, saved_cost = estimate_cost_and_savings(
        session.cassette,
        pricing_spec,
        replayed_calls=session.replayed_count if command in ("replay", "demo") else None,
        live_calls=session.live_count,
    )
    status, checks, verdict = compute_summary_status(
        redaction_blocked=session.redaction_blocked,
        seal_valid=session.seal_valid,
        unmatched_count=session.unmatched_count,
        blocked_count=session.blocked_count,
        drifts=[],
        live_count=session.live_count,
        replayed_count=session.replayed_count,
        allow_live=session.allow_live,
        offline=session.offline,
        pricing_supplied=pricing_spec is not None,
        drift_ran=False,
        command=command,
    )
    prov = (
        REPLAY_PROVENANCE_TAG
        if session.replayed_count > 0
        else (LIVE_PROVENANCE_TAG if session.live_count > 0 else session.cassette.provenance)
    )
    return VaultReport(
        command=command,
        cassette_path=str(session.cassette_path),
        status=status,
        verdict=verdict,
        quip=VAULT_QUIPS[status],
        live_count=session.live_count,
        replayed_count=session.replayed_count,
        blocked_count=session.blocked_count,
        unmatched_count=session.unmatched_count,
        redaction_count=session.redaction_count,
        redaction_blocked=session.redaction_blocked,
        seal_valid=session.seal_valid,
        seal_sha256=session.cassette.sha256_seal,
        provenance=prov,
        estimated_live_cost_usd=live_cost,
        estimated_saved_usd=saved_cost,
        checks=checks,
        ledger=list(session.ledger),
        drifts=[],
        mismatches=list(session.mismatches),
        notes=list(notes or []),
    )


def _run_demo(
    *,
    match_on: list[str],
    redact_headers: set[str],
    redact_keys: set[str],
    pricing_spec: dict[str, Any] | None,
    timeout: float,
    dry_run: bool,
) -> VaultReport:
    demo_dir = _find_examples_dir()
    if not demo_dir:
        raise FileNotFoundError("Bundled demo suite 'examples/mock-llm-suite' not found.")

    if str(demo_dir) not in sys.path:
        sys.path.insert(0, str(demo_dir))
    from server import EphemeralMockServer  # type: ignore[import-not-found]
    from test_sample_api import call_sample_endpoints  # type: ignore[import-not-found]

    if pricing_spec is None and (demo_dir / "pricing.json").is_file():
        pricing_spec = load_pricing_spec(str(demo_dir / "pricing.json"))

    with tempfile.TemporaryDirectory(prefix="tape_demo_") as tmp:
        cassette_path = Path(tmp) / "mock-llm-demo.cassette.json"
        combined_ledger: list[dict[str, Any]] = []
        notes: list[str] = []

        # Stage 1: Ephemeral server live capture with real secrets stripped
        with EphemeralMockServer() as srv:
            base_url = srv.base_url
            with use_cassette(
                cassette_path,
                mode="record",
                match_on=match_on,
                redact_headers=redact_headers,
                redact_keys=redact_keys,
                timeout=timeout,
                dry_run=False,  # Always stage inside temp dir for replay demonstration
            ) as rec_session:
                call_sample_endpoints(base_url)
                combined_ledger.extend(rec_session.ledger)
                live_count = rec_session.live_count
                redaction_count = rec_session.redaction_count
                notes.append(
                    f"Recorded {live_count} live call(s) from ephemeral server {base_url}; "
                    f"stripped {redaction_count} secret token(s) before disk touch."
                )

        # Server is now closed; Stage 2: 0-network offline replay
        with use_cassette(
            cassette_path,
            mode="replay",
            match_on=match_on,
            redact_headers=redact_headers,
            redact_keys=redact_keys,
            offline=True,
            allow_live=False,
            timeout=timeout,
        ) as rep_session:
            _, _, prov = call_sample_endpoints(base_url)
            combined_ledger.extend(rep_session.ledger)
            replayed_count = rep_session.replayed_count
            seal_valid = rep_session.seal_valid
            seal_sha = rep_session.cassette.sha256_seal
            notes.append(
                f"Shut down local server and replayed {replayed_count} call(s) offline; "
                f"header X-Tape-Provenance={prov}."
            )
            if dry_run:
                notes.append("Dry-run active: demo ran inside an ephemeral directory with zero workspace writes.")

            live_cost, saved_cost = estimate_cost_and_savings(
                rep_session.cassette,
                pricing_spec,
                replayed_calls=replayed_count,
                live_calls=live_count,
            )

        status, checks, verdict = compute_summary_status(
            redaction_blocked=False,
            seal_valid=seal_valid,
            unmatched_count=0,
            blocked_count=0,
            drifts=[],
            live_count=live_count,
            replayed_count=replayed_count,
            allow_live=False,
            offline=True,
            pricing_supplied=pricing_spec is not None,
            drift_ran=False,
            command="demo",
        )
        return VaultReport(
            command="demo",
            cassette_path="examples/mock-llm-suite (ephemeral)",
            status=status,
            verdict=verdict,
            quip=VAULT_QUIPS[status],
            live_count=live_count,
            replayed_count=replayed_count,
            blocked_count=0,
            unmatched_count=0,
            redaction_count=redaction_count,
            redaction_blocked=False,
            seal_valid=seal_valid,
            seal_sha256=seal_sha,
            provenance=REPLAY_PROVENANCE_TAG,
            estimated_live_cost_usd=live_cost,
            estimated_saved_usd=saved_cost,
            checks=checks,
            ledger=combined_ledger,
            drifts=[],
            mismatches=[],
            notes=notes,
        )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = _load_config(args.config)
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as err:
        sys.stderr.write(f"Configuration error: {err}\n")
        return 2

    cassette_arg = args.cassette or cfg.get("cassette")
    match_on = _parse_csv_arg(args.match_on or cfg.get("match_on")) or list(DEFAULT_MATCH_ON)
    redact_headers = {h.lower() for h in _parse_csv_arg(args.redact_headers or cfg.get("redact_headers"))}
    redact_keys = {k.lower() for k in _parse_csv_arg(args.redact_keys or cfg.get("redact_keys"))}
    max_requests = args.max_requests if args.max_requests is not None else cfg.get("max_requests")
    if max_requests is not None:
        max_requests = int(max_requests)
    offline = bool(args.offline) or bool(cfg.get("offline", False))
    allow_live = bool(args.allow_live) or bool(cfg.get("allow_live", False))
    pricing_arg = args.pricing or cfg.get("pricing")
    timeout = float(args.timeout if args.timeout is not None else cfg.get("timeout", 15.0))
    fmt = args.format or cfg.get("format", "terminal")
    verbose = bool(args.verbose)
    quiet = bool(args.quiet)
    dry_run = bool(args.dry_run)

    try:
        pricing_spec = load_pricing_spec(pricing_arg)
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as err:
        sys.stderr.write(f"Pricing specification error: {err}\n")
        return 2

    if args.command == "doctor":
        demo_dir = _find_examples_dir()
        vcr_info = detect_vcrpy()
        loopback_ok = False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                loopback_ok = True
        except OSError:
            loopback_ok = False
        info = {
            "tool": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "stdlib_core": "ready (zero third-party runtime dependencies)",
            "loopback_proxy_socket": "ready" if loopback_ok else "unavailable",
            "optional_vcrpy": f"installed ({vcr_info['version']})" if vcr_info["installed"] else "not installed (stdlib vault works without it)",
            "demo_suite": str(demo_dir) if demo_dir else "missing",
        }
        if fmt == "json":
            _write_or_print(json.dumps(info, indent=2) + "\n", args.output, dry_run=dry_run)
        else:
            lines = [f"{PROJECT_NAME} ({ALIAS}) doctor:"] + [f"  {k}: {v}" for k, v in info.items()]
            _write_or_print("\n".join(lines) + "\n", args.output, dry_run=dry_run)
        return 0 if loopback_ok and demo_dir else 1

    if args.command == "install-host":
        host_dirs = {
            "claude": Path(args.workspace) / ".claude" / "skills" / "tape",
            "antigravity": Path(args.workspace) / ".agents" / "skills" / "tape",
            "codex": Path(args.workspace) / ".codex" / "skills" / "tape",
            "cursor": Path(args.workspace) / ".cursor" / "skills" / "tape",
        }
        dest = host_dirs[args.host]
        src_skill = _find_skill_source_dir()
        if dry_run:
            sys.stdout.write(f"[dry-run] Would install /tape skill from '{src_skill}' into '{dest}'\n")
            return 0
        dest.mkdir(parents=True, exist_ok=True)
        if (src_skill / "SKILL.md").is_file():
            shutil.copy2(src_skill / "SKILL.md", dest / "SKILL.md")
        for sub_name in ("references", "assets"):
            s_dir = src_skill / sub_name
            if s_dir.is_dir():
                t_dir = dest / sub_name
                if t_dir.exists():
                    shutil.rmtree(t_dir)
                shutil.copytree(s_dir, t_dir)
        t_scripts = dest / "scripts"
        if t_scripts.exists():
            shutil.rmtree(t_scripts)
        shutil.copytree(SCRIPT_DIR, t_scripts, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        sys.stdout.write(f"Installed /tape skill for {args.host} into {dest}\n")
        return 0

    if args.command == "demo":
        report = _run_demo(
            match_on=match_on,
            redact_headers=redact_headers,
            redact_keys=redact_keys,
            pricing_spec=pricing_spec,
            timeout=timeout,
            dry_run=dry_run,
        )
        _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
        return 0 if report.status in ("PASS", "WARNING") else 1

    if args.command == "record":
        cmd = _clean_remainder(args.cmd)
        if not cassette_arg:
            sys.stderr.write("Argument error: --cassette is required for 'record'.\n")
            return 2
        if not cmd:
            sys.stderr.write("Argument error: pass a command after '--', e.g. tape record --cassette vault.json -- python app.py\n")
            return 2
        if dry_run:
            msg = f"[dry-run] Would record '{' '.join(cmd)}' into '{cassette_arg}' (max_requests={max_requests}, match_on={match_on})\n"
            sys.stdout.write(msg)
            return 0
        session = CassetteSession(
            Path(cassette_arg),
            mode="record",
            match_on=match_on,
            redact_headers=redact_headers,
            redact_keys=redact_keys,
            max_requests=max_requests,
            offline=False,
            allow_live=True,
            timeout=timeout,
            dry_run=dry_run,
        )
        try:
            rc, cmd_out, cmd_err = run_command_with_proxy(cmd, session, upstream_url=args.upstream)
        except RedactionBlockedError as err:
            report = _build_session_report("record", session, pricing_spec=pricing_spec, notes=[str(err)])
            _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
            return 1
        notes = [f"Subprocess exited with code {rc}."]
        if cmd_out.strip() and verbose:
            notes.append(f"stdout: {cmd_out.strip()[:300]}")
        if cmd_err.strip() and verbose:
            notes.append(f"stderr: {cmd_err.strip()[:300]}")
        report = _build_session_report("record", session, pricing_spec=pricing_spec, notes=notes)
        _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
        return 0 if rc == 0 and report.status in ("PASS", "WARNING") else 1

    if args.command == "replay":
        cmd = _clean_remainder(args.cmd)
        if not cassette_arg:
            sys.stderr.write("Argument error: --cassette is required for 'replay'.\n")
            return 2
        if not cmd:
            sys.stderr.write("Argument error: pass a command after '--', e.g. tape replay --cassette vault.json -- python app.py\n")
            return 2
        # Replay enforces offline by default unless --allow-live is explicitly set
        eff_offline = True if not allow_live else offline
        try:
            session = CassetteSession(
                Path(cassette_arg),
                mode="replay",
                match_on=match_on,
                redact_headers=redact_headers,
                redact_keys=redact_keys,
                max_requests=max_requests,
                offline=eff_offline,
                allow_live=allow_live,
                timeout=timeout,
                dry_run=dry_run,
            )
        except FileNotFoundError as err:
            sys.stderr.write(f"MISSING_CASSETTE: {err}\n")
            return 2
        except ValueError as err:
            sys.stderr.write(f"CORRUPT_CASSETTE: {err}\n")
            return 2

        if dry_run and not args.output:
            sys.stdout.write(
                f"[dry-run] Would replay {len(session.cassette.interactions)} interaction(s) from '{cassette_arg}' "
                f"for '{' '.join(cmd)}' (offline={eff_offline}, allow_live={allow_live})\n"
            )
            return 0

        rc, cmd_out, cmd_err = run_command_with_proxy(cmd, session, upstream_url=args.upstream)
        if allow_live and session.live_count > 0:
            session.save_if_dirty()
        notes = [f"Subprocess exited with code {rc}."]
        if cmd_out.strip() and verbose:
            notes.append(f"stdout: {cmd_out.strip()[:300]}")
        if cmd_err.strip() and verbose:
            notes.append(f"stderr: {cmd_err.strip()[:300]}")
        report = _build_session_report("replay", session, pricing_spec=pricing_spec, notes=notes)
        _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
        return 0 if rc == 0 and report.status in ("PASS", "WARNING") else 1

    if args.command == "inspect":
        target_path = args.target or cassette_arg
        if not target_path:
            sys.stderr.write("Argument error: provide a cassette path or --cassette FILE for 'inspect'.\n")
            return 2
        p = Path(target_path)
        try:
            cassette = load_cassette(p)
        except FileNotFoundError as err:
            sys.stderr.write(f"MISSING_CASSETTE: {err}\n")
            return 2
        except (json.JSONDecodeError, ValueError) as err:
            report = VaultReport(
                command="inspect",
                cassette_path=str(p),
                status="UNKNOWN",
                verdict="Vault State Unverified",
                quip=VAULT_QUIPS["UNKNOWN"],
                checks={"cassette_seal": "UNKNOWN"},
                notes=[str(err)],
            )
            _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
            return 2

        seal_ok = verify_cassette_seal(cassette)
        total_red = sum(ix.redaction.redacted_count for ix in cassette.interactions)
        ledger = [
            {
                "interaction_id": ix.interaction_id,
                "mode": "REPLAYED" if ix.response.provenance == REPLAY_PROVENANCE_TAG else "RECORDED",
                "method": ix.request.method,
                "url": ix.request.normalized_url,
                "fingerprint": ix.request.fingerprint[:16],
                "status": ix.response.status,
                "provenance": ix.response.provenance,
                "redacted_count": ix.redaction.redacted_count,
                "latency_ms": ix.response.latency_ms,
            }
            for ix in cassette.interactions
        ]
        live_cost, saved_cost = estimate_cost_and_savings(cassette, pricing_spec)
        status, checks, verdict = compute_summary_status(
            redaction_blocked=False,
            seal_valid=seal_ok,
            unmatched_count=0,
            blocked_count=0,
            drifts=[],
            live_count=len(cassette.interactions),
            replayed_count=0,
            pricing_supplied=pricing_spec is not None,
            drift_ran=False,
            command="inspect",
        )
        report = VaultReport(
            command="inspect",
            cassette_path=str(p),
            status=status,
            verdict=verdict,
            quip=VAULT_QUIPS[status],
            live_count=len(cassette.interactions),
            replayed_count=0,
            redaction_count=total_red,
            seal_valid=seal_ok,
            seal_sha256=cassette.sha256_seal,
            provenance=cassette.provenance,
            estimated_live_cost_usd=live_cost,
            estimated_saved_usd=saved_cost,
            checks=checks,
            ledger=ledger,
            notes=[f"Inspected {len(cassette.interactions)} sealed interaction(s)."],
        )
        _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
        return 0 if seal_ok else 1

    if args.command == "diff":
        p_old = Path(args.old_cassette)
        p_new = Path(args.new_cassette)
        try:
            c_old = load_cassette(p_old)
            c_new = load_cassette(p_new)
        except (FileNotFoundError, json.JSONDecodeError, ValueError) as err:
            sys.stderr.write(f"Cassette load error: {err}\n")
            return 2

        thresholds = (args.token_increase_pct, args.latency_increase_pct)
        if any(not isfinite(value) or value < 0 for value in thresholds):
            sys.stderr.write("Increase thresholds must be finite non-negative percentages.\n")
            return 2
        drifts = diff_cassettes(
            c_old, c_new, token_increase_pct=thresholds[0], latency_increase_pct=thresholds[1]
        )
        seal_ok = verify_cassette_seal(c_old) and verify_cassette_seal(c_new)
        live_cost, saved_cost = estimate_cost_and_savings(c_new, pricing_spec)
        _, baseline_cost = estimate_cost_and_savings(c_old, pricing_spec)
        cost_delta = None if saved_cost is None or baseline_cost is None else round(saved_cost - baseline_cost, 6)
        status, checks, verdict = compute_summary_status(
            redaction_blocked=False,
            seal_valid=seal_ok,
            unmatched_count=0,
            blocked_count=0,
            drifts=drifts,
            live_count=len(c_new.interactions),
            replayed_count=0,
            pricing_supplied=pricing_spec is not None,
            drift_ran=True,
            command="diff",
        )
        report = VaultReport(
            command="diff",
            cassette_path=f"{p_old} -> {p_new}",
            status=status,
            verdict=verdict,
            quip=VAULT_QUIPS[status],
            live_count=len(c_new.interactions),
            redaction_count=sum(ix.redaction.redacted_count for ix in c_new.interactions),
            seal_valid=seal_ok,
            seal_sha256=c_new.sha256_seal,
            provenance=c_new.provenance,
            estimated_live_cost_usd=live_cost,
            estimated_saved_usd=saved_cost,
            checks=checks,
            drifts=drifts,
            estimated_cost_delta_usd=cost_delta,
            notes=[f"Compared {len(c_old.interactions)} baseline vs {len(c_new.interactions)} new interaction(s)."],
        )
        _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
        return 0 if status in ("PASS", "WARNING") else 1

    if args.command == "scrub":
        target_path = args.target or cassette_arg
        if not target_path:
            sys.stderr.write("Argument error: provide a cassette path or --cassette FILE for 'scrub'.\n")
            return 2
        p = Path(target_path)
        try:
            cassette = load_cassette(p)
            sealed, red_count = save_cassette(
                p,
                cassette,
                extra_headers=redact_headers,
                extra_keys=redact_keys,
                dry_run=dry_run,
            )
        except (FileNotFoundError, json.JSONDecodeError, ValueError) as err:
            sys.stderr.write(f"Cassette load error: {err}\n")
            return 2
        except RedactionBlockedError as err:
            report = VaultReport(
                command="scrub",
                cassette_path=str(p),
                status="FAIL",
                verdict="Vault Integrity Failure",
                quip=VAULT_QUIPS["FAIL"],
                blocked_count=1,
                redaction_blocked=True,
                seal_valid=False,
                checks={"redaction_gate": "FAIL", "cassette_seal": "FAIL"},
                notes=[str(err)],
            )
            _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
            return 1

        status, checks, verdict = compute_summary_status(
            redaction_blocked=False,
            seal_valid=True,
            unmatched_count=0,
            blocked_count=0,
            drifts=[],
            live_count=len(sealed.interactions),
            replayed_count=0,
            pricing_supplied=pricing_spec is not None,
            drift_ran=False,
            command="scrub",
        )
        notes = [f"Fail-closed scrub verified {len(sealed.interactions)} interaction(s); {red_count} secret(s) vaporized."]
        if dry_run:
            notes.append("Dry-run enabled: cassette on disk was not overwritten.")
        report = VaultReport(
            command="scrub",
            cassette_path=str(p),
            status=status,
            verdict=verdict,
            quip=VAULT_QUIPS[status],
            live_count=len(sealed.interactions),
            redaction_count=red_count,
            seal_valid=True,
            seal_sha256=sealed.sha256_seal,
            provenance=sealed.provenance,
            checks=checks,
            notes=notes,
        )
        _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

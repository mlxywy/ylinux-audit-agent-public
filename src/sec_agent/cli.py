"""CLI interface for preflight inspection and full LLM tool-calling security audit."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from sec_agent.agent import run_audit, run_verification, _append_trace
from sec_agent.config import AgentConfig
from sec_agent.llm import OpenAICompatClient
from sec_agent.models import AuditResult, TraceEntry, VerificationStatus
from sec_agent.report import render_markdown_report
from sec_agent.tools.repo import RepoWorkspace
from sec_agent.tools.static_scan import (
    extract_django_routes,
    inspect_django_attack_surface,
    scan_security_signals,
)

DEFAULT_REPO_URL = "https://github.com/gwind/ylinux_old.git"
DEFAULT_TARGET_DIR = Path("target/ylinux_old")
DEFAULT_OUTPUT_DIR = Path("outputs")

console = Console()


def _ensure_repo_ready(target_dir: Path, repo_url: str, allow_clone: bool) -> str | None:
    if not target_dir.exists():
        if not allow_clone:
            raise FileNotFoundError(
                f"Target directory '{target_dir}' does not exist. "
                f"Clone {repo_url} there or pass `--clone`."
            )
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        console.print(f"[cyan]Cloning {repo_url} -> {target_dir}...[/cyan]")
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(target_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed ({proc.returncode}): {proc.stderr.strip()}")

    rev = subprocess.run(
        ["git", "-C", str(target_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if rev.returncode == 0:
        return rev.stdout.strip()
    return None


def _cmd_preflight(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir)
    commit = _ensure_repo_ready(target_dir, args.repo_url, allow_clone=args.clone)
    ws = RepoWorkspace(target_dir)
    listing = ws.list_files(max_results=500)
    routes = extract_django_routes(ws)
    surface = inspect_django_attack_surface(ws)
    signals = scan_security_signals(ws, max_results=200)

    has_csrf = any(b["has_csrf_middleware"] for b in surface["settings_baselines"])

    table = Table(title="ylinux_old Preflight Summary (Offline / Zero LLM Tokens)")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Target Path", str(ws.root))
    table.add_row("Commit SHA", commit or "unknown")
    table.add_row("Auditable Files", str(listing["total_matched"]))
    table.add_row("Excluded Vendor/Binary", str(listing["excluded_vendor_or_binary"]))
    table.add_row("urls.py Files", str(routes["url_files_count"]))
    table.add_row("Include Mappings", str(routes["includes_count"]))
    table.add_row("Extracted Routes", str(routes["routes_count"]))
    table.add_row("Resolved Views", str(surface["resolved_views"]))
    table.add_row("Unprotected Views (No Auth Decorator)", str(surface["unprotected_views_count"]))
    table.add_row("Has CsrfViewMiddleware", str(has_csrf))
    table.add_row("XML-RPC Methods", str(len(surface["xmlrpc_methods"])))
    table.add_row("Heuristic Signals", str(signals["total_signals"]))
    console.print(table)

    console.print("[bold]Signal counts by category:[/bold]", signals["counts_by_category"])
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file) if args.env_file else None
    cfg = AgentConfig.from_env(env_path)
    if args.model:
        cfg.llm_model = args.model
    if args.base_url:
        cfg.llm_base_url = args.base_url.rstrip("/")
    if args.max_steps is not None:
        cfg.audit_max_steps = args.max_steps
    if args.verify_max_steps is not None:
        cfg.verify_max_steps = args.verify_max_steps

    api_key = cfg.require_api_key()
    target_dir = Path(args.target_dir)
    commit = _ensure_repo_ready(target_dir, args.repo_url, allow_clone=True)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    trace_path = output_dir / "trace.jsonl"
    findings_path = output_dir / "findings.json"
    report_path = output_dir / "report.md"

    workspace = RepoWorkspace(target_dir)
    console.print(
        f"[cyan]Starting tool-calling security audit[/cyan] "
        f"(model={cfg.llm_model}, verify_pass={not args.no_verify}, max_steps={cfg.audit_max_steps})"
    )

    with OpenAICompatClient(
        api_key=api_key,
        base_url=cfg.llm_base_url,
        model=cfg.llm_model,
        timeout_sec=cfg.llm_timeout_sec,
        temperature=cfg.llm_temperature,
    ) as client:
        result = run_audit(
            workspace=workspace,
            llm=client,
            model_name=cfg.llm_model,
            base_url=cfg.llm_base_url,
            target_url=args.repo_url,
            target_commit=commit,
            max_audit_steps=cfg.audit_max_steps,
            max_verify_steps=cfg.verify_max_steps,
            verify_pass=not args.no_verify,
            trace_path=trace_path,
        )

    findings_path.write_text(
        json.dumps(result.model_dump(mode="json"), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    report_path.write_text(render_markdown_report(result), encoding="utf-8")

    completed = result.metadata.audit_completed_cleanly
    status = "[green]Audit completed[/green]" if completed else "[yellow]Audit incomplete[/yellow]"
    console.print(
        f"{status}: confirmed={len(result.confirmed_findings)}, pending={len(result.pending_findings)}, "
        f"dismissed={len(result.dismissed_findings)}, reason={result.metadata.termination_reason}, "
        f"tool_calls={result.metadata.total_tool_calls}, duration={result.metadata.duration_sec}s"
    )
    console.print(f"Artifacts written:\n- {trace_path}\n- {findings_path}\n- {report_path}")
    return 0 if completed else 2


def _cmd_verify(args: argparse.Namespace) -> int:
    """Continue the existing review stage without rerunning a completed auditor."""
    source_path = Path(args.input)
    result = AuditResult.model_validate_json(source_path.read_text(encoding="utf-8"))
    if not result.metadata.auditor_completed:
        raise ValueError("The saved auditor stage is incomplete; review continuation requires completed initial analysis.")
    output = Path(args.output_dir)
    if output.resolve() == source_path.parent.resolve():
        raise ValueError("Use a new output directory to preserve the original run.")
    cfg = AgentConfig.from_env(Path(args.env_file) if args.env_file else None)
    if args.verify_max_steps is not None:
        cfg.verify_max_steps = args.verify_max_steps
    api_key = cfg.require_api_key()
    commit = _ensure_repo_ready(Path(args.target_dir), result.metadata.target_url, allow_clone=False)
    if result.metadata.target_commit and commit != result.metadata.target_commit:
        raise ValueError("Target commit differs from the saved audit.")
    output.mkdir(parents=True, exist_ok=True)
    trace = output / "trace.jsonl"
    trace.write_text((source_path.parent / "trace.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    _append_trace(trace, TraceEntry(phase="continuation", step=0,
                                  assistant_content="Continuing the saved auditor results in a fresh verification context."))
    started = datetime.now(timezone.utc)
    clock_start = time.monotonic()
    with OpenAICompatClient(api_key=api_key, base_url=cfg.llm_base_url, model=cfg.llm_model,
                            timeout_sec=cfg.llm_timeout_sec, temperature=cfg.llm_temperature) as client:
        review = run_verification(RepoWorkspace(Path(args.target_dir)), client, result.findings,
                                  max_verify_steps=cfg.verify_max_steps, trace_path=trace)
    finished = datetime.now(timezone.utc)
    metadata = result.metadata
    metadata.model = cfg.llm_model
    metadata.base_url = cfg.llm_base_url
    metadata.verify_pass_enabled = True
    metadata.verifier_steps += review["steps"]
    metadata.total_tool_calls += review["tool_calls"]
    metadata.verifier_gate_rejections += review["state"]["gate_rejections"]
    metadata.context_compactions += review["compactions"]
    for key, value in review["usage"].items():
        metadata.token_usage[key] = metadata.token_usage.get(key, 0) + value
    metadata.finished_at_utc = finished.isoformat()
    metadata.duration_sec = round((finished - datetime.fromisoformat(metadata.started_at_utc)).total_seconds(), 2)
    metadata.verifier_completed = bool(review["state"]["finished"])
    metadata.audit_completed_cleanly = bool(metadata.verifier_completed and all(
        finding.dismissed or (finding.grounding and finding.grounding.passed
                             and finding.verification_status != VerificationStatus.UNVERIFIED)
        for finding in result.findings
    ))
    metadata.termination_reason = "completed" if metadata.audit_completed_cleanly else review["termination_reason"]
    if not metadata.audit_completed_cleanly and metadata.termination_reason == "completed":
        metadata.termination_reason = "verification_incomplete"
    result.verifier_files_read = sorted(set(result.verifier_files_read) | set(review["files_read"]))
    result.verifier_files_read_count = len(result.verifier_files_read)
    result.verifier_summary = review["state"]["summary"]
    result.executive_summary = (
        f"复用已完成初审继续复核，流程{'已完成' if metadata.audit_completed_cleanly else '未完成'}"
        f"（{metadata.termination_reason}）。最终确认 {len(result.confirmed_findings)} 项发现，"
        f"待确认 {len(result.pending_findings)} 项，驳回 {len(result.dismissed_findings)} 项。"
        "结论基于静态源码与模型复核，未经目标服务动态利用验证。"
    )
    result.limitations = [item for item in result.limitations if not item.startswith("流程未完成，原因：")]
    result.limitations.append("本结果从保存的初审产物继续复核；总耗时包含两阶段之间的排障间隔，续跑指标另见 continuation.json。")
    if not metadata.audit_completed_cleanly:
        result.limitations.append(f"流程未完成，原因：{metadata.termination_reason}。")
    (output / "findings.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    (output / "report.md").write_text(render_markdown_report(result), encoding="utf-8")
    (output / "continuation.json").write_text(json.dumps({
        "source_findings": source_path.as_posix(), "model": cfg.llm_model,
        "started_at_utc": started.isoformat(), "finished_at_utc": finished.isoformat(),
        "duration_sec": round(time.monotonic() - clock_start, 2), "steps": review["steps"],
        "tool_calls": review["tool_calls"], "token_usage": review["usage"],
        "max_verify_steps": cfg.verify_max_steps,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    console.print(f"Verification {'completed' if metadata.audit_completed_cleanly else 'incomplete'}: "
                  f"confirmed={len(result.confirmed_findings)}, pending={len(result.pending_findings)}, "
                  f"dismissed={len(result.dismissed_findings)}")
    return 0 if metadata.audit_completed_cleanly else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ylinux-sec-agent",
        description="True tool-calling security audit agent targeting ylinux_old.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser(
        "preflight",
        help="Inspect local repo files, Django routes, and static signals offline (0 LLM tokens).",
    )
    p_pre.add_argument("--target-dir", default=str(DEFAULT_TARGET_DIR))
    p_pre.add_argument("--repo-url", default=DEFAULT_REPO_URL)
    p_pre.add_argument("--clone", action="store_true", help="Clone if target-dir does not exist.")
    p_pre.set_defaults(func=_cmd_preflight)

    p_aud = sub.add_parser(
        "audit",
        help="Run full LLM tool-calling security audit and generate trace, JSON, and Markdown report.",
    )
    p_aud.add_argument("--target-dir", default=str(DEFAULT_TARGET_DIR))
    p_aud.add_argument("--repo-url", default=DEFAULT_REPO_URL)
    p_aud.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    p_aud.add_argument("--env-file", default=None)
    p_aud.add_argument("--model", default=None)
    p_aud.add_argument("--base-url", default=None)
    p_aud.add_argument("--max-steps", type=int, default=None)
    p_aud.add_argument("--verify-max-steps", type=int, default=None)
    p_aud.add_argument("--no-verify", action="store_true", help="Disable independent skeptic verifier pass.")
    p_aud.set_defaults(func=_cmd_audit)

    p_verify = sub.add_parser("verify", help="Continue review from saved completed auditor results.")
    p_verify.add_argument("--input", required=True)
    p_verify.add_argument("--target-dir", default=str(DEFAULT_TARGET_DIR))
    p_verify.add_argument("--output-dir", required=True)
    p_verify.add_argument("--env-file", default=None)
    p_verify.add_argument("--verify-max-steps", type=int, default=None)
    p_verify.set_defaults(func=_cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Error:[/red] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

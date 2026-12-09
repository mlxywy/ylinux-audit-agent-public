"""Human-readable Markdown security audit report generator."""

from __future__ import annotations

from sec_agent.models import AuditResult, Finding, Severity, SourceEvidence, VerificationStatus

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

SEVERITY_LABEL = {
    Severity.CRITICAL: "Critical (严重)",
    Severity.HIGH: "High (高危)",
    Severity.MEDIUM: "Medium (中危)",
    Severity.LOW: "Low (低危)",
    Severity.INFO: "Info (提示)",
}


def _render_evidence(evidence: SourceEvidence) -> list[str]:
    check = evidence.grounding
    status = "PASS" if check and check.passed else "FAIL / 未核验"
    lines = [
        f"- **作用 / 断言**：`{evidence.role}` — {evidence.claim}",
        f"- **位置 / 校验**：`{evidence.file_path}:{evidence.start_line}-{evidence.end_line}` — {status}",
    ]
    if check and check.reasons:
        lines.append(f"- **未通过原因**：{'; '.join(check.reasons)}")
    lines.extend([
        "", "源码摘录（磁盘）" if check and check.disk_excerpt else "模型提交片段（未核验）",
        "", "```python", check.disk_excerpt if check and check.disk_excerpt else evidence.code_evidence,
        "```", "",
    ])
    return lines


def _render_finding_block(f: Finding) -> list[str]:
    lines: list[str] = []
    cwe = f" / {f.cwe_id}" if f.cwe_id else ""
    lines.append(f"### [{f.id}] {f.title}")
    lines.append("")
    lines.append(f"- **类别**：`{f.category}`{cwe}")
    lines.append(f"- **严重度 / 置信度**：`{f.severity.value}` / `{f.confidence.value}`")
    lines.append(f"- **复核状态**：`{f.verification_status.value}`")
    lines.append(f"- **位置**：`{f.file_path}` (L{f.start_line}-L{f.end_line})")
    if f.symbol_or_route:
        lines.append(f"- **关联符号/路由**：`{f.symbol_or_route}`")
    if f.grounding:
        g_status = "通过（主要及关联证据均匹配）" if f.grounding.passed else f"未通过（{'; '.join(f.grounding.reasons)}）"
        lines.append(f"- **Grounding 校验**：{g_status}")
    lines.append("")
    lines.append("**触发路径 / 缺陷分析**")
    lines.append("")
    lines.append(f.taint_or_trigger_flow)
    lines.append("")
    if f.preconditions:
        lines.extend(["**部署或攻击前提（尚需外部确认）**", ""])
        lines.extend(f"- {condition}" for condition in f.preconditions)
        lines.append("")
    if f.verification_status == VerificationStatus.NEEDS_VALIDATION:
        lines.extend(["**已复核，待外部验证**", "", "待验证条件：", ""])
        lines.extend(f"- {condition}" for condition in f.validation_needed)
        lines.append("")

    excerpt = (
        f.grounding.disk_excerpt
        if f.grounding and f.grounding.disk_excerpt
        else f.code_evidence
    )
    lines.append(
        "**源码摘录（按引用行号从磁盘读取）**"
        if f.grounding and f.grounding.disk_excerpt
        else "**模型提交片段（未通过磁盘核验）**"
    )
    lines.append("")
    lines.append("```python")
    lines.append(excerpt)
    lines.append("```")
    lines.append("")
    if f.supporting_evidence:
        lines.extend(["**关联位置与关键断言**", ""])
        for evidence in f.supporting_evidence:
            lines.extend(_render_evidence(evidence))
    lines.append("**潜在安全影响**")
    lines.append("")
    lines.append(f.impact)
    lines.append("")
    lines.append("**修复建议**")
    lines.append("")
    lines.append(f.remediation)
    if f.verification_notes:
        lines.append("")
        lines.append("**独立复核意见**")
        lines.append("")
        lines.append(f.verification_notes)
    if f.verification_assessment:
        lines.extend(["", "**判定前提与反证检查**", ""])
        for name, label in (("security_boundary", "安全边界"), ("preconditions", "触发前提"), ("impact", "影响")):
            check = getattr(f.verification_assessment, name)
            refs = ", ".join(f"{r.file_path}:{r.start_line}-{r.end_line}" for r in check.evidence)
            lines.append(f"- {label}：`{check.status}`；{check.reason}" + (f"（{refs}）" if refs else ""))
        lines.extend(["", "反证检查：" + f.verification_assessment.counterevidence])
    lines.append("")
    lines.append("---")
    lines.append("")
    return lines


def render_markdown_report(result: AuditResult) -> str:
    """Render AuditResult into a structured Chinese Markdown security report."""
    m = result.metadata
    active = sorted(
        result.confirmed_findings,
        key=lambda x: (SEVERITY_ORDER.get(x.severity, 99), x.file_path, x.start_line),
    )
    pending = result.pending_findings
    dismissed = result.dismissed_findings

    sev_counts: dict[str, int] = {}
    for f in active:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

    out: list[str] = [
        "# ylinux_old 安全漏洞自动化审计报告",
        "",
        "## 1. 运行元信息",
        "",
        "| 字段 | 值 |",
        "| :--- | :--- |",
        f"| 目标仓库 | {m.target_url} |",
        f"| Commit SHA | `{m.target_commit or 'unknown'}` |",
        f"| 使用模型 | `{m.model}` (`{m.base_url}`) |",
        f"| 开始时间 (UTC) | `{m.started_at_utc}` |",
        f"| 耗时 | {m.duration_sec}s |",
        f"| 步数 (初审 / 复核) | {m.auditor_steps} / {m.verifier_steps} (复核开关: `{m.verify_pass_enabled}`) |",
        f"| Tool Call 总次数 | {m.total_tool_calls} |",
        f"| 门禁拦截 / 上下文压缩 | 调查拦截={m.investigation_gate_rejections}, Grounding拦截={m.grounding_gate_rejections}, Verifier拦截={m.verifier_gate_rejections}, 压缩={m.context_compactions} |",
        f"| Token 消耗 | prompt={m.token_usage.get('prompt_tokens', 0)}, completion={m.token_usage.get('completion_tokens', 0)}, total={m.token_usage.get('total_tokens', 0)} |",
        f"| 结束状态 | `{m.termination_reason}` (clean=`{m.audit_completed_cleanly}`) |",
        f"| 阶段完成 | 初审=`{m.auditor_completed}`，复核=`{m.verifier_completed}`（None 表示禁用或无候选） |",
        f"| 文件覆盖 (初审精读 / 复核精读 / 可审计总数) | {result.files_read_count} / {result.verifier_files_read_count} / {result.auditable_files_count} |",
        "",
        "## 2. 执行摘要",
        "",
        result.executive_summary,
        "",
        f"已确认发现统计（共 {len(active)} 项，仅静态审计与模型复核）："
        + (
            ", ".join(f"`{k}`: {v}" for k, v in sev_counts.items())
            if sev_counts
            else "暂无已确认发现；不等于项目不存在漏洞"
        ),
        f"待确认候选：{len(pending)} 项；已驳回：{len(dismissed)} 项。待确认项不计入上述统计。",
        "",
        "## 3. 审计范围与局限性",
        "",
        "### 覆盖范围",
        "",
    ]
    if not m.audit_completed_cleanly:
        out.extend(["> **流程未完成**：本报告保留部分分析结果，不能作为完整审计通过结论。", ""])
    for note in result.scope_notes:
        out.append(f"- {note}")

    out.extend(["", "### 声明的调查进度与证据", ""])
    if not result.investigations:
        out.append("未记录带证据的调查项。")
    for item in result.investigations:
        out.extend([
            f"**{item.id} — {item.focus}** (`{item.status}`)", "",
            item.summary or "尚未形成结论。", "",
        ])
        for evidence in item.evidence:
            out.extend(_render_evidence(evidence))

    out.extend(["", "### 局限性说明", ""])
    for lim in result.limitations:
        out.append(f"- {lim}")

    out.extend(["", "## 4. 已确认发现汇总表", ""])
    if active:
        out.extend(
            [
                "| ID | 标题 | 类别 | 严重度 | 置信度 | 复核状态 | Grounding | 位置 |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in active:
            g_flag = "PASS" if (f.grounding and f.grounding.passed) else "FAIL"
            out.append(
                f"| {f.id} | {f.title} | `{f.category}` | `{f.severity.value}` | "
                f"`{f.confidence.value}` | `{f.verification_status.value}` | {g_flag} | "
                f"`{f.file_path}:{f.start_line}-{f.end_line}` |"
            )
    else:
        out.append("本次审计暂无已确认发现。")

    out.extend(["", "## 5. 已确认发现详情", ""])
    if active:
        for f in active:
            out.extend(_render_finding_block(f))
    else:
        out.append("暂无已确认发现详情。\n")

    out.extend(["## 6. 待确认候选", ""])
    if pending:
        out.append("以下候选包括尚未完成校验/复核，以及已复核但仍需外部验证的项目，均不计入已确认发现。\n")
        for f in pending:
            if f.grounding and not f.grounding.passed:
                reasons = "; ".join(f.grounding.reasons)
            elif f.verification_status == VerificationStatus.NEEDS_VALIDATION:
                reasons = "已复核，待外部验证：" + "; ".join(f.validation_needed)
            else:
                reasons = "尚未通过源码核验或独立复核"
            out.extend([f"待确认原因（{f.id}）：{reasons}", ""])
            out.extend(_render_finding_block(f))
    else:
        out.append("无待确认候选。\n")

    if dismissed:
        out.extend(["## 7. 已驳回 / 误报候选项", ""])
        for f in dismissed:
            out.append(
                f"- **{f.id}** `{f.title}` (`{f.file_path}:{f.start_line}-{f.end_line}`) — "
                f"驳回原因：{f.dismiss_reason or f.verification_notes or '未提供'}"
            )
        out.append("")

    out.extend(["## 8. Agent 实际读取文件清单", "", "### 初审 Auditor 读取文件", ""])
    if result.files_read:
        for path in result.files_read:
            out.append(f"- `{path}`")
    else:
        out.append("- 无")

    if m.verify_pass_enabled:
        out.extend(["", "### 独立 Verifier 精读文件", ""])
        if result.verifier_files_read:
            for path in result.verifier_files_read:
                out.append(f"- `{path}`")
        else:
            out.append("- 无")

    out.append("")
    return "\n".join(out)

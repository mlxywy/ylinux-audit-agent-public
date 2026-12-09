from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from test_review_assessment import assessment as review_assessment

from sec_agent.agent import _assistant_message_dict, compact_messages_for_llm, run_audit
from sec_agent.llm import LLMResponse, ToolCall
from sec_agent.models import VerificationStatus
from sec_agent.report import render_markdown_report
from sec_agent.tools.repo import RepoWorkspace

TARGET_REPO = Path(__file__).resolve().parents[1] / "target" / "ylinux_old"


def test_malformed_tool_json_is_not_replayed_to_the_provider():
    raw = '{"unfinished":'
    call = ToolCall(id="broken-call", name="read_file",
                    arguments={"__parse_error__": "Invalid JSON in tool arguments."}, raw_arguments=raw)
    message = _assistant_message_dict(None, [call])
    assert json.loads(message["tool_calls"][0]["function"]["arguments"]) == call.arguments
    assert call.raw_arguments == raw


class FakeLLMClient:
    """Deterministic scripted LLM double verifying autonomous tool loop, gate repair, and skeptic pass."""

    def __init__(self, turns: list[LLMResponse]) -> None:
        self._turns = list(turns)
        self.calls: list[dict[str, Any]] = []

    def chat_completion(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        self.calls.append({"messages_count": len(messages), "tool_names": [t["function"]["name"] for t in tools]})
        if not self._turns:
            raise AssertionError("FakeLLMClient ran out of scripted turns.")
        return self._turns.pop(0)


def test_full_closed_loop_with_grounding_gate_and_verifier(tmp_path: Path) -> None:
    if not TARGET_REPO.exists():
        pytest.skip("target/ylinux_old is not cloned")

    fake_llm = FakeLLMClient(
        [
            # Auditor turn 1: parallel exploration tool calls
            LLMResponse(
                content="先并发勘察项目文件、Django 路由和静态高危信号。",
                tool_calls=[
                    ToolCall(id="c1", name="list_files", arguments={"max_results": 50}),
                    ToolCall(id="c2", name="extract_django_routes", arguments={}),
                    ToolCall(id="c3", name="scan_security_signals", arguments={"max_results": 20}),
                ],
                usage={"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
            ),
            # Auditor turn 2: record finding BEFORE reading settings.py -> triggers grounding fail on gate
            LLMResponse(
                content="登记发现并尝试结束审计。",
                tool_calls=[
                    ToolCall(
                        id="c4",
                        name="record_finding",
                        arguments={
                            "title": "生产配置未关闭 DEBUG 模式",
                            "category": "config_secrets",
                            "cwe_id": "CWE-489",
                            "severity": "medium",
                            "confidence": "high",
                            "file_path": "settings.py",
                            "start_line": 18,
                            "end_line": 19,
                            "code_evidence": "DEBUG = True\nTEMPLATE_DEBUG = DEBUG",
                            "taint_or_trigger_flow": "settings.py 中硬编码开启 DEBUG 与 TEMPLATE_DEBUG。",
                            "impact": "异常堆栈与配置变量可能在报错页泄露。",
                            "remediation": "生产环境应将 DEBUG 设为 False 并通过环境变量控制。",
                        },
                    ),
                    ToolCall(
                        id="c5",
                        name="finish_audit",
                        arguments={
                            "executive_summary": "初审完成。",
                            "scope_notes": ["覆盖 settings.py"],
                            "limitations": ["静态审计"],
                        },
                    ),
                ],
                usage={"prompt_tokens": 200, "completion_tokens": 80, "total_tokens": 280},
            ),
            # Auditor turn 3: request source; its result is available only on the next model turn.
            LLMResponse(
                content="Grounding Gate 提示尚未读取 settings.py，立即补读并重新提交。",
                tool_calls=[
                    ToolCall(id="c6", name="read_file", arguments={"path": "settings.py", "start_line": 1, "end_line": 35}),
                ],
                usage={"prompt_tokens": 250, "completion_tokens": 60, "total_tokens": 310},
            ),
            LLMResponse(
                content="已收到源码，登记调查结论后结束。",
                tool_calls=[
                    ToolCall(id="c6b", name="update_investigation", arguments={
                        "item_id": "config", "focus": "DEBUG configuration", "status": "completed",
                        "summary": "Explicit DEBUG=True; production deployment not established.",
                        "evidence": [{"file_path": "settings.py", "start_line": 18, "end_line": 19,
                                      "code_evidence": "DEBUG = True\nTEMPLATE_DEBUG = DEBUG",
                                      "role": "context", "claim": "Debug is enabled in this configuration."}],
                    }),
                    ToolCall(
                        id="c7",
                        name="finish_audit",
                        arguments={
                            "executive_summary": "已在读取源码核验后完成闭环审计。",
                            "scope_notes": ["覆盖配置与路由基线"],
                            "limitations": ["未在运行时启动 Django 1.x 服务"],
                        },
                    ),
                ],
            ),
            # Verifier turn 1: premature submit_verification WITHOUT read_file -> rejected by Verification Gate!
            LLMResponse(
                content="直接提交复核结论。",
                tool_calls=[
                    ToolCall(
                        id="v0",
                        name="submit_verification",
                        arguments={
                            "finding_id": "VULN-001",
                            "decision": "confirmed",
                            "notes": "未读取直接确认。",
                         "assessment": review_assessment("confirmed", start=18),},
                    ),
                ],
                usage={"prompt_tokens": 90, "completion_tokens": 20, "total_tokens": 110},
            ),
            # Verifier turn 2: read settings.py independently, then premature finish_verification? No, read first.
            LLMResponse(
                content="被门禁拦截，先读取 settings.py，并测试未全部核查完不允许 finish_verification。",
                tool_calls=[
                    ToolCall(id="v1", name="read_file", arguments={"path": "settings.py", "start_line": 1, "end_line": 35}),
                    ToolCall(
                        id="v1b",
                        name="finish_verification",
                        arguments={"summary": "提前结束。"},
                    ),
                ],
                usage={"prompt_tokens": 120, "completion_tokens": 25, "total_tokens": 145},
            ),
            # Verifier turn 3: confirm and finish verification
            LLMResponse(
                content="确认该配置缺陷真实存在并完成复核。",
                tool_calls=[
                    ToolCall(
                        id="v2",
                        name="submit_verification",
                        arguments={
                            "finding_id": "VULN-001",
                            "decision": "confirmed",
                            "notes": "已核对 settings.py 第 18-19 行，确认为 DEBUG=True。",
                         "assessment": review_assessment("confirmed", start=18),},
                    ),
                    ToolCall(
                        id="v3",
                        name="finish_verification",
                        arguments={"summary": "1 项候选核查通过。"},
                    ),
                ],
                usage={"prompt_tokens": 150, "completion_tokens": 45, "total_tokens": 195},
            ),
        ]
    )

    ws = RepoWorkspace(TARGET_REPO)
    trace_path = tmp_path / "trace.jsonl"
    result = run_audit(
        workspace=ws,
        llm=fake_llm,
        model_name="fake-model",
        base_url="http://localhost/v1",
        target_url="https://github.com/gwind/ylinux_old",
        target_commit="8a7316deec88287d020eca21c38dad921b623ffc",
        verify_pass=True,
        trace_path=trace_path,
    )

    assert result.metadata.audit_completed_cleanly is True
    assert result.metadata.auditor_steps == 4
    assert result.metadata.verifier_steps == 3
    assert result.metadata.grounding_gate_rejections == 1
    assert result.metadata.verifier_gate_rejections == 2
    assert result.metadata.total_tool_calls == 13
    assert result.metadata.token_usage["total_tokens"] == 1180
    assert result.verifier_files_read == ["settings.py"]
    assert len(result.findings) == 1

    f = result.findings[0]
    assert f.grounding is not None and f.grounding.passed is True
    assert f.verification_status == VerificationStatus.CONFIRMED

    # Verify trace.jsonl and generated outputs
    trace_lines = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(t["phase"] == "gate" for t in trace_lines)
    assert [t["phase"] for t in trace_lines if t["phase"] != "gate"] == [
        "auditor", "auditor", "auditor", "auditor", "verifier", "verifier", "verifier"
    ]

    findings_json = tmp_path / "findings.json"
    findings_json.write_text(json.dumps(result.model_dump(mode="json"), ensure_ascii=False, indent=2), encoding="utf-8")
    assert json.loads(findings_json.read_text(encoding="utf-8"))["findings"][0]["id"] == "VULN-001"

    report_md = render_markdown_report(result)
    report_path = tmp_path / "report.md"
    report_path.write_text(report_md, encoding="utf-8")
    assert "VULN-001" in report_md
    assert "DEBUG = True" in report_md


def test_context_compaction_preserves_recent_and_tool_pairing() -> None:
    big_tool = json.dumps({"ok": True, "result": {"query": "configuration", "matches": "x" * 2000}})
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "start"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "t1", "content": big_tool},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "t2", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "t2", "content": big_tool},
        {"role": "assistant", "content": "recent"},
    ]
    compacted, did = compact_messages_for_llm(messages, max_chars=1200, keep_recent_messages=2)
    assert did is True
    assert len(compacted) == len(messages)
    assert compacted[0]["content"] == "sys"
    assert compacted[1]["content"] == "start"
    assert compacted[-1]["content"] == "recent"
    # t1 is older than recent window -> folded while keeping tool_call_id
    assert compacted[3]["tool_call_id"] == "t1"
    parsed_t1 = json.loads(compacted[3]["content"])
    assert parsed_t1["compacted"] is True
    assert parsed_t1["query"] == "configuration"
    # t2 is within keep_recent_messages=2 -> preserved verbatim
    assert compacted[5]["content"] == big_tool


def test_context_compaction_keeps_source_evidence_for_later_findings() -> None:
    source = json.dumps({"ok": True, "result": {
        "file_path": "settings.py", "start_line": 1, "end_line": 100,
        "total_lines": 100, "content": "DEBUG = True\n" * 100,
    }})
    discovery = json.dumps({"ok": True, "result": {"routes_count": 100, "routes": "x" * 3000}})
    messages = [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "audit"},
        {"role": "assistant", "tool_calls": [{"id": "read", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "read", "content": source},
        {"role": "assistant", "tool_calls": [{"id": "map", "type": "function", "function": {"name": "extract_django_routes", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "map", "content": discovery},
        {"role": "assistant", "content": "recent"},
        {"role": "user", "content": "finish the inspected scope"},
    ]
    compacted, did = compact_messages_for_llm(messages, max_chars=1200, keep_recent_messages=2)
    assert did
    assert compacted[3] == messages[3]
    assert json.loads(compacted[5]["content"])["compacted"]
    assert compacted[5]["tool_call_id"] == "map"

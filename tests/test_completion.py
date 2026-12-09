"""Regression checks for truthful completion, evidence, and final report states."""

import json
from pathlib import Path

import pytest

from test_review_assessment import assessment as review_assessment

from sec_agent import cli
from sec_agent.agent import run_audit
from sec_agent.llm import LLMError, LLMResponse, ToolCall
from sec_agent.models import VerificationStatus
from sec_agent.report import render_markdown_report
from sec_agent.tools.repo import RepoWorkspace


class ScriptedClient:
    def __init__(self, turns):
        self.turns = iter(turns)

    def chat_completion(self, messages, tools):
        response = next(self.turns)
        if isinstance(response, Exception):
            raise response
        return response


def turn(name, **arguments):
    return LLMResponse(content=None, tool_calls=[ToolCall(id=name, name=name, arguments=arguments)])


def record(**updates):
    response = turn(
        "record_finding", title="Debug configuration", category="config_secrets",
        severity="medium", confidence="high", file_path="settings.py",
        start_line=1, end_line=1, code_evidence="DEBUG = True",
        taint_or_trigger_flow="Requires deployment using this configuration.",
        impact="Verbose error pages.", remediation="Disable DEBUG in production.",
    )
    response.tool_calls[0].arguments.update(updates)
    return response


def complete_investigation(source="DEBUG = True"):
    return turn(
        "update_investigation", item_id="config", focus="Debug configuration",
        status="completed", summary="Inspected the explicit DEBUG assignment; deployment remains unknown.",
        evidence=[dict(file_path="settings.py", start_line=1, end_line=1,
                       code_evidence=source, role="context", claim="DEBUG is explicitly enabled.")],
    )


def audit_turns():
    findings_and_progress = record()
    findings_and_progress.tool_calls.extend(complete_investigation().tool_calls)
    return [
        turn("read_file", path="settings.py", start_line=1, end_line=1),
        findings_and_progress,
        turn("finish_audit", executive_summary="Initial claim: one finding."),
    ]


def run_case(tmp_path, turns, *, verify=True, audit_steps=8, verify_steps=4, trace=False, extra_files=None):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")
    for name, content in (extra_files or {}).items():
        (root / name).write_text(content, encoding="utf-8")
    return run_audit(
        RepoWorkspace(root), ScriptedClient(turns), model_name="scripted-test",
        base_url="http://unused/v1", target_url="https://example.invalid/test",
        max_audit_steps=audit_steps, max_verify_steps=verify_steps, verify_pass=verify,
        trace_path=tmp_path / "trace.jsonl" if trace else None,
    )


def test_grounding_retry_exhaustion_stays_incomplete(tmp_path):
    finish = turn("finish_audit", executive_summary="Unsupported conclusion")
    result = run_case(tmp_path, [record(), finish, finish, finish], verify=False)
    assert not result.metadata.audit_completed_cleanly
    assert not result.metadata.auditor_completed
    assert result.metadata.termination_reason == "grounding_gate_retry_exhausted"
    assert result.metadata.grounding_gate_rejections == 3
    assert not result.findings[0].grounding.passed
    assert not result.confirmed_findings
    assert len(result.pending_findings) == 1
    report = render_markdown_report(result)
    assert "已确认发现统计（共 0 项" in report
    assert "流程未完成" in report


def test_verifier_retry_exhaustion_stays_incomplete(tmp_path):
    finish = turn("finish_verification", summary="Premature")
    result = run_case(tmp_path, audit_turns() + [finish, finish, finish])
    assert result.metadata.auditor_completed
    assert result.metadata.verifier_completed is False
    assert not result.metadata.audit_completed_cleanly
    assert result.metadata.termination_reason == "verifier_gate_retry_exhausted"
    assert result.findings[0].verification_status == VerificationStatus.UNVERIFIED
    assert len(result.pending_findings) == 1


@pytest.mark.parametrize("verifier_turns,reason", [
    ([turn("read_file", path="settings.py")], "verifier_max_steps_reached"),
    ([LLMResponse(content="done"), LLMResponse(content="done")], "verifier_stopped_without_finish_tool"),
    ([LLMError("provider unavailable")], "verifier_llm_error"),
])
def test_verifier_failure_is_not_success(tmp_path, verifier_turns, reason):
    result = run_case(tmp_path, audit_turns() + verifier_turns, verify_steps=len(verifier_turns))
    assert not result.metadata.audit_completed_cleanly
    assert result.metadata.termination_reason == reason
    assert not result.confirmed_findings


def test_auditor_api_failure_preserves_partial_findings_and_trace(tmp_path):
    result = run_case(tmp_path, audit_turns()[:2] + [LLMError("provider unavailable")], verify=False, trace=True)
    assert not result.metadata.audit_completed_cleanly
    assert result.metadata.termination_reason == "auditor_llm_error"
    assert len(result.pending_findings) == 1
    entries = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text(encoding="utf-8").splitlines()]
    assert entries[-1]["phase"] == "error"


def test_no_verify_does_not_promote_candidates(tmp_path):
    result = run_case(tmp_path, audit_turns(), verify=False)
    assert result.metadata.audit_completed_cleanly  # configured stages finished
    assert result.metadata.verifier_completed is None
    assert not result.confirmed_findings
    assert len(result.pending_findings) == 1
    assert "禁用了独立复核" in render_markdown_report(result)


def test_verifier_dismissal_updates_final_summary(tmp_path):
    turns = audit_turns() + [
        turn("read_file", path="settings.py"),
        turn("submit_verification", finding_id="VULN-001", decision="dismissed", notes="Deployment assumption unsupported.", assessment=review_assessment("dismissed")),
        turn("finish_verification", summary="Dismissed one candidate."),
    ]
    result = run_case(tmp_path, turns)
    assert result.metadata.audit_completed_cleanly
    assert result.metadata.verifier_completed is True
    assert len(result.dismissed_findings) == 1
    assert not result.pending_findings
    assert "最终确认 0 项发现，待确认 0 项，驳回 1 项" in result.executive_summary
    assert result.auditor_summary == "Initial claim: one finding."
    assert "Initial claim" not in render_markdown_report(result)


@pytest.mark.parametrize("decision", ["confirmed", "needs_validation"])
def test_reviewed_then_missing_finish_is_incomplete(tmp_path, decision):
    turns = audit_turns() + [
        turn("read_file", path="settings.py"),
        verification_turn(decision),
    ]
    result = run_case(tmp_path, turns, verify_steps=2)
    assert not result.metadata.audit_completed_cleanly
    assert result.metadata.termination_reason == "verifier_max_steps_reached"
    assert len(result.confirmed_findings) == int(decision == "confirmed")
    assert len(result.pending_findings) == int(decision == "needs_validation")


def test_trace_keeps_full_tool_output(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    source = "#" + "x" * 6000
    (root / "settings.py").write_text(source, encoding="utf-8")
    trace = tmp_path / "trace.jsonl"
    complete_and_finish = complete_investigation(source)
    complete_and_finish.tool_calls.extend(turn("finish_audit", executive_summary="No finding in inspected text.").tool_calls)
    result = run_audit(
        RepoWorkspace(root), ScriptedClient([
            turn("read_file", path="settings.py"),
            complete_and_finish,
        ]), model_name="scripted-test", base_url="unused", target_url="unused",
        verify_pass=False, trace_path=trace,
    )
    entry = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
    tool_result = entry["tool_results"][0]
    assert tool_result["truncated"] is True  # preview only
    assert len(tool_result["output_preview"]) == 4000
    assert source in json.loads(tool_result["output"])["result"]["content"]
    assert result.metadata.audit_completed_cleanly


def test_calls_after_finish_cannot_change_findings(tmp_path):
    closed_turn = complete_investigation()
    closed_turn.tool_calls.extend(turn("finish_audit", executive_summary="Finished").tool_calls)
    closed_turn.tool_calls.extend(record().tool_calls)
    result = run_case(tmp_path, [turn("read_file", path="settings.py"), closed_turn], verify=False)
    assert result.metadata.audit_completed_cleanly
    assert not result.findings


@pytest.mark.parametrize("outcome,expected_code", [("completed", 0), ("incomplete", 2), ("needs_validation", 0)])
def test_cli_writes_results_and_returns_completion_status(tmp_path, monkeypatch, outcome, expected_code):
    completed = outcome != "incomplete"
    if outcome == "needs_validation":
        result = run_case(tmp_path, audit_turns() + [
            turn("read_file", path="settings.py"), verification_turn("needs_validation"),
            turn("finish_verification", summary="Review done; deployment remains unknown."),
        ])
    else:
        result = run_case(
            tmp_path, audit_turns() if completed else audit_turns()[:1],
            verify=False, audit_steps=3 if completed else 1,
        )
    monkeypatch.setenv("LLM_API_KEY", "local-test-value")
    monkeypatch.setattr(cli, "_ensure_repo_ready", lambda *args, **kwargs: None)
    monkeypatch.setattr(cli, "run_audit", lambda **kwargs: result)

    class UnusedClient:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass

    monkeypatch.setattr(cli, "OpenAICompatClient", UnusedClient)
    output = tmp_path / "output"
    assert cli.main(["audit", "--target-dir", str(tmp_path / "repo"), "--output-dir", str(output)]) == expected_code
    saved = json.loads((output / "findings.json").read_text(encoding="utf-8"))
    assert saved["metadata"]["audit_completed_cleanly"] is completed
    assert (output / "report.md").is_file()
    if outcome == "needs_validation":
        assert saved["findings"][0]["verification_status"] == "needs_validation"
        assert saved["findings"][0]["validation_needed"] == ["Confirm the deployed DEBUG setting."]
        assert "已复核，待外部验证" in (output / "report.md").read_text(encoding="utf-8")


def batch(*responses):
    return LLMResponse(content=None, tool_calls=[call for response in responses for call in response.tool_calls])


def test_no_investigation_cannot_finish(tmp_path):
    finish = turn("finish_audit", executive_summary="No investigation occurred.")
    result = run_case(tmp_path, [finish, finish, finish], verify=False)
    assert not result.metadata.audit_completed_cleanly
    assert result.metadata.termination_reason == "investigation_gate_retry_exhausted"
    assert result.metadata.investigation_gate_rejections == 3
    assert result.files_read_count == 0
    assert not result.investigations


def test_all_not_covered_does_not_count_as_investigation(tmp_path):
    finish = turn("finish_audit", executive_summary="All skipped.")
    result = run_case(tmp_path, [
        turn("update_investigation", item_id="all", focus="Authentication", status="not_covered", summary="No time."),
        finish, finish, finish,
    ], verify=False)
    assert not result.metadata.audit_completed_cleanly
    assert result.investigations[0].status == "not_covered"


def test_completed_investigation_requires_evidence_and_reason(tmp_path):
    result = run_case(tmp_path, [
        turn("read_file", path="settings.py"),
        batch(
            turn("update_investigation", item_id="config", focus="Config", status="completed", summary="I read one file."),
            turn("update_investigation", item_id="other", focus="Other", status="not_covered"),
            turn("finish_audit", executive_summary="Unsupported scope."),
        ),
    ], verify=False, audit_steps=2, trace=True)
    assert not result.investigations
    assert not result.metadata.audit_completed_cleanly
    entries = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text(encoding="utf-8").splitlines()]
    results = [json.loads(r["output"]) for e in entries for r in e["tool_results"] if "output" in r]
    assert sum(r["ok"] is False for r in results) == 2


def test_same_turn_read_cannot_complete_investigation(tmp_path):
    result = run_case(tmp_path, [batch(
        turn("read_file", path="settings.py"), complete_investigation(),
        turn("finish_audit", executive_summary="Premature."),
    )], verify=False, audit_steps=1)
    assert result.files_read_count == 1
    assert not result.investigations
    assert not result.metadata.audit_completed_cleanly


def test_zero_findings_can_finish_bounded_scope_with_explicit_uncovered_work(tmp_path):
    result = run_case(tmp_path, [
        batch(
            turn("update_investigation", item_id="config", focus="Debug configuration", status="planned"),
            turn("update_investigation", item_id="auth", focus="Authentication", status="planned"),
            turn("read_file", path="settings.py"),
        ),
        batch(complete_investigation(), turn("finish_audit", executive_summary="An item is still planned.")),
        batch(
            turn("update_investigation", item_id="auth", focus="Authentication", status="not_covered", summary="Outside this bounded configuration review."),
            turn("get_audit_state"),
            turn("finish_audit", executive_summary="Bounded review done; no confirmed findings."),
        ),
    ], verify=False, trace=True)
    assert result.metadata.audit_completed_cleanly
    assert result.metadata.investigation_gate_rejections == 1
    assert [item.status for item in result.investigations] == ["completed", "not_covered"]
    assert not result.findings
    report = render_markdown_report(result)
    assert "Outside this bounded configuration review." in report
    assert "声明的调查进度与证据" in report
    entries = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text(encoding="utf-8").splitlines()]
    state = next(json.loads(r["output"])["result"] for e in entries for r in e["tool_results"] if r.get("name") == "get_audit_state")
    assert len(state["investigations"]) == 2


@pytest.mark.parametrize("repair", [False, True])
@pytest.mark.parametrize("decision", ["confirmed", "needs_validation"])
def test_verifier_cannot_submit_before_receiving_read_result(tmp_path, repair, decision):
    verdict = verification_turn(decision)
    finish = turn("finish_verification", summary="Done.")
    verifier = [batch(turn("read_file", path="settings.py"), verdict, finish)]
    if repair:
        verifier.append(batch(verdict, finish))
    result = run_case(tmp_path, audit_turns() + verifier, verify_steps=len(verifier))
    assert result.metadata.verifier_gate_rejections == 2
    assert result.metadata.audit_completed_cleanly is repair
    confirmed = repair and decision == "confirmed"
    assert len(result.confirmed_findings) == int(confirmed)
    assert len(result.pending_findings) == int(not confirmed)


def route_evidence():
    return dict(file_path="urls.py", start_line=1, end_line=1, code_evidence="route = 'settings'",
                role="entry", claim="The fixture route selects settings.")


def multi_location_audit():
    return [
        batch(turn("read_file", path="settings.py"), turn("read_file", path="urls.py")),
        batch(record(supporting_evidence=[route_evidence()], preconditions=["Requires deployment of this fixture."]),
              complete_investigation()),
        turn("finish_audit", executive_summary="Multi-location static review."),
    ]


@pytest.mark.parametrize("repair", [False, True])
def test_verifier_requires_all_supporting_locations_on_prior_turns(tmp_path, repair):
    verdict = turn("submit_verification", finding_id="VULN-001", decision="confirmed", notes="Reviewed primary and entry.", assessment=review_assessment("confirmed"))
    finish = turn("finish_verification", summary="Done.")
    verifier = [turn("read_file", path="settings.py"), verdict]
    if repair:
        verifier.extend([batch(turn("read_file", path="urls.py"), verdict), batch(verdict, finish)])
    result = run_case(
        tmp_path, multi_location_audit() + verifier, verify_steps=len(verifier),
        extra_files={"urls.py": "route = 'settings'\n"}, trace=True,
    )
    assert result.metadata.audit_completed_cleanly is repair
    assert len(result.confirmed_findings) == int(repair)
    if repair:
        assert result.metadata.verifier_gate_rejections == 2
        evidence = result.findings[0].supporting_evidence[0]
        assert evidence.grounding.passed
        assert evidence.role == "entry"
        saved = result.model_dump(mode="json")
        assert saved["findings"][0]["supporting_evidence"][0]["grounding"]["passed"]
        assert saved["investigations"][0]["evidence"][0]["grounding"]["passed"]
        report = render_markdown_report(result)
        assert "关联位置与关键断言" in report
        assert "The fixture route selects settings." in report
        assert "Requires deployment of this fixture." in report


def test_auditor_can_repair_supporting_evidence_without_losing_candidate(tmp_path):
    invalid = {**route_evidence(), "code_evidence": "invented route"}
    result = run_case(tmp_path, [
        turn("read_file", path="settings.py"),
        batch(record(supporting_evidence=[invalid]), complete_investigation(),
              turn("finish_audit", executive_summary="Evidence still fails.")),
        turn("read_file", path="urls.py"),
        batch(
            turn("update_or_dismiss_finding", finding_id="VULN-001", supporting_evidence=[route_evidence()]),
            turn("get_audit_state", finding_id="VULN-001"),
            turn("finish_audit", executive_summary="Repaired."),
        ),
    ], verify=False, extra_files={"urls.py": "route = 'settings'\n"})
    assert result.metadata.audit_completed_cleanly
    assert result.metadata.grounding_gate_rejections == 1
    assert len(result.findings) == 1
    assert result.findings[0].id == "VULN-001"
    assert result.findings[0].grounding.passed
    assert result.findings[0].supporting_evidence[0].grounding.passed


def test_truncated_read_does_not_credit_unseen_evidence(tmp_path):
    source = "#" + "x" * 35000
    result = run_case(tmp_path, [
        turn("read_file", path="settings.py"),
        batch(complete_investigation(source), turn("finish_audit", executive_summary="Source was truncated.")),
    ], verify=False, audit_steps=2, extra_files={"settings.py": source}, trace=True)
    assert result.files_read_count == 1
    assert not result.investigations
    assert not result.metadata.audit_completed_cleanly
    first = json.loads((tmp_path / "trace.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert json.loads(first["tool_results"][0]["output"])["truncated_output"]


def verification_turn(decision, notes=None):
    arguments = dict(finding_id="VULN-001", decision=decision, notes=notes or f"Reviewed decision: {decision}.", assessment=review_assessment(decision))
    if decision == "needs_validation":
        arguments["validation_needed"] = ["Confirm the deployed DEBUG setting."]
    return turn("submit_verification", **arguments)


@pytest.mark.parametrize("first,last", [
    ("dismissed", "confirmed"),
    ("dismissed", "downgraded"),
    ("dismissed", "needs_validation"),
    ("needs_validation", "confirmed"),
    ("confirmed", "needs_validation"),
    ("confirmed", "dismissed"),
    ("needs_validation", "dismissed"),
])
def test_latest_valid_verdict_controls_report_and_state(tmp_path, first, last):
    result = run_case(tmp_path, audit_turns() + [
        turn("read_file", path="settings.py"),
        verification_turn(first, notes="Earlier decision."),
        batch(verification_turn(last, notes="Latest decision."), turn("finish_verification", summary="Final decision recorded.")),
    ])
    finding = result.findings[0]
    assert result.metadata.audit_completed_cleanly
    assert result.metadata.verifier_completed is True
    assert finding.verification_status == VerificationStatus(last)
    assert finding.verification_notes == "Latest decision."
    assert finding.dismissed is (last == "dismissed")
    assert finding.dismiss_reason == ("[Verifier Dismissed] Latest decision." if last == "dismissed" else None)
    assert finding.validation_needed == (["Confirm the deployed DEBUG setting."] if last == "needs_validation" else [])
    assert len(result.confirmed_findings) == int(last in ("confirmed", "downgraded"))
    assert len(result.pending_findings) == int(last == "needs_validation")
    assert len(result.dismissed_findings) == int(last == "dismissed")
    report = render_markdown_report(result)
    assert "Earlier decision." not in report
    assert "Latest decision." in report
    if last != "needs_validation":
        assert "Confirm the deployed DEBUG setting." not in report


def test_reviewed_uncertainty_finishes_without_confirming_vulnerability(tmp_path):
    verdict = verification_turn("needs_validation", notes="Source reviewed; deployed configuration is unavailable.")
    verdict.tool_calls[0].arguments["validation_needed"] = ["  Confirm the deployed DEBUG setting.  "]
    result = run_case(tmp_path, audit_turns() + [
        turn("read_file", path="settings.py"), verdict,
        turn("finish_verification", summary="Review completed, external validation pending."),
    ])
    finding = result.findings[0]
    assert result.metadata.audit_completed_cleanly
    assert result.metadata.termination_reason == "completed"
    assert result.metadata.verifier_completed is True
    assert not result.confirmed_findings
    assert result.pending_findings == [finding]
    assert finding.validation_needed == ["Confirm the deployed DEBUG setting."]
    assert finding.verification_notes == "Source reviewed; deployed configuration is unavailable."
    saved = json.loads(result.model_dump_json())
    assert saved["findings"][0]["verification_status"] == "needs_validation"
    assert saved["findings"][0]["validation_needed"] == finding.validation_needed
    assert "1 项已完成复核，仍待外部验证" in result.executive_summary
    report = render_markdown_report(result)
    assert "已复核，待外部验证" in report
    assert "尚未通过源码核验或独立复核" not in report
    assert "流程未完成" not in report


@pytest.mark.parametrize("decision,notes,conditions", [
    ("needs_validation", "  ", ["Missing deployment details."]),
    ("needs_validation", "Source reviewed.", None),
    ("needs_validation", "Source reviewed.", []),
    ("needs_validation", "Source reviewed.", ["  "]),
    ("unverified", "No decision.", None),
])
def test_invalid_verdict_does_not_overwrite_previous_decision(tmp_path, decision, notes, conditions):
    invalid = turn("submit_verification", finding_id="VULN-001", decision=decision,
                   notes=notes, validation_needed=conditions, adjusted_severity="low", assessment=review_assessment(decision))
    result = run_case(tmp_path, audit_turns() + [
        turn("read_file", path="settings.py"), verification_turn("confirmed", notes="Valid earlier review."),
        batch(invalid, turn("finish_verification", summary="Retained last valid review.")),
    ], trace=True)
    finding = result.findings[0]
    assert result.metadata.audit_completed_cleanly
    assert finding.verification_status == VerificationStatus.CONFIRMED
    assert finding.verification_notes == "Valid earlier review."
    assert finding.severity.value == "medium"
    assert not finding.dismissed
    assert finding.dismiss_reason is None
    assert not finding.validation_needed
    entries = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text(encoding="utf-8").splitlines()]
    submissions = [json.loads(r["output"]) for e in entries for r in e["tool_results"] if r.get("name") == "submit_verification"]
    assert submissions[-1]["ok"] is False


def test_continue_review_preserves_initial_analysis_and_original_files(tmp_path, monkeypatch):
    initial = run_case(tmp_path, audit_turns() + [turn("read_file", path="settings.py")],
                       verify_steps=1, trace=True)
    source = tmp_path / "findings.json"
    source.write_text(initial.model_dump_json(indent=2), encoding="utf-8")
    original_json = source.read_bytes()
    original_trace = (tmp_path / "trace.jsonl").read_bytes()

    class ReviewClient(ScriptedClient):
        def __enter__(self): return self
        def __exit__(self, *args): pass

    client = ReviewClient([
        turn("read_file", path="settings.py"), verification_turn("needs_validation"),
        turn("finish_verification", summary="Continued review completed."),
    ])
    monkeypatch.setenv("LLM_API_KEY", "local-test-value")
    monkeypatch.setattr(cli, "OpenAICompatClient", lambda **kwargs: client)
    monkeypatch.setattr(cli, "_ensure_repo_ready", lambda *args, **kwargs: None)
    output = tmp_path / "continued"
    code = cli.main(["verify", "--input", str(source), "--target-dir", str(tmp_path / "repo"),
                     "--output-dir", str(output)])
    assert code == 0
    saved = json.loads((output / "findings.json").read_text(encoding="utf-8"))
    assert saved["metadata"]["auditor_steps"] == initial.metadata.auditor_steps
    assert saved["metadata"]["verifier_steps"] == initial.metadata.verifier_steps + 3
    assert saved["metadata"]["audit_completed_cleanly"]
    assert saved["findings"][0]["verification_status"] == "needs_validation"
    assert source.read_bytes() == original_json
    assert (tmp_path / "trace.jsonl").read_bytes() == original_trace
    assert (output / "trace.jsonl").read_bytes().startswith(original_trace)
    assert (output / "continuation.json").exists()
    assert "已复核，待外部验证" in (output / "report.md").read_text(encoding="utf-8")


def test_verifier_receives_the_original_impact_claim(tmp_path, monkeypatch):
    original = ScriptedClient.chat_completion
    first_review_messages = []

    def observe(self, messages, tools):
        if not first_review_messages and any(t["function"]["name"] == "submit_verification" for t in tools):
            first_review_messages.extend(messages)
        return original(self, messages, tools)

    monkeypatch.setattr(ScriptedClient, "chat_completion", observe)
    result = run_case(tmp_path, audit_turns() + [
        turn("read_file", path="settings.py"), verification_turn("confirmed"),
        turn("finish_verification", summary="Original claim reviewed."),
    ])
    assert result.metadata.audit_completed_cleanly
    expected = record().tool_calls[0].arguments["impact"]
    assert any('"impact":' in str(m.get("content")) and expected in str(m.get("content"))
               for m in first_review_messages if m["role"] == "user")


@pytest.mark.parametrize("decision", ["confirmed", "downgraded", "dismissed"])
def test_unknown_decision_is_saved_as_pending_with_assessment(tmp_path, decision):
    verdict = verification_turn(decision)
    item = verdict.tool_calls[0].arguments["assessment"]
    item["impact"] = {"status": "unknown", "reason": "Compare the intended policy and actual behavior.", "evidence": []}
    result = run_case(tmp_path, audit_turns() + [
        turn("read_file", path="settings.py"), verdict,
        turn("finish_verification", summary="Review completed with an unresolved premise."),
    ])
    finding = result.findings[0]
    assert result.metadata.audit_completed_cleanly
    assert finding.verification_status == VerificationStatus.NEEDS_VALIDATION
    assert not result.confirmed_findings
    assert finding.validation_needed == ["impact: Compare the intended policy and actual behavior."]
    saved = json.loads(result.model_dump_json())
    assert saved["findings"][0]["verification_assessment"]["impact"]["status"] == "unknown"
    report = render_markdown_report(result)
    assert "Compare the intended policy and actual behavior." in report
    assert "判定前提与反证检查" in report


def test_new_assessment_reference_cannot_be_used_in_same_turn(tmp_path):
    premature = verification_turn("confirmed", notes="Premature reference.")
    premature.tool_calls[0].arguments["assessment"]["impact"]["evidence"] = [
        {"file_path": "policy.py", "start_line": 1, "end_line": 1}
    ]
    result = run_case(tmp_path, audit_turns() + [
        turn("read_file", path="settings.py"),
        batch(turn("read_file", path="policy.py"), premature),
        batch(verification_turn("confirmed", notes="Previously observed references only."),
              turn("finish_verification", summary="Corrected the reference.")),
    ], extra_files={"policy.py": "POLICY = 'explicit'\n"})
    finding = result.findings[0]
    assert result.metadata.audit_completed_cleanly
    assert finding.verification_notes == "Previously observed references only."
    assert finding.verification_assessment.impact.evidence[0].file_path == "settings.py"


def test_cannot_continue_review_if_initial_analysis_is_incomplete(tmp_path):
    initial = run_case(tmp_path, [turn("read_file", path="settings.py")],
                       audit_steps=1, verify=False, trace=True)
    source = tmp_path / "findings.json"
    source.write_text(initial.model_dump_json(), encoding="utf-8")
    output = tmp_path / "continued"
    assert cli.main(["verify", "--input", str(source), "--output-dir", str(output)]) == 1
    assert not output.exists()

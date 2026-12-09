from __future__ import annotations

from pathlib import Path

from sec_agent.models import Confidence, Finding, Severity, SourceEvidence
from sec_agent.tools.repo import RepoWorkspace
from sec_agent.verifier import find_duplicate_finding, verify_finding_grounding


def _make_finding(
    fid: str = "VULN-001",
    file_path: str = "settings.py",
    start_line: int = 1,
    end_line: int = 2,
    evidence: str = "DEBUG = True\nTEMPLATE_DEBUG = DEBUG",
    category: str = "config_secrets",
) -> Finding:
    return Finding(
        id=fid,
        title="Debug enabled",
        category=category,
        cwe_id="CWE-489",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        symbol_or_route="DEBUG",
        code_evidence=evidence,
        taint_or_trigger_flow="DEBUG=True left in settings.",
        impact="Verbose error pages expose internals.",
        remediation="Set DEBUG = False in production.",
    )


def test_grounding_passes_when_read_and_matched(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "DEBUG = True\nTEMPLATE_DEBUG = DEBUG\n", encoding="utf-8"
    )
    ws = RepoWorkspace(tmp_path)
    ws.read_file("settings.py", 1, 2)

    check = verify_finding_grounding(ws, _make_finding())
    assert check.passed is True
    assert check.file_exists is True
    assert check.line_range_valid is True
    assert check.evidence_matches_disk is True
    assert check.file_was_read_in_session is True


def test_grounding_accepts_accidental_line_prefixes(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "DEBUG = True\nTEMPLATE_DEBUG = DEBUG\n", encoding="utf-8"
    )
    ws = RepoWorkspace(tmp_path)
    ws.read_file("settings.py", 1, 2)

    f = _make_finding(evidence="L0001: DEBUG = True\nL0002: TEMPLATE_DEBUG = DEBUG")
    check = verify_finding_grounding(ws, f)
    assert check.passed is True


def test_grounding_rejects_unread_file(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "DEBUG = True\nTEMPLATE_DEBUG = DEBUG\n", encoding="utf-8"
    )
    ws = RepoWorkspace(tmp_path)
    check = verify_finding_grounding(ws, _make_finding())
    assert check.passed is False
    assert check.file_was_read_in_session is False


def test_grounding_rejects_fabricated_snippet_and_oob_lines(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "DEBUG = True\nTEMPLATE_DEBUG = DEBUG\n", encoding="utf-8"
    )
    ws = RepoWorkspace(tmp_path)
    ws.read_file("settings.py", 1, 2)

    bad_snippet = _make_finding(evidence="SECRET_KEY = 'fake-hallucination'")
    c1 = verify_finding_grounding(ws, bad_snippet)
    assert c1.passed is False
    assert c1.evidence_matches_disk is False

    oob = _make_finding(start_line=1, end_line=99)
    c2 = verify_finding_grounding(ws, oob)
    assert c2.passed is False
    assert c2.line_range_valid is False


def test_grounding_rejects_missing_file(tmp_path: Path) -> None:
    ws = RepoWorkspace(tmp_path)
    missing = _make_finding(file_path="nonexistent.py")
    check = verify_finding_grounding(ws, missing)
    assert check.passed is False
    assert check.file_exists is False


def test_duplicate_detection() -> None:
    f1 = _make_finding(fid="VULN-001", start_line=10, end_line=12)
    f2 = _make_finding(fid="VULN-002", start_line=15, end_line=16)
    f3 = _make_finding(fid="VULN-003", start_line=40, end_line=42)
    assert find_duplicate_finding([f1], f2) is f1
    assert find_duplicate_finding([f1], f3) is None


def test_grounding_rejects_reordered_or_nonconsecutive_evidence(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text("DEBUG = True\nOTHER = 1\nTEMPLATE_DEBUG = DEBUG\n", encoding="utf-8")
    ws = RepoWorkspace(tmp_path)
    ws.read_file("settings.py", 1, 3)
    nonconsecutive = _make_finding(start_line=1, end_line=3)
    reordered = _make_finding(start_line=1, end_line=3, evidence="TEMPLATE_DEBUG = DEBUG\nDEBUG = True")
    assert not verify_finding_grounding(ws, nonconsecutive).passed
    assert not verify_finding_grounding(ws, reordered).passed


def test_grounding_rejects_evidence_outside_cited_lines(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text("DEBUG = True\nTEMPLATE_DEBUG = DEBUG\n", encoding="utf-8")
    ws = RepoWorkspace(tmp_path)
    ws.read_file("settings.py", 1, 2)
    finding = _make_finding(start_line=2, end_line=2, evidence="DEBUG = True")
    assert not verify_finding_grounding(ws, finding).passed


def test_every_supporting_location_is_grounded(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text("DEBUG = True\nTEMPLATE_DEBUG = DEBUG\n", encoding="utf-8")
    (tmp_path / "urls.py").write_text("route = 'settings'\n", encoding="utf-8")
    finding = _make_finding()
    finding.supporting_evidence = [SourceEvidence(
        file_path="urls.py", start_line=1, end_line=1, code_evidence="route = 'settings'",
        role="entry", claim="The route selects settings.",
    )]
    ws = RepoWorkspace(tmp_path)
    ws.read_file("settings.py", 1, 2)
    check = verify_finding_grounding(ws, finding)
    assert not check.passed
    assert any("supporting_evidence[1]" in reason for reason in check.reasons)
    ws.read_file("urls.py", 1, 1)
    assert verify_finding_grounding(ws, finding).passed
    assert finding.supporting_evidence[0].grounding.passed
    finding.supporting_evidence[0].code_evidence = "invented route"
    assert not verify_finding_grounding(ws, finding).passed
    finding.supporting_evidence[0].file_path = "missing.py"
    assert not verify_finding_grounding(ws, finding).file_exists

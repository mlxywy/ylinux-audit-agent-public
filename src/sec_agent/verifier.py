"""Deterministic disk-level grounding and duplicate detection for findings."""

from __future__ import annotations

import re

from sec_agent.models import Finding, GroundingCheck, SourceEvidence
from sec_agent.tools.repo import RepoWorkspace

_LINE_PREFIX_RE = re.compile(r"^\s*L?\d{1,5}:\s?")


def _normalize_snippet(text: str) -> str:
    """Strip accidental line-number prefixes and normalize whitespace for comparison."""
    cleaned_lines: list[str] = []
    for raw_line in text.replace("\r\n", "\n").splitlines():
        without_prefix = _LINE_PREFIX_RE.sub("", raw_line)
        collapsed = " ".join(without_prefix.strip().split())
        if collapsed:
            cleaned_lines.append(collapsed)
    return "\n".join(cleaned_lines)


def verify_source_evidence(
    workspace: RepoWorkspace,
    finding: Finding | SourceEvidence,
) -> GroundingCheck:
    """Verify a finding against actual disk files and session read provenance."""
    reasons: list[str] = []
    file_exists = False
    line_range_valid = False
    evidence_matches_disk = False
    file_was_read = False
    disk_excerpt = ""

    try:
        lines, _, norm_rel = workspace.read_lines(finding.file_path)
        file_exists = True
    except (ValueError, FileNotFoundError, OSError) as exc:
        reasons.append(f"File verification failed for '{finding.file_path}': {exc}")
        return GroundingCheck(
            passed=False,
            file_exists=False,
            line_range_valid=False,
            evidence_matches_disk=False,
            file_was_read_in_session=False,
            reasons=reasons,
            disk_excerpt="",
        )

    total = len(lines)
    if finding.start_line < 1 or finding.end_line < finding.start_line or finding.end_line > total:
        reasons.append(
            f"Line range {finding.start_line}-{finding.end_line} is out of bounds (1-{total})."
        )
    else:
        line_range_valid = True

    file_was_read = workspace.was_range_read(
        norm_rel,
        max(1, finding.start_line),
        min(total, finding.end_line) if total > 0 else 1,
    )
    if not file_was_read:
        reasons.append(
            f"Target lines {finding.start_line}-{finding.end_line} in '{norm_rel}' were not inspected via read_file."
        )

    if line_range_valid:
        cited_lines = lines[finding.start_line - 1 : finding.end_line]
        disk_excerpt = "\n".join(
            f"L{idx:04d}: {lines[idx - 1]}"
            for idx in range(finding.start_line, finding.end_line + 1)
        )

        norm_evidence = _normalize_snippet(finding.code_evidence)
        source_lines = _normalize_snippet("\n".join(cited_lines)).splitlines()

        if not norm_evidence:
            reasons.append("code_evidence is empty.")
        else:
            ev_lines = norm_evidence.splitlines()
            # Require consecutive source lines in the cited range, in source order.
            evidence_matches_disk = any(
                source_lines[i : i + len(ev_lines)] == ev_lines
                for i in range(len(source_lines) - len(ev_lines) + 1)
            )
            if not evidence_matches_disk:
                reasons.append(
                    "code_evidence does not match actual source lines at the cited line range."
                )

    passed = file_exists and line_range_valid and evidence_matches_disk and file_was_read
    return GroundingCheck(
        passed=passed,
        file_exists=file_exists,
        line_range_valid=line_range_valid,
        evidence_matches_disk=evidence_matches_disk,
        file_was_read_in_session=file_was_read,
        reasons=reasons,
        disk_excerpt=disk_excerpt,
    )


def verify_finding_grounding(workspace: RepoWorkspace, finding: Finding) -> GroundingCheck:
    """Ground the primary location and every supporting claim, not just the sink."""
    primary = verify_source_evidence(workspace, finding)
    checks = [primary]
    reasons = list(primary.reasons)
    for index, evidence in enumerate(finding.supporting_evidence, start=1):
        evidence.grounding = verify_source_evidence(workspace, evidence)
        checks.append(evidence.grounding)
        reasons.extend(
            f"supporting_evidence[{index}] {evidence.file_path}: {reason}"
            for reason in evidence.grounding.reasons
        )
    return GroundingCheck(
        passed=all(c.passed for c in checks),
        file_exists=all(c.file_exists for c in checks),
        line_range_valid=all(c.line_range_valid for c in checks),
        evidence_matches_disk=all(c.evidence_matches_disk for c in checks),
        file_was_read_in_session=all(c.file_was_read_in_session for c in checks),
        reasons=reasons,
        disk_excerpt=primary.disk_excerpt,
    )


def assess_verification_decision(
    workspace: RepoWorkspace,
    assessment: dict,
    decision: str,
    validation_needed: list[str] | None = None,
) -> tuple:
    """Check cited provenance and keep decisions consistent with explicit uncertainty.

    This cannot decide whether the model's semantic judgments are true. It does
    prevent a missing premise, unread reference, or stated unknown from silently
    becoming a confirmed finding.
    """
    from sec_agent.models import VerificationAssessment, VerificationStatus

    review = VerificationAssessment.model_validate(assessment)
    status = VerificationStatus(decision)
    if not review.counterevidence.strip():
        raise ValueError("assessment.counterevidence must describe the defenses or alternative explanation checked.")
    unknown: list[str] = []
    refuted = False
    for name in ("security_boundary", "preconditions", "impact"):
        check = getattr(review, name)
        check.reason = check.reason.strip()
        if not check.reason:
            raise ValueError(f"assessment.{name} requires a reason.")
        if check.status != "unknown" and not check.evidence:
            raise ValueError(f"assessment.{name} supported/refuted requires source references.")
        for ref in check.evidence:
            lines, _, rel = workspace.read_lines(ref.file_path)
            if not (1 <= ref.start_line <= ref.end_line <= len(lines)):
                raise ValueError(f"assessment.{name} source range is invalid.")
            if not workspace.was_range_read(rel, ref.start_line, ref.end_line):
                raise ValueError(f"assessment.{name} source reference was not observed on a previous turn.")
        if check.status == "unknown":
            unknown.append(f"{name}: {check.reason}")
        refuted = refuted or check.status == "refuted"
    if validation_needed is not None and (
        not isinstance(validation_needed, list)
        or any(not isinstance(x, str) or not x.strip() for x in validation_needed)
    ):
        raise ValueError("validation_needed must contain non-empty conditions.")
    conditions = [x.strip() for x in (validation_needed or [])]
    if status in (VerificationStatus.CONFIRMED, VerificationStatus.DOWNGRADED, VerificationStatus.DISMISSED) and (unknown or conditions):
        status = VerificationStatus.NEEDS_VALIDATION
    if status in (VerificationStatus.CONFIRMED, VerificationStatus.DOWNGRADED):
        if refuted:
            raise ValueError("A refuted premise contradicts confirmation; revise the claim or dismiss it.")
    if status == VerificationStatus.DISMISSED and not refuted:
        raise ValueError("Dismissal requires a refuted premise; missing proof alone is needs_validation.")
    if status == VerificationStatus.NEEDS_VALIDATION:
        conditions = list(dict.fromkeys(conditions + unknown))
        if not conditions:
            raise ValueError("needs_validation requires unresolved validation conditions.")
    else:
        conditions = []
    return review, status, conditions


def find_duplicate_finding(
    existing: list[Finding],
    candidate: Finding,
    tolerance_lines: int = 5,
) -> Finding | None:
    """Return an active existing finding if candidate overlaps the same file, category, and lines."""
    cand_path = candidate.file_path.replace("\\", "/").lstrip("./")
    cand_cat = candidate.category.strip().lower()
    for item in existing:
        if item.dismissed:
            continue
        item_path = item.file_path.replace("\\", "/").lstrip("./")
        if item_path != cand_path:
            continue
        if item.category.strip().lower() != cand_cat:
            continue
        if (
            candidate.start_line <= item.end_line + tolerance_lines
            and candidate.end_line >= item.start_line - tolerance_lines
        ):
            return item
    return None

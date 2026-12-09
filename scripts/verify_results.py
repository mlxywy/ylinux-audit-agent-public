"""Check published result states and source quotes; never contact a model.

This does not reconstruct API calls or prove what the model read during a run.
The public results deliberately omit raw logs and execution metadata.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

from sec_agent.models import Finding
from sec_agent.tools.repo import RepoWorkspace
from sec_agent.verifier import _normalize_snippet


def validate(target_dir: Path, results_dir: Path) -> dict:
    workspace = RepoWorkspace(target_dir)
    analysis = json.loads((results_dir / "analysis-results.json").read_text(encoding="utf-8"))
    review = json.loads((results_dir / "source-review.json").read_text(encoding="utf-8"))
    quote_count = 0
    reference_count = 0

    def require(condition: bool, message: str) -> None:
        if not condition:
            raise ValueError(message)

    def check_location(path: str, start: int, end: int) -> list[str]:
        nonlocal reference_count
        lines, _, _ = workspace.read_lines(path)
        require(1 <= start <= end <= len(lines), "Invalid source reference range")
        reference_count += 1
        return lines[start - 1 : end]

    def check_quote(path: str, start: int, end: int, quote: str) -> None:
        nonlocal quote_count
        source = _normalize_snippet("\n".join(check_location(path, start, end))).splitlines()
        quoted = _normalize_snippet(quote).splitlines()
        require(bool(quoted), "Empty source quote")
        require(any(source[i : i + len(quoted)] == quoted
                    for i in range(len(source) - len(quoted) + 1)),
                "Source quote does not match the cited range")
        quote_count += 1

    require(analysis["analysis_completed"] and analysis["review_completed"],
            "Published analysis or review is incomplete")
    findings = [Finding.model_validate(item) for item in analysis["findings"]]
    require(len({item.id for item in findings}) == len(findings), "Duplicate finding identifiers")
    statuses = Counter()
    for finding in findings:
        for evidence in [finding, *finding.supporting_evidence]:
            check_quote(evidence.file_path, evidence.start_line, evidence.end_line,
                        evidence.code_evidence)
        assessment = finding.verification_assessment
        require(assessment is not None, "Missing review assessment")
        checks = [assessment.security_boundary, assessment.preconditions, assessment.impact]
        for check in checks:
            if check.status in ("supported", "refuted"):
                require(bool(check.evidence), "Decisive review check has no source reference")
            for reference in check.evidence:
                check_location(reference.file_path, reference.start_line, reference.end_line)
        status = finding.verification_status.value
        statuses[status] += 1
        if status in ("confirmed", "downgraded"):
            require(all(check.status == "supported" for check in checks),
                    "Confirmed finding has unresolved or refuted checks")
            require(not finding.validation_needed and not finding.dismissed,
                    "Confirmed finding has conflicting pending or dismissed state")
        elif status == "needs_validation":
            require(bool(finding.validation_needed) and not finding.dismissed,
                    "Pending finding lacks validation requirements or is dismissed")
        elif status == "dismissed":
            require(finding.dismissed and not finding.validation_needed
                    and not any(check.status == "unknown" for check in checks)
                    and any(check.status == "refuted" for check in checks),
                    "Dismissed finding has inconsistent assessment")
        else:
            raise ValueError("Published finding has not been reviewed")
    require(dict(statuses) == analysis["summary"], "Analysis summary does not match findings")

    items = review["items"]
    require({item["id"] for item in items} == {item.id for item in findings}
            and len(items) == len(findings), "Source review finding identifiers do not match")
    for item in items:
        for path, line in item["refs"]:
            check_location(path, line, line)
        for evidence in item["evidence_checks"]:
            check_quote(evidence["file_path"], evidence["start_line"],
                        evidence["end_line"], evidence["quote"])
    require(dict(Counter(item["group"] for item in items)) == review["counts"],
            "Source review summary does not match items")
    return {"passed": True, "findings": len(findings), "source_quotes": quote_count,
            "source_references": reference_count, "model_calls": 0}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--results-dir", type=Path, default=Path("outputs"))
    args = parser.parse_args()
    try:
        result = validate(args.target_dir, args.results_dir)
    except (OSError, ValueError, KeyError, TypeError):
        # Avoid echoing source snippets or a local filesystem location on failure.
        print(json.dumps({"passed": False, "model_calls": 0}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

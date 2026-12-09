from copy import deepcopy

import pytest

from sec_agent.tools.repo import RepoWorkspace
from sec_agent.verifier import assess_verification_decision


def assessment(decision="confirmed", *, start=1):
    return {
        name: {"status": "refuted" if decision == "dismissed" and name == "impact" else "supported",
               "reason": f"Synthetic review of {name}.",
               "evidence": [{"file_path": "settings.py", "start_line": start, "end_line": start}]}
        for name in ("security_boundary", "preconditions", "impact")
    } | {"counterevidence": "Checked the synthetic source and its explicit operating assumptions."}


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "settings.py").write_text("SETTING = True\nOTHER = False\n", encoding="utf-8")
    repo = RepoWorkspace(tmp_path)
    repo.record_read("settings.py", 1, 1)
    return repo


def test_complete_static_assessment_can_confirm(workspace):
    review, decision, conditions = assess_verification_decision(workspace, assessment(), "confirmed")
    assert decision.value == "confirmed"
    assert conditions == []
    assert review.impact.evidence[0].start_line == 1


@pytest.mark.parametrize("check", ["security_boundary", "preconditions", "impact"])
@pytest.mark.parametrize("decision", ["confirmed", "downgraded", "dismissed"])
def test_unknown_premise_cannot_be_promoted(workspace, check, decision):
    item = assessment()
    item[check] = {"status": "unknown", "reason": "Need an isolated behavioral comparison.", "evidence": []}
    _, actual, conditions = assess_verification_decision(workspace, item, decision)
    assert actual.value == "needs_validation"
    assert conditions == [f"{check}: Need an isolated behavioral comparison."]


def test_explicit_unresolved_condition_cannot_be_cleared_by_confirmation(workspace):
    _, status, conditions = assess_verification_decision(workspace, assessment(), "confirmed", ["Check the actual policy."])
    assert status.value == "needs_validation"
    assert conditions == ["Check the actual policy."]


def test_refutation_is_not_confirmation(workspace):
    with pytest.raises(ValueError, match="refuted premise"):
        assess_verification_decision(workspace, assessment("dismissed"), "confirmed")


def test_missing_proof_is_not_a_refutation(workspace):
    item = assessment()
    item["impact"]["status"] = "unknown"
    _, status, conditions = assess_verification_decision(workspace, item, "dismissed")
    assert status.value == "needs_validation"
    assert conditions


def test_dismissal_cannot_clear_an_explicit_unresolved_condition(workspace):
    _, status, conditions = assess_verification_decision(
        workspace, assessment("dismissed"), "dismissed", ["Check the declared operating conditions."]
    )
    assert status.value == "needs_validation"
    assert conditions == ["Check the declared operating conditions."]


@pytest.mark.parametrize("start", [2, 3])
def test_review_reference_must_be_valid_and_previously_observed(workspace, start):
    with pytest.raises(ValueError, match="source range|not observed"):
        assess_verification_decision(workspace, assessment(start=start), "confirmed")


@pytest.mark.parametrize("part", ["reason", "evidence", "counterevidence"])
def test_empty_review_support_is_rejected(workspace, part):
    item = deepcopy(assessment())
    if part == "counterevidence":
        item[part] = " "
    else:
        item["impact"][part] = " " if part == "reason" else []
    with pytest.raises(ValueError):
        assess_verification_decision(workspace, item, "confirmed")

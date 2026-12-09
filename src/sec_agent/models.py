"""Pydantic schemas for findings, grounding checks, trace entries, and reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VerificationStatus(str, Enum):
    UNVERIFIED = "unverified"
    CONFIRMED = "confirmed"
    DOWNGRADED = "downgraded"
    NEEDS_VALIDATION = "needs_validation"
    DISMISSED = "dismissed"


class GroundingCheck(BaseModel):
    """Result of deterministic disk-level evidence verification."""

    passed: bool
    file_exists: bool
    line_range_valid: bool
    evidence_matches_disk: bool
    file_was_read_in_session: bool
    reasons: list[str] = Field(default_factory=list)
    disk_excerpt: str = ""


class SourceEvidence(BaseModel):
    """A source location supporting one explicit claim."""

    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    code_evidence: str = Field(min_length=1)
    role: Literal["entry", "input", "check", "sink", "context"]
    claim: str = Field(min_length=1)
    grounding: Optional[GroundingCheck] = None


class InvestigationItem(BaseModel):
    """Small, model-defined scope ledger; no fixed investigation sequence."""

    id: str
    focus: str = Field(min_length=1)
    status: Literal["planned", "completed", "not_covered"]
    summary: str = ""
    evidence: list[SourceEvidence] = Field(default_factory=list)


class ReviewReference(BaseModel):
    """A review claim's source location; must already have reached the reviewer."""

    file_path: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)


class ReviewCheck(BaseModel):
    status: Literal["supported", "refuted", "unknown"]
    reason: str = Field(min_length=1)
    evidence: list[ReviewReference] = Field(default_factory=list)


class VerificationAssessment(BaseModel):
    """Explicit premises for the original claim, rather than a second vote."""

    security_boundary: ReviewCheck
    preconditions: ReviewCheck
    impact: ReviewCheck
    counterevidence: str = Field(min_length=1)


class Finding(BaseModel):
    """Single security vulnerability or weakness reported by the agent."""

    id: str
    title: str
    category: str
    cwe_id: Optional[str] = None
    severity: Severity
    confidence: Confidence
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    symbol_or_route: Optional[str] = None
    code_evidence: str
    supporting_evidence: list[SourceEvidence] = Field(default_factory=list)
    preconditions: list[str] = Field(default_factory=list)
    taint_or_trigger_flow: str
    impact: str
    remediation: str
    grounding: Optional[GroundingCheck] = None
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    verification_notes: Optional[str] = None
    verification_assessment: Optional[VerificationAssessment] = None
    validation_needed: list[str] = Field(default_factory=list)
    dismissed: bool = False
    dismiss_reason: Optional[str] = None

    @property
    def is_confirmed(self) -> bool:
        """Confirmation requires both source grounding and a review decision."""
        return (
            not self.dismissed
            and bool(self.grounding and self.grounding.passed)
            and all(e.grounding and e.grounding.passed for e in self.supporting_evidence)
            and self.verification_status
            in (VerificationStatus.CONFIRMED, VerificationStatus.DOWNGRADED)
        )


class TraceEntry(BaseModel):
    """Structured record of one step in the agent tool-calling loop."""

    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    phase: str  # "auditor" | "verifier" | "gate"
    step: int
    assistant_content: Optional[str] = None
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    tool_results: list[dict[str, Any]] = Field(default_factory=list)
    usage: dict[str, int] = Field(default_factory=dict)


class RunMetadata(BaseModel):
    """Execution metadata recorded alongside findings and report."""

    target_url: str
    target_path: str
    target_commit: Optional[str] = None
    model: str
    base_url: str
    started_at_utc: str
    finished_at_utc: str
    duration_sec: float
    auditor_steps: int
    verifier_steps: int
    verify_pass_enabled: bool
    total_tool_calls: int
    grounding_gate_rejections: int = 0
    investigation_gate_rejections: int = 0
    verifier_gate_rejections: int = 0
    context_compactions: int = 0
    token_usage: dict[str, int] = Field(default_factory=dict)
    auditor_completed: bool = False
    verifier_completed: Optional[bool] = None  # None: disabled or no grounded candidates
    audit_completed_cleanly: bool = False
    termination_reason: str = "completed"


class AuditResult(BaseModel):
    """Complete output of an audit run."""

    metadata: RunMetadata
    executive_summary: str = ""
    auditor_summary: str = ""
    verifier_summary: str = ""
    scope_notes: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    investigations: list[InvestigationItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    auditable_files_count: int = 0
    files_read_count: int = 0
    files_read: list[str] = Field(default_factory=list)
    verifier_files_read_count: int = 0
    verifier_files_read: list[str] = Field(default_factory=list)

    @property
    def confirmed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.is_confirmed]

    @property
    def pending_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.dismissed and not f.is_confirmed]

    @property
    def dismissed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.dismissed]

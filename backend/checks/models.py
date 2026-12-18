"""Structured deterministic assessment, evidence, and summary models."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from scanners.models import ScanStatus


class FindingStatus(str, Enum):
    """Strict 5-status vocabulary for deterministic checks and statutory rules."""

    PASS = "PASS"
    FAIL = "FAIL"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    NOT_ASSESSED = "NOT_ASSESSED"
    SCAN_ERROR = "SCAN_ERROR"


EvidenceType = Literal[
    "policy_link",
    "notice_excerpt",
    "consent_ui",
    "cookie_metadata",
    "network_request",
    "tracker_match",
    "http_header",
    "transport_status",
    "form_field",
    "scan_error",
]

ScenarioSource = Literal[
    "initial_visit",
    "accept_consent",
    "reject_consent",
    "privacy_policy",
    "system",
]

AssessmentScope = Literal[
    "automated_observable",
    "partial_automated_needs_review",
    "organizational_not_assessable",
]


class EvidenceItem(BaseModel):
    """Traceable, sanitized evidence supporting a deterministic check or finding."""

    evidence_id: str
    evidence_type: EvidenceType
    source_url: Optional[str] = None
    scenario: ScenarioSource
    observed_value: Any = None
    snippet: Optional[str] = None
    timestamp: str
    relevance: str
    limitations: list[str] = Field(default_factory=list)


class CheckResult(BaseModel):
    """Outcome of a single deterministic check within a statutory rule."""

    check_id: str
    check_type: str
    status: FindingStatus
    summary: str
    evidence_ids: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    recommendation: Optional[str] = None


class RuleFinding(BaseModel):
    """Deterministic assessment finding mapped to an Act 843 statutory section."""

    id: str
    section: str
    statutory_heading: str
    title: str
    description: str
    assessment_scope: AssessmentScope
    status: FindingStatus
    explanation: str
    checks: list[CheckResult] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    recommendation: Optional[str] = None
    # Optional boolean projection retained for API compatibility:
    # True for PASS, False for FAIL, None for NEEDS_REVIEW / NOT_ASSESSED / SCAN_ERROR.
    passed: Optional[bool] = None
    # Legacy per-check detail projection retained for API compatibility.
    details: list[dict[str, Any]] = Field(default_factory=list)


class AssessmentSummary(BaseModel):
    """Transparent summary of deterministic findings without a compliance percentage."""

    total_rules: int
    counts: dict[FindingStatus, int]
    scan_status: ScanStatus
    assessable_rules_evaluated: int
    incomplete_reason: Optional[str] = None
    disclaimer: str = (
        "Automated observable privacy and security indicators only. "
        "Does not constitute legal advice or certify compliance with Ghana's Data Protection Act, 2012 (Act 843)."
    )


class AIStatus(str, Enum):
    """Status of the optional grounded AI explanation layer."""

    GENERATED = "generated"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class AIRuleExplanation(BaseModel):
    """Plain-language AI explanation and remediation grounded in one deterministic rule."""

    rule_id: str
    plain_language_explanation: str
    remediation_steps: list[str] = Field(default_factory=list)
    evidence_grounded_note: str = ""


class AIExplanationResult(BaseModel):
    """Output of the post-assessment AI explanation layer (never alters rule statuses)."""

    status: AIStatus
    provider: str = "gemini"
    model: str = ""
    executive_summary: str = ""
    priority_actions: list[str] = Field(default_factory=list)
    rule_explanations: list[AIRuleExplanation] = Field(default_factory=list)
    limitations_note: str = ""
    error: Optional[str] = None


class AuditReport(BaseModel):
    """Top-level deterministic audit report with optional grounded AI explanations."""

    site: str
    normalized_url: str = ""
    summary: AssessmentSummary
    findings: list[RuleFinding] = Field(default_factory=list)
    rules: list[dict[str, Any]] = Field(default_factory=list)
    scenarios: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    ai_explanation: Optional[AIExplanationResult] = None

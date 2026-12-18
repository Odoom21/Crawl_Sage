"""Structured Pydantic models for CrawlSage Playwright browser scan evidence."""

from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ScenarioStatus(str, Enum):
    COMPLETED = "completed"
    NAVIGATION_FAILED = "navigation_failed"
    TIMEOUT = "timeout"
    BLOCKED_SSRF = "blocked_ssrf"
    ERROR = "error"


class ConsentActionStatus(str, Enum):
    CLICKED = "clicked"
    NOT_FOUND = "not_found"
    AMBIGUOUS_SKIPPED = "ambiguous_skipped"
    CLICK_FAILED = "click_failed"
    NOT_ATTEMPTED = "not_attempted"


class PolicyDiscoveryStatus(str, Enum):
    FOUND_AND_EXTRACTED = "found_and_extracted"
    FOUND_BUT_FAILED = "found_but_failed"
    NOT_FOUND = "not_found"
    BLOCKED_SSRF = "blocked_ssrf"
    SKIPPED = "skipped"


class CookieObservation(BaseModel):
    """Observed cookie metadata with sensitive cookie values intentionally excluded."""

    name: str
    domain: str = ""
    path: str = "/"
    secure: bool = False
    http_only: bool = False
    same_site: Optional[str] = None
    expires: Optional[float] = None
    is_session: bool = True


class NetworkRequestObservation(BaseModel):
    """Single observed browser network request."""

    url: str
    method: str = "GET"
    resource_type: str = "other"
    status: Optional[int] = None
    failure_text: Optional[str] = None
    is_third_party: bool = False
    blocked_by_ssrf: bool = False
    redirected_from: Optional[str] = None
    content_length: Optional[int] = None


class TrackerObservation(BaseModel):
    """Post-collection filter-list classification for an observed request."""

    url: str
    is_third_party: bool = False
    matched_list: str
    matched_rule: Optional[str] = None
    reason: str
    was_blocked: bool = False


class ConsentControlCandidate(BaseModel):
    """A candidate interactive consent button/link discovered on the page."""

    text: str
    tag: str
    role: Optional[str] = None
    in_iframe: bool = False
    classification: Literal["accept", "reject", "manage", "other"]


class ConsentActionResult(BaseModel):
    """Outcome of inspecting or interacting with a consent interface in one scenario."""

    target_action: Literal["none", "accept", "reject"]
    banner_detected: bool = False
    status: ConsentActionStatus = ConsentActionStatus.NOT_ATTEMPTED
    selected_text: Optional[str] = None
    controls_observed: list[ConsentControlCandidate] = Field(default_factory=list)
    banner_text_snippet: Optional[str] = None
    detail: str = ""


class ScenarioComparison(BaseModel):
    """Comparison of cookies and requests before vs. after consent interaction."""

    baseline_label: str = "before_action"
    cookies_before_count: int = 0
    cookies_after_count: int = 0
    new_cookie_names: list[str] = Field(default_factory=list)
    requests_before_count: int = 0
    requests_after_count: int = 0
    new_request_urls: list[str] = Field(default_factory=list)
    new_tracker_urls: list[str] = Field(default_factory=list)


class ScenarioResult(BaseModel):
    """Isolated browser context scan outcome for one consent scenario."""

    name: str
    status: ScenarioStatus
    isolated_context: bool = True
    final_url: Optional[str] = None
    http_status: Optional[int] = None
    is_https: bool = False
    response_headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[CookieObservation] = Field(default_factory=list)
    requests: list[NetworkRequestObservation] = Field(default_factory=list)
    requests_truncated: bool = False
    total_requests_observed: int = 0
    trackers: list[TrackerObservation] = Field(default_factory=list)
    tracker_note: str = (
        "Tracker detection uses static filter lists after collection; "
        "no matches does not prove absence of tracking."
    )
    consent_action: ConsentActionResult
    comparison: Optional[ScenarioComparison] = None
    error: Optional[str] = None


class PolicyLinkCandidate(BaseModel):
    """Discovered link likely pointing to a privacy or cookie policy."""

    url: str
    text: str = ""
    matched_via: str


class PolicyDiscoveryResult(BaseModel):
    """Privacy policy discovery and isolated-context extraction result."""

    status: PolicyDiscoveryStatus = PolicyDiscoveryStatus.NOT_FOUND
    discovered_links: list[PolicyLinkCandidate] = Field(default_factory=list)
    selected_url: Optional[str] = None
    final_url: Optional[str] = None
    http_status: Optional[int] = None
    html: str = ""
    visible_text: str = ""
    html_truncated: bool = False
    text_truncated: bool = False
    error: Optional[str] = None


class DomEvidence(BaseModel):
    """Captured HTML and visible text of the audited landing page."""

    final_url: Optional[str] = None
    html: str = ""
    visible_text: str = ""
    html_truncated: bool = False
    text_truncated: bool = False


class CrawlResult(BaseModel):
    """Top-level structured evidence object returned by the Playwright crawler."""

    input_target: str
    normalized_url: str
    started_at: str
    completed_at: str
    status: ScanStatus
    scenarios: dict[str, ScenarioResult] = Field(default_factory=dict)
    dom: DomEvidence = Field(default_factory=DomEvidence)
    privacy_policy: PolicyDiscoveryResult = Field(default_factory=PolicyDiscoveryResult)
    filter_lists: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)

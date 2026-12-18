"""Deterministic multi-scenario consent and objection check (Section 20)."""

from __future__ import annotations

from checks.models import CheckResult, EvidenceItem, FindingStatus
from scanners.models import ConsentActionStatus, CrawlResult, ScenarioStatus


def evaluate_consent_scenarios(
    crawl: CrawlResult,
    *,
    check_id: str = "sec20_consent_scenarios",
    recommendation: str | None = None,
) -> CheckResult:
    """Assess observable consent UI and pre/post-interaction tracking behaviour."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    accept = crawl.scenarios.get("accept_consent")
    reject = crawl.scenarios.get("reject_consent")
    easy_status = crawl.filter_lists.get("easyprivacy", {})

    if initial is None or initial.status != ScenarioStatus.COMPLETED or not easy_status.get("loaded", False):
        reason = (
            "EasyPrivacy filter list unavailable."
            if not easy_status.get("loaded", False)
            else (initial.error if initial and initial.error else "Initial visit did not complete.")
        )
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": reason},
            timestamp=ts,
            relevance="Consent scenario evaluation requires a completed initial visit and loaded filter list.",
            limitations=["Technical crawl errors cannot be interpreted as Section 20 violations."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="consent_scenarios",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Consent analysis could not complete: {reason}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    banner_detected = initial.consent_action.banner_detected
    before_trackers = [t.url for t in initial.trackers]
    accept_status = accept.consent_action.status if accept else ConsentActionStatus.NOT_ATTEMPTED
    reject_status = reject.consent_action.status if reject else ConsentActionStatus.NOT_ATTEMPTED

    new_trackers_after_accept = (
        list(accept.comparison.new_tracker_urls)
        if accept and accept.comparison
        else []
    )
    new_trackers_after_reject = (
        list(reject.comparison.new_tracker_urls)
        if reject and reject.comparison
        else []
    )

    evidence_payload = {
        "banner_detected": banner_detected,
        "initial_tracker_count": len(before_trackers),
        "initial_cookie_names": [c.name for c in initial.cookies],
        "accept_action_status": accept_status.value,
        "accept_selected_text": accept.consent_action.selected_text if accept else None,
        "new_trackers_after_accept": new_trackers_after_accept,
        "new_cookies_after_accept": accept.comparison.new_cookie_names if accept and accept.comparison else [],
        "reject_action_status": reject_status.value,
        "reject_selected_text": reject.consent_action.selected_text if reject else None,
        "new_trackers_after_reject": new_trackers_after_reject,
        "new_cookies_after_reject": reject.comparison.new_cookie_names if reject and reject.comparison else [],
    }

    limitations = [
        "Section 20 allows processing under non-consent statutory justifications (such as contract or legitimate interests), which an automated scanner cannot determine.",
        "Absence of a consent banner does not automatically prove non-compliance.",
        "EasyPrivacy matches indicate known tracking endpoints rather than conclusive proof of unlawful processing.",
    ]

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="consent_ui",
        source_url=initial.final_url or crawl.normalized_url,
        scenario="initial_visit",
        observed_value=evidence_payload,
        snippet=initial.consent_action.banner_text_snippet,
        timestamp=ts,
        relevance="Compares isolated initial, accept, and reject browser contexts for consent controls and tracker changes.",
        limitations=limitations,
    )

    # Post-reject EasyPrivacy match: record scenario, timing, request evidence & tracker classification as NEEDS_REVIEW.
    if (
        reject is not None
        and reject.status == ScenarioStatus.COMPLETED
        and reject_status == ConsentActionStatus.CLICKED
        and len(new_trackers_after_reject) > 0
    ):
        new_tracker_set = set(new_trackers_after_reject)
        matched_tracker_details = [
            t.model_dump(mode="json") for t in reject.trackers if t.url in new_tracker_set
        ]
        matched_request_details = [
            r.model_dump(mode="json") for r in reject.requests if r.url in new_tracker_set
        ]
        reject_ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_2",
            evidence_type="tracker_match",
            source_url=reject.final_url or crawl.normalized_url,
            scenario="reject_consent",
            observed_value={
                "timing": "post_reject_action",
                "selected_reject_control": reject.consent_action.selected_text,
                "post_reject_tracker_urls": new_trackers_after_reject,
                "tracker_classifications": matched_tracker_details,
                "request_observations": matched_request_details,
            },
            timestamp=ts,
            relevance=(
                "Records EasyPrivacy-matched network requests observed after clicking a Reject control in the "
                "isolated reject_consent scenario; requires human review rather than inferring unlawful processing."
            ),
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="consent_scenarios",
            status=FindingStatus.NEEDS_REVIEW,
            summary=(
                f"After clicking '{reject.consent_action.selected_text}' in reject_consent, "
                f"{len(new_trackers_after_reject)} EasyPrivacy-matched request(s) were observed; "
                "human review is required to determine purpose, necessity, or applicable Section 20 justification."
            ),
            evidence_ids=[ev.evidence_id, reject_ev.evidence_id],
            evidence=[ev, reject_ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    # Pre-consent trackers observed: flag observable tracking risk as NEEDS_REVIEW (not automatic legal FAIL).
    if len(before_trackers) > 0:
        return CheckResult(
            check_id=check_id,
            check_type="consent_scenarios",
            status=FindingStatus.NEEDS_REVIEW,
            summary=(
                f"Observed {len(before_trackers)} EasyPrivacy-matched tracker(s) on initial visit before consent "
                f"(banner_detected={banner_detected}, reject_status={reject_status.value}). "
                "Human review is required to establish whether a Section 20 justification or prior consent applies."
            ),
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    # Effective gating observed: banner detected, no pre-consent trackers, accept & reject clicked cleanly.
    if (
        banner_detected
        and accept is not None
        and accept.status == ScenarioStatus.COMPLETED
        and accept_status == ConsentActionStatus.CLICKED
        and reject is not None
        and reject.status == ScenarioStatus.COMPLETED
        and reject_status == ConsentActionStatus.CLICKED
        and len(new_trackers_after_reject) == 0
    ):
        return CheckResult(
            check_id=check_id,
            check_type="consent_scenarios",
            status=FindingStatus.PASS,
            summary=(
                "Consent banner detected with working Accept and Reject controls; "
                "zero EasyPrivacy-matched trackers observed before consent or after rejection."
            ),
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    if banner_detected:
        return CheckResult(
            check_id=check_id,
            check_type="consent_scenarios",
            status=FindingStatus.NEEDS_REVIEW,
            summary=(
                f"Consent interface detected without pre-consent EasyPrivacy trackers, but automated controls were "
                f"incomplete (accept={accept_status.value}, reject={reject_status.value})."
            ),
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    return CheckResult(
        check_id=check_id,
        check_type="consent_scenarios",
        status=FindingStatus.NEEDS_REVIEW,
        summary=(
            "No consent banner detected and zero EasyPrivacy-matched trackers observed on initial visit; "
            "verify manually whether any non-listed tracking or consent-requiring processing occurs."
        ),
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=None,
    )

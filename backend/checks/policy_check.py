"""Deterministic check for privacy policy discovery and availability."""

from __future__ import annotations

from checks.models import CheckResult, EvidenceItem, FindingStatus
from scanners.models import CrawlResult, PolicyDiscoveryStatus, ScenarioStatus


def evaluate_policy_availability(
    crawl: CrawlResult,
    *,
    check_id: str = "sec23_policy_availability",
    recommendation: str | None = None,
) -> CheckResult:
    """Evaluate whether a privacy policy link was found and its page extracted.

    Absence of a policy link yields NEEDS_REVIEW (a website transparency weakness)
    rather than an automatic Section 23 statutory FAIL, because collection-point
    disclosures on forms are evaluated separately.
    """
    initial = crawl.scenarios.get("initial_visit")
    ts = crawl.completed_at
    pp = crawl.privacy_policy

    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err_msg = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"scenario_status": initial.status.value if initial else "missing", "error": err_msg},
            timestamp=ts,
            relevance="Landing-page crawl failed before privacy policy link discovery could complete.",
            limitations=["Technical crawl failure prevents evaluating privacy policy link availability."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="policy_availability",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Could not inspect landing page for privacy policy links: {err_msg}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    if pp.status == PolicyDiscoveryStatus.FOUND_AND_EXTRACTED:
        candidates_meta = [
            {"url": c.url, "text": c.text, "matched_via": c.matched_via}
            for c in pp.discovered_links[:5]
        ]
        if pp.visible_text.strip():
            ev = EvidenceItem(
                evidence_id=f"{check_id}_ev_1",
                evidence_type="policy_link",
                source_url=pp.final_url or pp.selected_url,
                scenario="privacy_policy",
                observed_value={
                    "selected_url": pp.selected_url,
                    "final_url": pp.final_url,
                    "http_status": pp.http_status,
                    "candidate_count": len(pp.discovered_links),
                    "candidates": candidates_meta,
                },
                snippet=pp.visible_text.strip()[:250],
                timestamp=ts,
                relevance="A discoverable privacy policy link resolved and yielded readable notice text.",
                limitations=["Discovery inspects visible <a> links on the landing page and fetches the top candidate only."],
            )
            return CheckResult(
                check_id=check_id,
                check_type="policy_availability",
                status=FindingStatus.PASS,
                summary=f"Privacy policy discovered at {pp.final_url or pp.selected_url} (HTTP {pp.http_status}).",
                evidence_ids=[ev.evidence_id],
                evidence=[ev],
                limitations=ev.limitations,
                recommendation=None,
            )

        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="policy_link",
            source_url=pp.final_url or pp.selected_url,
            scenario="privacy_policy",
            observed_value={
                "selected_url": pp.selected_url,
                "http_status": pp.http_status,
                "empty_visible_text": True,
            },
            timestamp=ts,
            relevance="Policy link resolved, but extracted visible text was empty (e.g., PDF or unrendered client app).",
            limitations=["Non-HTML policy documents (such as PDFs) or deferred renders may yield empty visible text."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="policy_availability",
            status=FindingStatus.NEEDS_REVIEW,
            summary=f"Privacy policy link found ({pp.selected_url}), but no readable body text was extracted.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    if pp.status == PolicyDiscoveryStatus.NOT_FOUND:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="policy_link",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"discovered_links": []},
            timestamp=ts,
            relevance="No privacy or data protection policy link matched landing-page link discovery heuristics.",
            limitations=[
                "Menus hidden behind hover/click interactions or non-standard link labels may not be detected.",
                "Absence of a policy link is a transparency weakness and must be weighed alongside collection-point form disclosures.",
            ],
        )
        return CheckResult(
            check_id=check_id,
            check_type="policy_availability",
            status=FindingStatus.NEEDS_REVIEW,
            summary="No privacy policy link was detected on the landing page (website transparency weakness).",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    # FOUND_BUT_FAILED, BLOCKED_SSRF, or SKIPPED
    err_detail = pp.error or f"Privacy policy retrieval ended with status {pp.status.value}."
    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="scan_error",
        source_url=pp.selected_url or initial.final_url,
        scenario="privacy_policy",
        observed_value={"policy_status": pp.status.value, "selected_url": pp.selected_url, "error": err_detail},
        timestamp=ts,
        relevance="A candidate privacy policy link was identified, but fetching the policy page failed technically.",
        limitations=["Policy fetch errors prevent automated inspection of policy content and do not establish legal non-compliance."],
    )
    return CheckResult(
        check_id=check_id,
        check_type="policy_availability",
        status=FindingStatus.SCAN_ERROR,
        summary=f"Privacy policy link found ({pp.selected_url}), but retrieval failed: {err_detail}",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=ev.limitations,
        recommendation=recommendation,
    )

"""Deterministic post-collection tracker and network-request classification check."""

from __future__ import annotations

from checks.models import CheckResult, EvidenceItem, FindingStatus
from scanners.models import CrawlResult, ScenarioResult, ScenarioStatus


def _bucket_requests(scenario: ScenarioResult | None) -> dict[str, list[str]]:
    """Separate observed requests into trackers, third-party non-trackers, and first-party/other."""
    if scenario is None:
        return {
            "known_trackers": [],
            "third_party_non_trackers": [],
            "first_party_or_unclassified": [],
        }

    tracker_urls = {t.url for t in scenario.trackers}
    third_party_other: list[str] = []
    first_party_other: list[str] = []

    for req in scenario.requests:
        if req.url in tracker_urls:
            continue
        if req.is_third_party:
            third_party_other.append(req.url)
        else:
            first_party_other.append(req.url)

    return {
        "known_trackers": [t.url for t in scenario.trackers],
        "third_party_non_trackers": third_party_other[:50],
        "first_party_or_unclassified": first_party_other[:50],
    }


def evaluate_tracker_classification(
    crawl: CrawlResult,
    *,
    check_id: str = "sec20_tracker_classification",
    recommendation: str | None = None,
) -> CheckResult:
    """Classify observed requests across consent scenarios without equating filter hits to illegality."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    accept = crawl.scenarios.get("accept_consent")
    reject = crawl.scenarios.get("reject_consent")

    easy_status = crawl.filter_lists.get("easyprivacy", {})
    if initial is None or initial.status != ScenarioStatus.COMPLETED or not easy_status.get("loaded", False):
        reason = (
            "EasyPrivacy filter list failed to load."
            if not easy_status.get("loaded", False)
            else (initial.error if initial and initial.error else "Initial visit did not complete.")
        )
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="system",
            observed_value={"easyprivacy": easy_status, "initial_status": initial.status.value if initial else None},
            timestamp=ts,
            relevance="Tracker analysis requires a completed initial visit and loaded EasyPrivacy filter rules.",
            limitations=["Technical crawl or filter-list errors prevent reliable tracker classification."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="tracker_classification",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Tracker classification could not complete: {reason}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    init_buckets = _bucket_requests(initial)
    accept_buckets = _bucket_requests(accept if accept and accept.status == ScenarioStatus.COMPLETED else None)
    reject_buckets = _bucket_requests(reject if reject and reject.status == ScenarioStatus.COMPLETED else None)

    post_reject_new_trackers = (
        list(reject.comparison.new_tracker_urls)
        if reject and reject.status == ScenarioStatus.COMPLETED and reject.comparison
        else []
    )

    observed_summary = {
        "trackers_before_consent": init_buckets["known_trackers"],
        "trackers_after_accept": accept_buckets["known_trackers"],
        "trackers_observed_in_reject_context": reject_buckets["known_trackers"],
        "new_trackers_after_reject_click": post_reject_new_trackers,
        "third_party_non_trackers_initial": init_buckets["third_party_non_trackers"],
        "first_party_or_unclassified_count_initial": len(init_buckets["first_party_or_unclassified"]),
        "was_blocked_by_scanner": False,
    }

    limitations = [
        "EasyPrivacy matches indicate known tracking endpoints and do not conclusively prove unlawful personal-data processing.",
        "Requests not matched by EasyPrivacy (including first-party or unknown endpoints) may still involve tracking.",
    ]

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="tracker_match" if init_buckets["known_trackers"] else "network_request",
        source_url=initial.final_url or crawl.normalized_url,
        scenario="initial_visit",
        observed_value=observed_summary,
        timestamp=ts,
        relevance="Distinguishes EasyPrivacy tracker matches before/after consent from ordinary third-party and first-party requests.",
        limitations=limitations,
    )

    before_count = len(init_buckets["known_trackers"])
    if before_count > 0:
        return CheckResult(
            check_id=check_id,
            check_type="tracker_classification",
            status=FindingStatus.NEEDS_REVIEW,
            summary=(
                f"Detected {before_count} EasyPrivacy-matched request(s) before consent alongside "
                f"{len(init_buckets['third_party_non_trackers'])} non-tracker third-party request(s); "
                "legal basis/consent justification requires review."
            ),
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    return CheckResult(
        check_id=check_id,
        check_type="tracker_classification",
        status=FindingStatus.PASS,
        summary=(
            f"No EasyPrivacy-matched trackers observed on initial visit "
            f"({len(init_buckets['third_party_non_trackers'])} non-tracker third-party request(s) observed)."
        ),
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=None,
    )

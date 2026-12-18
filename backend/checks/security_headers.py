"""Deterministic HTTPS transport, HTTP security-header, and cookie-flag checks (Section 28)."""

from __future__ import annotations

from typing import Any

from checks.models import CheckResult, EvidenceItem, FindingStatus
from scanners.models import CrawlResult, ScenarioStatus

_DEFAULT_RECOMMENDED_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
)


def evaluate_https_transport(
    crawl: CrawlResult,
    *,
    check_id: str = "sec28_https_transport",
    recommendation: str | None = None,
) -> CheckResult:
    """Assess whether the landing page completed over HTTPS without claiming full Section 28 compliance."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    limitations = [
        "HTTPS transport confirms encryption in transit on the landing navigation only; it never proves complete Section 28 technical or organisational security.",
        "Playwright's basic response API does not expose full X.509 certificate chains.",
    ]

    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"scenario_status": initial.status.value if initial else None, "error": err},
            timestamp=ts,
            relevance="Navigation/TLS failure prevented verifying HTTPS transport.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="https_transport",
            status=FindingStatus.SCAN_ERROR,
            summary=f"HTTPS transport check failed due to navigation/TLS error: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="transport_status",
        source_url=initial.final_url or crawl.normalized_url,
        scenario="initial_visit",
        observed_value={"is_https": initial.is_https, "final_url": initial.final_url, "http_status": initial.http_status},
        timestamp=ts,
        relevance="Records whether the final navigated landing URL used HTTPS.",
        limitations=limitations,
    )

    if not initial.is_https:
        return CheckResult(
            check_id=check_id,
            check_type="https_transport",
            status=FindingStatus.FAIL,
            summary=f"Landing page completed over unencrypted HTTP ({initial.final_url}).",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    return CheckResult(
        check_id=check_id,
        check_type="https_transport",
        status=FindingStatus.PASS,
        summary=f"Landing page served over HTTPS ({initial.final_url}, HTTP {initial.http_status}).",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=None,
    )


def evaluate_security_headers(
    crawl: CrawlResult,
    *,
    check_id: str = "sec28_http_security_headers",
    config: dict[str, Any] | None = None,
    recommendation: str | None = None,
) -> CheckResult:
    """Assess HTTP security headers independently from HTTPS transport."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    limitations = [
        "HTTP security headers are client-side hardening indicators and do not establish backend or organisational security compliance."
    ]

    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Response headers unavailable because initial visit did not complete.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="security_headers",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Security headers could not be inspected: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    recommended = list((config or {}).get("recommended_headers", _DEFAULT_RECOMMENDED_HEADERS))
    lowered = {k.lower(): v for k, v in initial.response_headers.items()}
    present = {h: lowered[h.lower()] for h in recommended if h.lower() in lowered}
    missing = [h for h in recommended if h.lower() not in lowered]

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="http_header",
        source_url=initial.final_url or crawl.normalized_url,
        scenario="initial_visit",
        observed_value={"present": present, "missing": missing},
        timestamp=ts,
        relevance="Inspects response headers for transport and browser hardening policies.",
        limitations=limitations,
    )

    if not missing:
        return CheckResult(
            check_id=check_id,
            check_type="security_headers",
            status=FindingStatus.PASS,
            summary="All inspected HTTP security headers were present on the landing response.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    return CheckResult(
        check_id=check_id,
        check_type="security_headers",
        status=FindingStatus.NEEDS_REVIEW,
        summary=f"Missing recommended HTTP security header(s): {', '.join(missing)}.",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=recommendation,
    )


def evaluate_cookie_security_flags(
    crawl: CrawlResult,
    *,
    check_id: str = "sec28_cookie_security_flags",
    recommendation: str | None = None,
) -> CheckResult:
    """Inspect cookie Secure/HttpOnly/SameSite metadata without exposing cookie values."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    limitations = [
        "Cookie flag checks inspect metadata only (never cookie values) and cannot distinguish intentional client-readable preferences from sensitive tokens."
    ]

    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Cookie flags unavailable because initial visit did not complete.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="cookie_security_flags",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Cookie security flag inspection skipped: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    if not initial.cookies:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="cookie_metadata",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"cookie_count": 0, "cookies": []},
            timestamp=ts,
            relevance="No cookies were observed during the initial visit.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="cookie_security_flags",
            status=FindingStatus.PASS,
            summary="No cookies observed on initial visit.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    sanitized_cookies = [c.model_dump() for c in initial.cookies]
    missing_secure = [c.name for c in initial.cookies if not c.secure]
    missing_httponly = [c.name for c in initial.cookies if not c.http_only]
    missing_samesite = [c.name for c in initial.cookies if not c.same_site]

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="cookie_metadata",
        source_url=initial.final_url or crawl.normalized_url,
        scenario="initial_visit",
        observed_value={
            "cookie_count": len(sanitized_cookies),
            "missing_secure": missing_secure,
            "missing_http_only": missing_httponly,
            "missing_same_site": missing_samesite,
            "cookies": sanitized_cookies,
        },
        timestamp=ts,
        relevance="Evaluates Secure, HttpOnly, and SameSite transport flags on observed initial-visit cookies.",
        limitations=limitations,
    )

    if not missing_secure and not missing_samesite:
        return CheckResult(
            check_id=check_id,
            check_type="cookie_security_flags",
            status=FindingStatus.PASS,
            summary=f"All {len(sanitized_cookies)} observed cookie(s) specify Secure and SameSite flags.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    return CheckResult(
        check_id=check_id,
        check_type="cookie_security_flags",
        status=FindingStatus.NEEDS_REVIEW,
        summary=(
            f"Observed {len(sanitized_cookies)} cookie(s); "
            f"without Secure={len(missing_secure)}, without HttpOnly={len(missing_httponly)}, without SameSite={len(missing_samesite)}."
        ),
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=recommendation,
    )

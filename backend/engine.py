"""Deterministic assessment engine mapped to Ghana Act 843 (15 selected sections)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from checks.consent_check import evaluate_consent_scenarios
from checks.dom_scan import (
    evaluate_collection_sources,
    evaluate_direct_marketing,
    evaluate_form_minimality,
    evaluate_notice_disclosures,
    evaluate_purpose_disclosures,
    evaluate_rights_disclosures,
    evaluate_special_personal_data,
)
from checks.models import (
    AssessmentSummary,
    AuditReport,
    CheckResult,
    EvidenceItem,
    FindingStatus,
    RuleFinding,
)
from checks.policy_check import evaluate_policy_availability
from checks.security_headers import (
    evaluate_cookie_security_flags,
    evaluate_https_transport,
    evaluate_security_headers,
)
from checks.tracker_check import evaluate_tracker_classification
from scanners.consent_crawler import crawl_with_consent
from scanners.models import CrawlResult, ScanStatus
from services.ai_explainer import generate_ai_explanations

logger = logging.getLogger(__name__)

_RULES_PATH = Path(__file__).resolve().parent / "rules" / "act843_rules.json"


def load_act843_rules(rules_path: Path = _RULES_PATH) -> list[dict[str, Any]]:
    """Load the 15-section Act 843 rule definitions from disk."""
    with rules_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _build_legacy_compatible_scenarios(crawl: CrawlResult) -> dict[str, Any]:
    """Build scenarios payload excluding sensitive cookie values."""
    initial = crawl.scenarios.get("initial_visit")
    accept = crawl.scenarios.get("accept_consent")
    reject = crawl.scenarios.get("reject_consent")

    before_urls = [req.url for req in initial.requests] if initial else []
    after_urls = [req.url for req in accept.requests] if accept else []
    cookies_before = {c.name: c.model_dump() for c in initial.cookies} if initial else {}
    cookies_after = {c.name: c.model_dump() for c in accept.cookies} if accept else {}

    return {
        "normalized_url": crawl.normalized_url,
        "started_at": crawl.started_at,
        "completed_at": crawl.completed_at,
        "status": crawl.status.value,
        "initial_visit": initial.model_dump(mode="json") if initial else None,
        "accept_consent": accept.model_dump(mode="json") if accept else None,
        "reject_consent": reject.model_dump(mode="json") if reject else None,
        "privacy_policy": crawl.privacy_policy.model_dump(mode="json"),
        "filter_lists": crawl.filter_lists,
        "limitations": crawl.limitations,
        # Compatibility summary fields (cookie values are excluded)
        "har_before": {"urls": before_urls},
        "har_after": {"urls": after_urls},
        "cookies_before": cookies_before,
        "cookies_after": cookies_after,
        "main_page_text": crawl.dom.visible_text,
        "privacy_policy_text": crawl.privacy_policy.visible_text,
    }


def _evaluate_non_assessable_context(
    crawl: CrawlResult,
    *,
    check_id: str,
    config: dict[str, Any],
    recommendation: str | None = None,
) -> CheckResult:
    """Emit explicit NOT_ASSESSED check result with optional informational context."""
    context_kind = config.get("context_kind", "organizational")
    initial = crawl.scenarios.get("initial_visit")
    evidence: list[EvidenceItem] = []

    if context_kind == "third_party_vendors":
        third_party_hosts = sorted(
            {req.url.split("/")[2] for req in (initial.requests if initial else []) if req.is_third_party and "://" in req.url}
        )[:25]
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="network_request",
            source_url=initial.final_url if initial else crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"observed_third_party_hosts": third_party_hosts},
            timestamp=crawl.completed_at,
            relevance=(
                "Lists third-party hosts observed during page load for vendor-review context only; "
                "public crawling cannot assess Section 30 processor contracts or backend security."
            ),
            limitations=["Third-party script/resource hosts do not establish Section 30 compliance or breach."],
        )
        evidence.append(ev)
        summary = (
            "Section 30 processor security compliance cannot be assessed from public website crawling "
            f"(observed {len(third_party_hosts)} third-party host(s) as vendor-review context)."
        )
    else:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="network_request",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="system",
            observed_value={"context_kind": context_kind},
            timestamp=crawl.completed_at,
            relevance="Organizational obligation cannot be evaluated via passive external scanning.",
            limitations=["Internal incident-response and notification readiness require organizational audit."],
        )
        evidence.append(ev)
        summary = "Security-compromise notification readiness cannot be assessed from a public website scan."

    return CheckResult(
        check_id=check_id,
        check_type="non_assessable_context",
        status=FindingStatus.NOT_ASSESSED,
        summary=summary,
        evidence_ids=[e.evidence_id for e in evidence],
        evidence=evidence,
        limitations=evidence[0].limitations,
        recommendation=recommendation,
    )


def _dispatch_check(crawl: CrawlResult, chk_def: dict[str, Any]) -> CheckResult:
    """Dispatch a single deterministic check safely, isolating exceptions as SCAN_ERROR."""
    check_id = str(chk_def.get("check_id") or chk_def.get("type") or "unknown_check")
    check_type = str(chk_def.get("type") or "unknown")
    config = dict(chk_def.get("config") or {})
    rec = chk_def.get("recommendation")

    try:
        if check_type == "policy_availability":
            return evaluate_policy_availability(crawl, check_id=check_id, recommendation=rec)
        if check_type == "purpose_disclosures":
            return evaluate_purpose_disclosures(crawl, check_id=check_id, config=config, recommendation=rec)
        if check_type == "notice_disclosures":
            return evaluate_notice_disclosures(crawl, check_id=check_id, config=config, recommendation=rec)
        if check_type == "rights_disclosures":
            return evaluate_rights_disclosures(crawl, check_id=check_id, config=config, recommendation=rec)
        if check_type == "form_minimality":
            return evaluate_form_minimality(crawl, check_id=check_id, recommendation=rec)
        if check_type == "collection_sources":
            return evaluate_collection_sources(crawl, check_id=check_id, config=config, recommendation=rec)
        if check_type == "special_personal_data":
            return evaluate_special_personal_data(crawl, check_id=check_id, recommendation=rec)
        if check_type == "direct_marketing":
            return evaluate_direct_marketing(crawl, check_id=check_id, config=config, recommendation=rec)
        if check_type == "consent_scenarios":
            return evaluate_consent_scenarios(crawl, check_id=check_id, recommendation=rec)
        if check_type == "tracker_classification":
            return evaluate_tracker_classification(crawl, check_id=check_id, recommendation=rec)
        if check_type == "https_transport":
            return evaluate_https_transport(crawl, check_id=check_id, recommendation=rec)
        if check_type == "security_headers":
            return evaluate_security_headers(crawl, check_id=check_id, config=config, recommendation=rec)
        if check_type == "cookie_security_flags":
            return evaluate_cookie_security_flags(crawl, check_id=check_id, recommendation=rec)
        if check_type == "non_assessable_context":
            return _evaluate_non_assessable_context(crawl, check_id=check_id, config=config, recommendation=rec)

        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="system",
            observed_value={"unknown_check_type": check_type},
            timestamp=crawl.completed_at,
            relevance="Unrecognized check type in rule configuration.",
            limitations=["Configuration error prevented evaluating this check."],
        )
        return CheckResult(
            check_id=check_id,
            check_type=check_type,
            status=FindingStatus.SCAN_ERROR,
            summary=f"Unknown check type '{check_type}'.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=rec,
        )
    except Exception as exc:
        logger.error("Check '%s' raised unexpected exception: %s", check_id, exc, exc_info=True)
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="system",
            observed_value={"exception": str(exc)},
            timestamp=crawl.completed_at,
            relevance="Unexpected internal error during deterministic check execution.",
            limitations=["Technical check failure never produces a statutory FAIL."],
        )
        return CheckResult(
            check_id=check_id,
            check_type=check_type,
            status=FindingStatus.SCAN_ERROR,
            summary=f"Check error: {exc}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=rec,
        )


def aggregate_rule_status(rule_def: dict[str, Any], check_results: list[CheckResult]) -> FindingStatus:
    """Aggregate check statuses into a rule FindingStatus without masking affirmative FAILs
    and without ever converting a technical SCAN_ERROR into a FAIL.
    """
    if rule_def.get("non_assessable", False):
        return FindingStatus.NOT_ASSESSED

    if not check_results or all(c.status == FindingStatus.NOT_ASSESSED for c in check_results):
        return FindingStatus.NOT_ASSESSED

    # Affirmative FAIL from valid non-error evidence is never hidden by an unrelated SCAN_ERROR,
    # unless the rule is capped at NEEDS_REVIEW because website-level checks cannot establish
    # full statutory compliance (e.g., Section 28 technical transport FAIL vs full Act 843 safeguards).
    if any(c.status == FindingStatus.FAIL for c in check_results):
        if rule_def.get("requires_human_review_cap", False):
            return FindingStatus.NEEDS_REVIEW
        return FindingStatus.FAIL

    if any(c.status == FindingStatus.SCAN_ERROR for c in check_results):
        return FindingStatus.SCAN_ERROR

    if any(c.status == FindingStatus.NEEDS_REVIEW for c in check_results):
        return FindingStatus.NEEDS_REVIEW

    if any(c.status == FindingStatus.PASS for c in check_results):
        if rule_def.get("requires_human_review_cap", False):
            return FindingStatus.NEEDS_REVIEW
        return FindingStatus.PASS

    return FindingStatus.NOT_ASSESSED


def _dedupe_strings(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def evaluate_crawl_result(crawl: CrawlResult, rules: list[dict[str, Any]]) -> AuditReport:
    """Pure deterministic evaluation of a CrawlResult against Act 843 rules."""
    findings: list[RuleFinding] = []
    counts: dict[FindingStatus, int] = {status: 0 for status in FindingStatus}

    for rule_def in rules:
        check_results = [_dispatch_check(crawl, chk) for chk in rule_def.get("checks", [])]
        rule_status = aggregate_rule_status(rule_def, check_results)
        counts[rule_status] += 1

        all_evidence: list[EvidenceItem] = []
        for chk in check_results:
            all_evidence.extend(chk.evidence)

        combined_limitations = _dedupe_strings(
            list(rule_def.get("limitations") or [])
            + [lim for chk in check_results for lim in chk.limitations]
        )

        # Pick first FAIL recommendation, then any non-PASS recommendation
        recommendation = None
        if rule_status != FindingStatus.PASS:
            recommendation = (
                next((c.recommendation for c in check_results if c.status == FindingStatus.FAIL and c.recommendation), None)
                or next((c.recommendation for c in check_results if c.status != FindingStatus.PASS and c.recommendation), None)
                or next((c.recommendation for c in check_results if c.recommendation), None)
            )

        explanation = " ".join(c.summary for c in check_results if c.summary).strip()
        if rule_status == FindingStatus.NEEDS_REVIEW and rule_def.get("requires_human_review_cap"):
            if any(c.status == FindingStatus.FAIL for c in check_results):
                explanation = (
                    f"{explanation} Technical sub-check(s) reported FAIL, while overall "
                    f"{rule_def.get('section', '')} statutory assessment remains NEEDS_REVIEW because "
                    "external scanning cannot evaluate all technical and organisational safeguards."
                ).strip()
            elif all(c.status == FindingStatus.PASS for c in check_results):
                explanation = (
                    f"{explanation} Observable technical/notice checks passed, but full "
                    f"{rule_def.get('section', '')} compliance requires human legal/organisational review."
                ).strip()

        transitional_passed: bool | None = (
            True
            if rule_status == FindingStatus.PASS
            else False
            if rule_status == FindingStatus.FAIL
            else None
        )

        legacy_details = [
            {
                "check": c.check_type,
                "status": c.status.value,
                "passed": (True if c.status == FindingStatus.PASS else False if c.status == FindingStatus.FAIL else None),
                "detail": c.summary,
                "evidence": [ev.model_dump(mode="json") for ev in c.evidence],
                "recommendation": c.recommendation,
            }
            for c in check_results
        ]

        findings.append(
            RuleFinding(
                id=str(rule_def["id"]),
                section=str(rule_def.get("section", "")),
                statutory_heading=str(rule_def.get("statutory_heading", "")),
                title=str(rule_def.get("title", rule_def["id"])),
                description=str(rule_def.get("description", "")),
                assessment_scope=rule_def.get("assessment_scope", "partial_automated_needs_review"),
                status=rule_status,
                explanation=explanation,
                checks=check_results,
                evidence=all_evidence,
                limitations=combined_limitations,
                recommendation=recommendation,
                passed=transitional_passed,
                details=legacy_details,
            )
        )

    assessable_evaluated = (
        counts[FindingStatus.PASS] + counts[FindingStatus.FAIL] + counts[FindingStatus.NEEDS_REVIEW]
    )
    incomplete_reason: str | None = None
    if crawl.status != ScanStatus.COMPLETED or counts[FindingStatus.SCAN_ERROR] > 0:
        reason_parts = list(crawl.errors)
        if not reason_parts and counts[FindingStatus.SCAN_ERROR] > 0:
            reason_parts.append(f"{counts[FindingStatus.SCAN_ERROR]} rule(s) encountered scan errors.")
        incomplete_reason = "; ".join(reason_parts) if reason_parts else f"Scan status: {crawl.status.value}."

    summary = AssessmentSummary(
        total_rules=len(findings),
        counts=counts,
        scan_status=crawl.status,
        assessable_rules_evaluated=assessable_evaluated,
        incomplete_reason=incomplete_reason,
    )

    return AuditReport(
        site=crawl.input_target,
        normalized_url=crawl.normalized_url,
        summary=summary,
        findings=findings,
        rules=[f.model_dump(mode="json") for f in findings],
        scenarios=_build_legacy_compatible_scenarios(crawl),
        errors=list(crawl.errors),
        limitations=list(crawl.limitations),
    )


async def audit_site(domain: str) -> dict[str, Any]:
    """Run Playwright crawl, deterministic Act 843 evaluation, and optional AI explanation."""
    try:
        rules = load_act843_rules()
    except Exception as exc:
        logger.error("Failed to load Act 843 rules from %s: %s", _RULES_PATH, exc, exc_info=True)
        empty_counts = {status: 0 for status in FindingStatus}
        err_report = AuditReport(
            site=domain,
            summary=AssessmentSummary(
                total_rules=0,
                counts=empty_counts,
                scan_status=ScanStatus.FAILED,
                assessable_rules_evaluated=0,
                incomplete_reason=f"Rule loading failed: {exc}",
            ),
            errors=[f"Rule loading failed: {exc}"],
        )
        err_report.ai_explanation = await generate_ai_explanations(err_report)
        return err_report.model_dump(mode="json")

    try:
        crawl_result = await crawl_with_consent(domain)
    except Exception as exc:
        logger.error("Playwright crawl failed for %s: %s", domain, exc, exc_info=True)
        empty_counts = {status: 0 for status in FindingStatus}
        err_report = AuditReport(
            site=domain,
            summary=AssessmentSummary(
                total_rules=len(rules),
                counts=empty_counts,
                scan_status=ScanStatus.FAILED,
                assessable_rules_evaluated=0,
                incomplete_reason=f"Playwright crawl failed: {exc}",
            ),
            errors=[f"Playwright crawl failed: {exc}"],
        )
        err_report.ai_explanation = await generate_ai_explanations(err_report)
        return err_report.model_dump(mode="json")

    report = evaluate_crawl_result(crawl_result, rules)
    safe_site = (crawl_result.normalized_url or domain).split("#", 1)[0].split("?", 1)[0]
    logger.info(
        "Deterministic Act 843 evaluation completed for %s (scan_status=%s, counts=%s).",
        safe_site,
        report.summary.scan_status.value,
        {k.value: v for k, v in report.summary.counts.items()},
    )
    # Deterministic assessment is complete and immutable before AI explanation runs.
    report.ai_explanation = await generate_ai_explanations(report)
    return report.model_dump(mode="json")

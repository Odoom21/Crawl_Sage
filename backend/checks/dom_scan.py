"""Deterministic DOM, form-field, and multi-signal privacy notice checks."""

from __future__ import annotations

import re
from typing import Any, Optional

from bs4 import BeautifulSoup, Tag

from checks.models import CheckResult, EvidenceItem, FindingStatus
from scanners.models import CrawlResult, PolicyDiscoveryStatus, ScenarioStatus

_IGNORED_INPUT_TYPES = frozenset({"hidden", "submit", "button", "reset", "image"})
_CSRF_HINT_RE = re.compile(r"csrf|xsrf|__requestverificationtoken|captcha", re.IGNORECASE)

_SPECIAL_DATA_KEYWORDS = (
    "health",
    "medical",
    "diagnosis",
    "religion",
    "religious",
    "philosophical",
    "political",
    "ethnic",
    "racial",
    "race",
    "trade union",
    "biometric",
    "genetic",
    "criminal",
    "sexual orientation",
    "sex life",
)

_PII_FIELD_HINTS: tuple[tuple[str, str], ...] = (
    ("email", "contact_pii"),
    ("phone", "contact_pii"),
    ("mobile", "contact_pii"),
    ("tel", "contact_pii"),
    ("address", "contact_pii"),
    ("first_name", "identity_pii"),
    ("last_name", "identity_pii"),
    ("fullname", "identity_pii"),
    ("name", "identity_pii"),
    ("dob", "identity_pii"),
    ("birth", "identity_pii"),
    ("passport", "identity_pii"),
    ("ghana_card", "identity_pii"),
    ("national_id", "identity_pii"),
    ("ssn", "identity_pii"),
    ("password", "credential"),
    ("marketing", "marketing_opt_in"),
    ("newsletter", "marketing_opt_in"),
    ("subscribe", "marketing_opt_in"),
)


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _extract_snippet(text: str, phrase: str, max_chars: int = 280) -> str:
    """Return a bounded context window around the first case-insensitive match."""
    cleaned = _normalize_ws(text)
    idx = cleaned.lower().find(phrase.lower())
    if idx < 0:
        return cleaned[:max_chars]
    half = max(40, (max_chars - len(phrase)) // 2)
    start = max(0, idx - half)
    end = min(len(cleaned), idx + len(phrase) + half)
    excerpt = cleaned[start:end]
    if start > 0:
        excerpt = "..." + excerpt
    if end < len(cleaned):
        excerpt = excerpt + "..."
    return excerpt[:max_chars]


def _match_phrase_groups(text: str, groups: list[list[str]]) -> list[tuple[int, str]]:
    """Return (group_index, matched_phrase) for each distinct concept group matched."""
    lowered = _normalize_ws(text).lower()
    matches: list[tuple[int, str]] = []
    for idx, phrases in enumerate(groups):
        for phrase in phrases:
            p_low = phrase.lower()
            # Use word boundaries for single words to reduce substring false positives
            if " " not in p_low and re.match(r"^[a-z0-9-]+$", p_low):
                if re.search(rf"\b{re.escape(p_low)}\b", lowered):
                    matches.append((idx, phrase))
                    break
            elif p_low in lowered:
                matches.append((idx, phrase))
                break
    return matches


def _classify_field(name: str, field_id: str, field_type: str, label: str) -> str:
    combined = f"{name} {field_id} {field_type} {label}".lower()
    if any(kw in combined for kw in _SPECIAL_DATA_KEYWORDS):
        return "special_category"
    for hint, cat in _PII_FIELD_HINTS:
        if hint in combined:
            return cat
    if field_type in ("email", "tel", "password"):
        return "contact_pii"
    return "general"


def extract_form_summaries(html: str) -> list[dict[str, Any]]:
    """Extract sanitized form metadata and nearby inline notice text from HTML."""
    if not html:
        return []
    soup = BeautifulSoup(html, "lxml")
    forms_out: list[dict[str, Any]] = []

    for form in soup.find_all("form"):
        if not isinstance(form, Tag):
            continue
        labels_by_for: dict[str, str] = {}
        for lbl in form.find_all("label"):
            for_attr = lbl.get("for")
            if isinstance(for_attr, str) and for_attr:
                labels_by_for[for_attr] = _normalize_ws(lbl.get_text(" ", strip=True))

        fields: list[dict[str, Any]] = []
        for el in form.find_all(["input", "select", "textarea"]):
            if not isinstance(el, Tag):
                continue
            f_type = str(el.get("type") or ("textarea" if el.name == "textarea" else "text")).lower()
            if f_type in _IGNORED_INPUT_TYPES:
                continue
            f_name = str(el.get("name") or "")
            f_id = str(el.get("id") or "")
            if _CSRF_HINT_RE.search(f"{f_name} {f_id}"):
                continue

            label_txt = labels_by_for.get(f_id, "")
            if not label_txt:
                parent_lbl = el.find_parent("label")
                if parent_lbl:
                    label_txt = _normalize_ws(parent_lbl.get_text(" ", strip=True))
            if not label_txt:
                label_txt = _normalize_ws(str(el.get("aria-label") or el.get("placeholder") or ""))

            category = _classify_field(f_name, f_id, f_type, label_txt)
            fields.append(
                {
                    "name": f_name[:80],
                    "type": f_type[:30],
                    "label": label_txt[:100],
                    "required": el.has_attr("required"),
                    "category": category,
                }
            )

        if not fields:
            continue

        form_text = _normalize_ws(form.get_text(" ", strip=True))[:300]
        # Check whether form mentions privacy or purpose directly at collection point
        has_privacy_link = any(
            "privacy" in (_normalize_ws(a.get_text(" ", strip=True)) + " " + str(a.get("href") or "")).lower()
            for a in form.find_all("a", href=True)
        )
        forms_out.append(
            {
                "action": str(form.get("action") or "")[:160],
                "method": str(form.get("method") or "get").upper()[:10],
                "fields": fields[:25],
                "has_inline_privacy_link": has_privacy_link,
                "inline_text_snippet": form_text,
            }
        )
    return forms_out[:10]


def _get_policy_content_or_non_pass(
    crawl: CrawlResult, check_id: str, check_type: str, recommendation: str | None
) -> tuple[Optional[str], Optional[CheckResult]]:
    """Return extracted policy text, or a deterministic SCAN_ERROR / NOT_ASSESSED result."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Landing-page crawl failed before privacy notices could be inspected.",
            limitations=["Technical crawl errors prevent notice evaluation and never count as legal failures."],
        )
        return None, CheckResult(
            check_id=check_id,
            check_type=check_type,
            status=FindingStatus.SCAN_ERROR,
            summary=f"Notice evaluation skipped due to crawl failure: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    pp = crawl.privacy_policy
    if pp.status in (PolicyDiscoveryStatus.FOUND_BUT_FAILED, PolicyDiscoveryStatus.BLOCKED_SSRF, PolicyDiscoveryStatus.SKIPPED):
        err = pp.error or f"Policy retrieval status: {pp.status.value}"
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=pp.selected_url or initial.final_url,
            scenario="privacy_policy",
            observed_value={"policy_status": pp.status.value, "error": err},
            timestamp=ts,
            relevance="Privacy policy retrieval failed technically.",
            limitations=["Unavailable policy content due to a fetch error yields SCAN_ERROR, never FAIL."],
        )
        return None, CheckResult(
            check_id=check_id,
            check_type=check_type,
            status=FindingStatus.SCAN_ERROR,
            summary=f"Could not evaluate privacy policy content: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    if pp.status == PolicyDiscoveryStatus.NOT_FOUND or not pp.visible_text.strip():
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="policy_link",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"policy_status": pp.status.value},
            timestamp=ts,
            relevance="No privacy policy text was retrieved for content inspection.",
            limitations=["Policy-content checks become NOT_ASSESSED when no privacy policy text is available."],
        )
        return None, CheckResult(
            check_id=check_id,
            check_type=check_type,
            status=FindingStatus.NOT_ASSESSED,
            summary="Privacy policy text was unavailable; policy-content check not assessed.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    return pp.visible_text, None


def evaluate_notice_disclosures(
    crawl: CrawlResult,
    *,
    check_id: str,
    config: dict[str, Any],
    recommendation: str | None = None,
) -> CheckResult:
    """Multi-signal phrase check over extracted privacy policy text (for capped NEEDS_REVIEW rules)."""
    policy_text, early = _get_policy_content_or_non_pass(
        crawl, check_id, "notice_disclosures", recommendation
    )
    if early is not None:
        return early

    assert policy_text is not None
    ts = crawl.completed_at
    pp_url = crawl.privacy_policy.final_url or crawl.privacy_policy.selected_url
    groups: list[list[str]] = config.get("groups", [])
    min_groups = int(config.get("min_group_matches", 1))
    matches = _match_phrase_groups(policy_text, groups)
    topic = str(config.get("topic", "notice"))

    if len(matches) >= min_groups and matches:
        first_phrase = matches[0][1]
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="notice_excerpt",
            source_url=pp_url,
            scenario="privacy_policy",
            observed_value={"topic": topic, "matched_phrases": [m[1] for m in matches], "groups_matched": len(matches)},
            snippet=_extract_snippet(policy_text, first_phrase),
            timestamp=ts,
            relevance=f"Matched {len(matches)} concept group(s) for '{topic}' in extracted privacy policy.",
            limitations=["Text excerpts confirm keyword/phrase presence, not substantive legal adequacy or internal compliance."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="notice_disclosures",
            status=FindingStatus.NEEDS_REVIEW,
            summary=f"Privacy policy contains {topic} indicators ({', '.join(m[1] for m in matches)}); human legal review required.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="notice_excerpt",
        source_url=pp_url,
        scenario="privacy_policy",
        observed_value={"topic": topic, "matched_phrases": [m[1] for m in matches], "groups_matched": len(matches)},
        timestamp=ts,
        relevance=f"Insufficient disclosures matched for '{topic}' in the extracted privacy policy.",
        limitations=["Different phrasing or off-policy documentation may not match automated phrase groups."],
    )
    return CheckResult(
        check_id=check_id,
        check_type="notice_disclosures",
        status=FindingStatus.NEEDS_REVIEW,
        summary=f"Limited or no '{topic}' disclosures detected in extracted privacy policy; manual review recommended.",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=ev.limitations,
        recommendation=recommendation,
    )


def evaluate_purpose_disclosures(
    crawl: CrawlResult,
    *,
    check_id: str,
    config: dict[str, Any],
    recommendation: str | None = None,
) -> CheckResult:
    """Assess purpose disclosures in BOTH privacy policy (if retrieved) and collection forms (Sec 22 & 23)."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Landing-page crawl failed before purpose disclosures could be inspected.",
            limitations=["Technical crawl errors never translate to statutory FAIL."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="purpose_disclosures",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Purpose disclosure check could not run: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    groups: list[list[str]] = config.get("groups", [])
    mode = str(config.get("mode", "awareness_of_purpose"))
    pp = crawl.privacy_policy
    forms = extract_form_summaries(crawl.dom.html)
    pii_forms = [
        f for f in forms if any(fld["category"] in ("contact_pii", "identity_pii", "special_category") for fld in f["fields"])
    ]

    policy_matches: list[tuple[int, str]] = []
    if pp.status == PolicyDiscoveryStatus.FOUND_AND_EXTRACTED and pp.visible_text.strip():
        policy_matches = _match_phrase_groups(pp.visible_text, groups)

    # Check inline collection-point purpose disclosures on landing-page forms
    form_matches_list: list[tuple[dict[str, Any], list[tuple[int, str]]]] = []
    for frm in forms:
        m = _match_phrase_groups(frm["inline_text_snippet"], groups)
        if m or frm["has_inline_privacy_link"]:
            form_matches_list.append((frm, m))

    evidence: list[EvidenceItem] = []
    limitations = [
        "Automated checks inspect extracted privacy policy text and landing-page forms; authenticated or multi-step flows are not crawled.",
        "Presence of stated purposes does not verify lawfulness or alignment with internal backend processing.",
    ]

    # Case 1: Privacy policy extracted and contains multi-group purpose statements
    if len(policy_matches) >= 2:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="notice_excerpt",
            source_url=pp.final_url or pp.selected_url,
            scenario="privacy_policy",
            observed_value={"mode": mode, "policy_matched_phrases": [m[1] for m in policy_matches]},
            snippet=_extract_snippet(pp.visible_text, policy_matches[0][1]),
            timestamp=ts,
            relevance="Privacy policy provides explicit purpose-of-collection disclosures.",
            limitations=limitations,
        )
        evidence.append(ev)
        return CheckResult(
            check_id=check_id,
            check_type="purpose_disclosures",
            status=FindingStatus.PASS,
            summary=f"Purpose disclosures observed in privacy policy ({', '.join(m[1] for m in policy_matches)}).",
            evidence_ids=[ev.evidence_id],
            evidence=evidence,
            limitations=limitations,
            recommendation=None,
        )

    # Case 2: Collection-point inline disclosures found directly on landing-page forms
    if form_matches_list and any(m for _, m in form_matches_list):
        frm, m = next((f_item, matches) for f_item, matches in form_matches_list if matches)
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="form_field",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={
                "mode": mode,
                "form_fields_count": len(frm["fields"]),
                "inline_matched_phrases": [x[1] for x in m],
                "has_inline_privacy_link": frm["has_inline_privacy_link"],
            },
            snippet=frm["inline_text_snippet"][:280],
            timestamp=ts,
            relevance="Purpose disclosure text observed directly at a data collection form on the landing page.",
            limitations=limitations,
        )
        evidence.append(ev)
        status = FindingStatus.PASS if pp.status == PolicyDiscoveryStatus.FOUND_AND_EXTRACTED else FindingStatus.NEEDS_REVIEW
        return CheckResult(
            check_id=check_id,
            check_type="purpose_disclosures",
            status=status,
            summary="Collection-point purpose notice observed directly on landing-page form.",
            evidence_ids=[ev.evidence_id],
            evidence=evidence,
            limitations=limitations,
            recommendation=None if status == FindingStatus.PASS else recommendation,
        )

    # Case 3: Policy retrieval failed technically -> SCAN_ERROR
    if pp.status in (PolicyDiscoveryStatus.FOUND_BUT_FAILED, PolicyDiscoveryStatus.BLOCKED_SSRF):
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=pp.selected_url,
            scenario="privacy_policy",
            observed_value={"policy_status": pp.status.value, "error": pp.error},
            timestamp=ts,
            relevance="Privacy policy could not be fetched to verify purpose disclosures.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="purpose_disclosures",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Purpose disclosure check incomplete because policy fetch failed: {pp.error}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    # Case 4: Policy extracted, but no purpose disclosure detected (and no form-level purpose found)
    if pp.status == PolicyDiscoveryStatus.FOUND_AND_EXTRACTED and pp.visible_text.strip():
        purpose_label = (
            "specific purpose disclosure"
            if mode == "specific_purpose"
            else "purpose-awareness disclosure"
        )
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="notice_excerpt",
            source_url=pp.final_url or pp.selected_url,
            scenario="privacy_policy",
            observed_value={"mode": mode, "policy_matched_phrases": [m[1] for m in policy_matches]},
            snippet=pp.visible_text.strip()[:240],
            timestamp=ts,
            relevance=(
                f"No {purpose_label} was detected in the discovered privacy policy or scanned landing-page forms; "
                "absence of detected phrases requires human review rather than automatically establishing a breach."
            ),
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="purpose_disclosures",
            status=FindingStatus.NEEDS_REVIEW,
            summary=(
                f"No {purpose_label} was detected in the scanned collection interface or discovered privacy policy; "
                "human review is required."
            ),
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    # Case 5: Policy NOT_FOUND and PII forms exist without detected inline notices -> NEEDS_REVIEW (not automatic FAIL)
    if pii_forms:
        purpose_label = (
            "specific purpose disclosure"
            if mode == "specific_purpose"
            else "purpose-awareness disclosure"
        )
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="form_field",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={
                "mode": mode,
                "policy_status": pp.status.value,
                "pii_forms": pii_forms,
            },
            snippet=pii_forms[0]["inline_text_snippet"][:240],
            timestamp=ts,
            relevance=(
                f"Personal-data form(s) observed with no {purpose_label} detected in the scanned collection interface "
                "and no discoverable privacy policy link; human review is required to verify off-page or multi-step notices."
            ),
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="purpose_disclosures",
            status=FindingStatus.NEEDS_REVIEW,
            summary=(
                f"No {purpose_label} was detected in the scanned collection interface or discovered privacy policy; "
                "human review is required."
            ),
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    # No policy link AND no PII collection forms on landing page -> NOT_ASSESSED / NEEDS_REVIEW
    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="policy_link",
        source_url=initial.final_url or crawl.normalized_url,
        scenario="initial_visit",
        observed_value={"mode": mode, "policy_status": pp.status.value, "forms_detected": len(forms)},
        timestamp=ts,
        relevance="No privacy policy was retrieved and no personal-data collection forms were observed on the landing page.",
        limitations=limitations,
    )
    status = FindingStatus.NOT_ASSESSED if mode == "specific_purpose" else FindingStatus.NEEDS_REVIEW
    return CheckResult(
        check_id=check_id,
        check_type="purpose_disclosures",
        status=status,
        summary="No privacy policy or landing-page personal-data collection forms observed to evaluate purpose disclosures.",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=recommendation,
    )


def evaluate_rights_disclosures(
    crawl: CrawlResult,
    *,
    check_id: str,
    config: dict[str, Any],
    recommendation: str | None = None,
) -> CheckResult:
    """Evaluate published data subject right disclosures and contact channels (Sec 33 & 35)."""
    policy_text, early = _get_policy_content_or_non_pass(
        crawl, check_id, "rights_disclosures", recommendation
    )
    if early is not None:
        return early

    assert policy_text is not None
    ts = crawl.completed_at
    pp_url = crawl.privacy_policy.final_url or crawl.privacy_policy.selected_url
    topic = str(config.get("topic", "data_subject_right"))
    groups: list[list[str]] = config.get("groups", [])
    contact_signals: list[str] = config.get("contact_signals", [])

    topic_matches = _match_phrase_groups(policy_text, groups)
    lowered = _normalize_ws(policy_text).lower()
    matched_contacts = [sig for sig in contact_signals if sig.lower() in lowered]
    limitations = [
        "Automated inspection checks only for published rights statements and contact channels, not backend request fulfillment."
    ]

    if topic_matches and matched_contacts:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="notice_excerpt",
            source_url=pp_url,
            scenario="privacy_policy",
            observed_value={
                "topic": topic,
                "matched_phrases": [m[1] for m in topic_matches],
                "contact_signals": matched_contacts[:5],
            },
            snippet=_extract_snippet(policy_text, topic_matches[0][1]),
            timestamp=ts,
            relevance=f"Privacy policy states '{topic}' and provides a contact/request channel.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="rights_disclosures",
            status=FindingStatus.PASS,
            summary=f"Observed '{topic}' disclosure ({topic_matches[0][1]}) with contact mechanism.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    if topic_matches:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="notice_excerpt",
            source_url=pp_url,
            scenario="privacy_policy",
            observed_value={"topic": topic, "matched_phrases": [m[1] for m in topic_matches], "contact_signals": []},
            snippet=_extract_snippet(policy_text, topic_matches[0][1]),
            timestamp=ts,
            relevance=f"Privacy policy mentions '{topic}', but no clear request contact channel was detected.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="rights_disclosures",
            status=FindingStatus.NEEDS_REVIEW,
            summary=f"Mentioned '{topic}' ({topic_matches[0][1]}), but request channel was unclear.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="notice_excerpt",
        source_url=pp_url,
        scenario="privacy_policy",
        observed_value={"topic": topic, "matched_phrases": []},
        snippet=policy_text.strip()[:240],
        timestamp=ts,
        relevance=f"No '{topic}' disclosure detected in extracted privacy policy.",
        limitations=limitations,
    )
    return CheckResult(
        check_id=check_id,
        check_type="rights_disclosures",
        status=FindingStatus.FAIL,
        summary=f"Extracted privacy policy does not state '{topic}' disclosures.",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=recommendation,
    )


def evaluate_form_minimality(
    crawl: CrawlResult,
    *,
    check_id: str = "sec19_form_minimality",
    recommendation: str | None = None,
) -> CheckResult:
    """Collect visible form-field indicators for Section 19 (always capped at NEEDS_REVIEW/NOT_ASSESSED)."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Landing-page HTML unavailable to inspect collection forms.",
            limitations=["Technical crawl failure prevents inspecting form fields."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="form_minimality",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Form minimality inspection skipped: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    forms = extract_form_summaries(crawl.dom.html)
    limitations = [
        "Visible HTML form fields alone cannot determine whether requested data is necessary, relevant, or excessive."
    ]
    if not forms:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="form_field",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"forms_detected": 0},
            timestamp=ts,
            relevance="No HTML collection forms observed on the landing page.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="form_minimality",
            status=FindingStatus.NOT_ASSESSED,
            summary="No visible HTML forms detected on landing page.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    total_fields = sum(len(f["fields"]) for f in forms)
    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="form_field",
        source_url=initial.final_url or crawl.normalized_url,
        scenario="initial_visit",
        observed_value={"forms_detected": len(forms), "total_fields": total_fields, "forms": forms},
        timestamp=ts,
        relevance="Observed HTML form inputs on the landing page for Section 19 minimality review.",
        limitations=limitations,
    )
    return CheckResult(
        check_id=check_id,
        check_type="form_minimality",
        status=FindingStatus.NEEDS_REVIEW,
        summary=f"Observed {len(forms)} form(s) requesting {total_fields} visible field(s); human review needed to assess necessity.",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=recommendation,
    )


def evaluate_collection_sources(
    crawl: CrawlResult,
    *,
    check_id: str,
    config: dict[str, Any],
    recommendation: str | None = None,
) -> CheckResult:
    """Assess Section 21 direct-collection indicators without treating 3rd-party requests as indirect collection."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Landing-page crawl failed before collection-source indicators could be inspected.",
            limitations=["Technical crawl failure prevents inspecting collection sources."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="collection_sources",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Collection-source inspection skipped: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    forms = extract_form_summaries(crawl.dom.html)
    third_party_urls = [r.url for r in initial.requests if r.is_third_party][:25]
    pp = crawl.privacy_policy
    groups: list[list[str]] = config.get("groups", [])
    policy_matches = (
        _match_phrase_groups(pp.visible_text, groups)
        if pp.status == PolicyDiscoveryStatus.FOUND_AND_EXTRACTED and pp.visible_text.strip()
        else []
    )
    limitations = [
        "Third-party network requests are supporting context only and do not establish indirect personal-data collection.",
        "Whether indirect collection falls under Section 21(2) exceptions requires legal review.",
    ]

    if not forms and not policy_matches and not third_party_urls:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="form_field",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"direct_forms": 0, "policy_source_mentions": [], "third_party_request_count": 0},
            timestamp=ts,
            relevance="No direct collection forms, policy data-source statements, or third-party requests were observed.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="collection_sources",
            status=FindingStatus.NOT_ASSESSED,
            summary="No observable collection-source indicators detected on landing page.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="form_field" if forms else "notice_excerpt",
        source_url=pp.final_url if policy_matches else (initial.final_url or crawl.normalized_url),
        scenario="privacy_policy" if policy_matches else "initial_visit",
        observed_value={
            "direct_form_count": len(forms),
            "policy_source_phrases": [m[1] for m in policy_matches],
            "supporting_third_party_request_count": len(third_party_urls),
            "supporting_third_party_urls_sample": third_party_urls[:10],
        },
        snippet=_extract_snippet(pp.visible_text, policy_matches[0][1]) if policy_matches else None,
        timestamp=ts,
        relevance="Distinguishes direct form collection and policy source disclosures from supporting third-party network context.",
        limitations=limitations,
    )
    return CheckResult(
        check_id=check_id,
        check_type="collection_sources",
        status=FindingStatus.NEEDS_REVIEW,
        summary=(
            f"Observed {len(forms)} direct form(s), {len(policy_matches)} policy collection-source signal(s), "
            f"and {len(third_party_urls)} supporting third-party request(s); review required under Section 21."
        ),
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=recommendation,
    )


def evaluate_special_personal_data(
    crawl: CrawlResult,
    *,
    check_id: str = "sec37_special_category_indicators",
    recommendation: str | None = None,
) -> CheckResult:
    """Flag potential special-category data indicators for Section 37 (always NEEDS_REVIEW/NOT_ASSESSED)."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Landing-page crawl failed before special-category indicators could be inspected.",
            limitations=["Technical crawl failure prevents Section 37 indicator checks."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="special_personal_data",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Special-category data check skipped: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    forms = extract_form_summaries(crawl.dom.html)
    special_fields = [
        fld for frm in forms for fld in frm["fields"] if fld["category"] == "special_category"
    ]
    pp = crawl.privacy_policy
    policy_hits: list[str] = []
    if pp.status == PolicyDiscoveryStatus.FOUND_AND_EXTRACTED and pp.visible_text.strip():
        lowered_pp = _normalize_ws(pp.visible_text).lower()
        policy_hits = [kw for kw in _SPECIAL_DATA_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", lowered_pp)]

    limitations = [
        "Automated inspection only flags potential special-category indicators; it never concludes whether Section 37 processing is lawful or unlawful."
    ]

    if not forms and pp.status != PolicyDiscoveryStatus.FOUND_AND_EXTRACTED:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="form_field",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"special_form_fields": [], "policy_special_keywords": []},
            timestamp=ts,
            relevance="Neither forms nor privacy policy text were available to inspect for special-category indicators.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="special_personal_data",
            status=FindingStatus.NOT_ASSESSED,
            summary="No forms or privacy policy text available to inspect for special-category indicators.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    snippet = (
        _extract_snippet(pp.visible_text, policy_hits[0])
        if policy_hits and pp.visible_text
        else None
    )
    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="form_field" if special_fields else "notice_excerpt",
        source_url=pp.final_url if policy_hits else (initial.final_url or crawl.normalized_url),
        scenario="privacy_policy" if policy_hits else "initial_visit",
        observed_value={"special_form_fields": special_fields, "policy_special_keywords": policy_hits},
        snippet=snippet,
        timestamp=ts,
        relevance="Identifies possible Section 37 special personal data fields or policy references for human exemption review.",
        limitations=limitations,
    )
    if special_fields or policy_hits:
        return CheckResult(
            check_id=check_id,
            check_type="special_personal_data",
            status=FindingStatus.NEEDS_REVIEW,
            summary=(
                f"Detected potential special-category indicators "
                f"(form_fields={len(special_fields)}, policy_keywords={policy_hits}); "
                "verify Section 37 exemptions or explicit consent."
            ),
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    return CheckResult(
        check_id=check_id,
        check_type="special_personal_data",
        status=FindingStatus.NEEDS_REVIEW,
        summary="No special-category data indicators observed on landing-page forms or policy; confirm any authenticated flows manually.",
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=None,
    )


def evaluate_direct_marketing(
    crawl: CrawlResult,
    *,
    check_id: str,
    config: dict[str, Any],
    recommendation: str | None = None,
) -> CheckResult:
    """Evaluate Section 40 direct marketing opt-out disclosures and form marketing cues."""
    ts = crawl.completed_at
    initial = crawl.scenarios.get("initial_visit")
    if initial is None or initial.status != ScenarioStatus.COMPLETED:
        err = initial.error if initial and initial.error else "Initial visit did not complete."
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=crawl.normalized_url or crawl.input_target,
            scenario="initial_visit",
            observed_value={"error": err},
            timestamp=ts,
            relevance="Landing-page crawl failed before direct-marketing indicators could be inspected.",
            limitations=["Technical crawl failure prevents Section 40 inspection."],
        )
        return CheckResult(
            check_id=check_id,
            check_type="direct_marketing",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Direct-marketing check skipped: {err}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=ev.limitations,
            recommendation=recommendation,
        )

    pp = crawl.privacy_policy
    forms = extract_form_summaries(crawl.dom.html)
    marketing_fields = [
        fld for frm in forms for fld in frm["fields"] if fld["category"] == "marketing_opt_in"
    ]
    phrases: list[str] = config.get("opt_out_phrases", [])
    limitations = [
        "Automated scanning cannot determine whether a controller conducts off-site direct marketing or honours suppression lists."
    ]

    if pp.status in (PolicyDiscoveryStatus.FOUND_BUT_FAILED, PolicyDiscoveryStatus.BLOCKED_SSRF):
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="scan_error",
            source_url=pp.selected_url,
            scenario="privacy_policy",
            observed_value={"policy_status": pp.status.value, "error": pp.error},
            timestamp=ts,
            relevance="Policy fetch failed while checking direct-marketing opt-out disclosures.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="direct_marketing",
            status=FindingStatus.SCAN_ERROR,
            summary=f"Direct-marketing notice check failed due to policy fetch error: {pp.error}",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    matched_phrases: list[str] = []
    if pp.status == PolicyDiscoveryStatus.FOUND_AND_EXTRACTED and pp.visible_text.strip():
        lowered_pp = _normalize_ws(pp.visible_text).lower()
        matched_phrases = [p for p in phrases if p.lower() in lowered_pp]

    if matched_phrases:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="notice_excerpt",
            source_url=pp.final_url or pp.selected_url,
            scenario="privacy_policy",
            observed_value={"matched_opt_out_phrases": matched_phrases, "marketing_form_fields": marketing_fields},
            snippet=_extract_snippet(pp.visible_text, matched_phrases[0]),
            timestamp=ts,
            relevance="Privacy policy includes direct-marketing opt-out/unsubscribe disclosures.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="direct_marketing",
            status=FindingStatus.PASS,
            summary=f"Direct-marketing opt-out disclosure observed ({matched_phrases[0]}).",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=None,
        )

    if pp.status == PolicyDiscoveryStatus.NOT_FOUND and not marketing_fields:
        ev = EvidenceItem(
            evidence_id=f"{check_id}_ev_1",
            evidence_type="policy_link",
            source_url=initial.final_url or crawl.normalized_url,
            scenario="initial_visit",
            observed_value={"policy_status": pp.status.value, "marketing_form_fields": []},
            timestamp=ts,
            relevance="No privacy policy was retrieved and no marketing opt-in forms appeared on the landing page.",
            limitations=limitations,
        )
        return CheckResult(
            check_id=check_id,
            check_type="direct_marketing",
            status=FindingStatus.NOT_ASSESSED,
            summary="No privacy policy or marketing forms observed to evaluate direct-marketing opt-outs.",
            evidence_ids=[ev.evidence_id],
            evidence=[ev],
            limitations=limitations,
            recommendation=recommendation,
        )

    ev = EvidenceItem(
        evidence_id=f"{check_id}_ev_1",
        evidence_type="form_field" if marketing_fields else "notice_excerpt",
        source_url=pp.final_url if pp.visible_text else (initial.final_url or crawl.normalized_url),
        scenario="privacy_policy" if pp.visible_text else "initial_visit",
        observed_value={"matched_opt_out_phrases": [], "marketing_form_fields": marketing_fields},
        timestamp=ts,
        relevance="No direct-marketing opt-out disclosure was detected; confirm whether direct marketing is performed.",
        limitations=limitations,
    )
    return CheckResult(
        check_id=check_id,
        check_type="direct_marketing",
        status=FindingStatus.NEEDS_REVIEW,
        summary=(
            "Marketing/newsletter inputs detected without clear opt-out disclosure in retrieved notice."
            if marketing_fields
            else "No direct-marketing opt-out disclosure detected; verify whether direct marketing is conducted."
        ),
        evidence_ids=[ev.evidence_id],
        evidence=[ev],
        limitations=limitations,
        recommendation=recommendation,
    )

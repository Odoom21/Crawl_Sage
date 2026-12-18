/**
 * TypeScript definitions mirroring the CrawlSage FastAPI /audit response schema.
 * Keep strictly aligned with backend/checks/models.py and backend/scanners/models.py.
 */

export type FindingStatus =
  | "PASS"
  | "FAIL"
  | "NEEDS_REVIEW"
  | "NOT_ASSESSED"
  | "SCAN_ERROR"

export type ScanStatus = "completed" | "partial" | "failed"

export type AIStatus = "generated" | "disabled" | "unavailable" | "error"

export type AssessmentScope =
  | "automated_observable"
  | "partial_automated_needs_review"
  | "organizational_not_assessable"

export interface EvidenceItem {
  evidence_id: string
  evidence_type: string
  source_url?: string | null
  scenario: string
  observed_value?: unknown
  snippet?: string | null
  timestamp: string
  relevance: string
  limitations: string[]
}

export interface CheckResult {
  check_id: string
  check_type: string
  status: FindingStatus
  summary: string
  evidence_ids: string[]
  evidence: EvidenceItem[]
  limitations: string[]
  recommendation?: string | null
}

export interface RuleFinding {
  id: string
  section: string
  statutory_heading: string
  title: string
  description: string
  assessment_scope: AssessmentScope
  status: FindingStatus
  explanation: string
  checks: CheckResult[]
  evidence: EvidenceItem[]
  limitations: string[]
  recommendation?: string | null
  passed?: boolean | null
}

export interface AssessmentSummary {
  total_rules: number
  counts: Record<FindingStatus, number>
  scan_status: ScanStatus
  assessable_rules_evaluated: number
  incomplete_reason?: string | null
  disclaimer: string
}

export interface AIRuleExplanation {
  rule_id: string
  plain_language_explanation: string
  remediation_steps: string[]
  evidence_grounded_note: string
}

export interface AIExplanationResult {
  status: AIStatus
  provider: string
  model: string
  executive_summary: string
  priority_actions: string[]
  rule_explanations: AIRuleExplanation[]
  limitations_note: string
  error?: string | null
}

export interface CookieObservation {
  name: string
  domain: string
  path: string
  secure: boolean
  http_only: boolean
  same_site?: string | null
  expires?: number | null
  is_session: boolean
}

export interface TrackerObservation {
  url: string
  is_third_party: boolean
  matched_list: string
  matched_rule?: string | null
  reason: string
  was_blocked: boolean
}

export interface ConsentActionResult {
  target_action: "none" | "accept" | "reject"
  banner_detected: boolean
  status: string
  selected_text?: string | null
  banner_text_snippet?: string | null
  detail: string
}

export interface ScenarioComparison {
  baseline_label: string
  cookies_before_count: number
  cookies_after_count: number
  new_cookie_names: string[]
  requests_before_count: number
  requests_after_count: number
  new_request_urls: string[]
  new_tracker_urls: string[]
}

export interface ScenarioResult {
  name: string
  status: string
  isolated_context: boolean
  final_url?: string | null
  http_status?: number | null
  is_https: boolean
  cookies: CookieObservation[]
  total_requests_observed: number
  requests_truncated: boolean
  trackers: TrackerObservation[]
  tracker_note?: string
  consent_action: ConsentActionResult
  comparison?: ScenarioComparison | null
  error?: string | null
}

export interface PolicyDiscoveryResult {
  status: string
  selected_url?: string | null
  final_url?: string | null
  http_status?: number | null
  error?: string | null
}

export interface ScenariosPayload {
  normalized_url?: string
  started_at?: string
  completed_at?: string
  status?: ScanStatus
  initial_visit?: ScenarioResult | null
  accept_consent?: ScenarioResult | null
  reject_consent?: ScenarioResult | null
  privacy_policy?: PolicyDiscoveryResult | null
  limitations?: string[]
}

export interface AuditReport {
  site: string
  normalized_url?: string
  summary: AssessmentSummary
  findings: RuleFinding[]
  rules?: RuleFinding[]
  scenarios?: ScenariosPayload
  errors: string[]
  limitations?: string[]
  ai_explanation?: AIExplanationResult | null
}

export const FINDING_STATUS_ORDER: readonly FindingStatus[] = [
  "PASS",
  "FAIL",
  "NEEDS_REVIEW",
  "NOT_ASSESSED",
  "SCAN_ERROR",
] as const

export const FINDING_STATUS_DEFINITIONS: Record<
  FindingStatus,
  { label: string; description: string }
> = {
  PASS: {
    label: "PASS",
    description: "The available evidence satisfied the relevant automated check.",
  },
  FAIL: {
    label: "FAIL",
    description: "The available evidence triggered a defined failure condition.",
  },
  NEEDS_REVIEW: {
    label: "NEEDS_REVIEW",
    description:
      "The evidence is insufficient for a reliable automated conclusion and requires human review.",
  },
  NOT_ASSESSED: {
    label: "NOT_ASSESSED",
    description:
      "The rule could not be assessed from the available website evidence or is outside the automated assessment capability.",
  },
  SCAN_ERROR: {
    label: "SCAN_ERROR",
    description: "An error prevented the relevant assessment from being completed.",
  },
}

"use client"

import { useMemo, useState } from "react"
import {
  AlertCircle,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Cookie,
  FileText,
  Globe,
  Info,
  Scale,
  ShieldAlert,
  Sparkles,
} from "lucide-react"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { RuleDetails } from "@/components/rule-details"
import { StatusBadge } from "@/components/status-badge"
import {
  FINDING_STATUS_DEFINITIONS,
  FINDING_STATUS_ORDER,
  type AIExplanationResult,
  type AIRuleExplanation,
  type AuditReport,
  type FindingStatus,
  type ScanStatus,
  type ScenarioResult,
} from "@/lib/types"

interface AuditResultsProps {
  report: AuditReport
}

const SCAN_STATUS_LABELS: Record<ScanStatus, { label: string; badgeClass: string }> = {
  completed: {
    label: "Scan Completed",
    badgeClass:
      "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300",
  },
  partial: {
    label: "Partial Scan",
    badgeClass:
      "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300",
  },
  failed: {
    label: "Scan Failed",
    badgeClass:
      "border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950/60 dark:text-red-300",
  },
}

const STATUS_COUNT_CARD_STYLES: Record<FindingStatus, string> = {
  PASS: "border-emerald-200 bg-emerald-50/60 dark:border-emerald-900/60 dark:bg-emerald-950/20",
  FAIL: "border-red-200 bg-red-50/60 dark:border-red-900/60 dark:bg-red-950/20",
  NEEDS_REVIEW:
    "border-amber-200 bg-amber-50/60 dark:border-amber-900/60 dark:bg-amber-950/20",
  NOT_ASSESSED:
    "border-slate-200 bg-slate-50/80 dark:border-slate-800 dark:bg-slate-900/40",
  SCAN_ERROR:
    "border-purple-200 bg-purple-50/60 dark:border-purple-900/60 dark:bg-purple-950/20",
}

function ScenarioEvidencePanel({
  title,
  scenario,
}: {
  title: string
  scenario?: ScenarioResult | null
}) {
  const [showAllTrackers, setShowAllTrackers] = useState(false)

  if (!scenario) {
    return null
  }

  const cookies = Array.isArray(scenario.cookies) ? scenario.cookies : []
  const trackers = Array.isArray(scenario.trackers) ? scenario.trackers : []
  const visibleTrackers = showAllTrackers ? trackers : trackers.slice(0, 8)

  return (
    <div className="rounded-lg border border-border bg-background p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="font-serif text-sm font-semibold text-foreground">{title}</h4>
          {scenario.final_url && (
            <p className="text-xs text-muted-foreground break-all">{scenario.final_url}</p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className="font-mono text-xs">
            status: {scenario.status}
          </Badge>
          {typeof scenario.http_status === "number" && (
            <Badge variant="secondary" className="font-mono text-xs">
              HTTP {scenario.http_status}
            </Badge>
          )}
          <Badge variant="outline" className="font-mono text-xs">
            {scenario.is_https ? "HTTPS" : "Plaintext HTTP"}
          </Badge>
        </div>
      </div>

      {scenario.error && (
        <div className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          Scenario error: {scenario.error}
        </div>
      )}

      {/* Consent Interaction Summary */}
      {scenario.consent_action && (
        <div className="rounded-md bg-muted/40 p-3 text-xs space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-foreground">Consent Interface:</span>
            <Badge variant="outline" className="font-mono text-[11px]">
              {scenario.consent_action.banner_detected
                ? "Banner detected"
                : "No banner detected"}
            </Badge>
            <Badge variant="secondary" className="font-mono text-[11px]">
              action: {scenario.consent_action.status}
            </Badge>
            {scenario.consent_action.selected_text && (
              <span className="text-muted-foreground">
                Control: &ldquo;{scenario.consent_action.selected_text}&rdquo;
              </span>
            )}
          </div>
          <p className="text-muted-foreground">{scenario.consent_action.detail}</p>
        </div>
      )}

      {/* Scenario Comparison */}
      {scenario.comparison && (
        <div className="grid grid-cols-2 gap-2 rounded-md border border-border/70 p-3 text-xs sm:grid-cols-4">
          <div>
            <p className="text-muted-foreground">Cookies (Before / After)</p>
            <p className="font-mono font-semibold text-foreground">
              {scenario.comparison.cookies_before_count} &rarr;{" "}
              {scenario.comparison.cookies_after_count}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">Requests (Before / After)</p>
            <p className="font-mono font-semibold text-foreground">
              {scenario.comparison.requests_before_count} &rarr;{" "}
              {scenario.comparison.requests_after_count}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">New Cookies</p>
            <p className="font-mono font-semibold text-foreground">
              {scenario.comparison.new_cookie_names?.length ?? 0}
            </p>
          </div>
          <div>
            <p className="text-muted-foreground">New Tracker Matches</p>
            <p className="font-mono font-semibold text-foreground">
              {scenario.comparison.new_tracker_urls?.length ?? 0}
            </p>
          </div>
        </div>
      )}

      {/* Network & Tracker Summary */}
      <div className="space-y-2 text-xs">
        <div className="flex flex-wrap items-center gap-3 text-muted-foreground">
          <span>
            Observed network requests:{" "}
            <strong className="text-foreground">{scenario.total_requests_observed}</strong>
            {scenario.requests_truncated ? " (truncated at limit)" : ""}
          </span>
          <span>
            Filter-list matches:{" "}
            <strong className="text-foreground">{trackers.length}</strong>
          </span>
        </div>
        {scenario.tracker_note && (
          <p className="text-muted-foreground">{scenario.tracker_note}</p>
        )}

        {trackers.length > 0 && (
          <div className="space-y-1.5 pt-1">
            {visibleTrackers.map((tracker, idx) => (
              <div
                key={`${tracker.url}-${idx}`}
                className="rounded border border-border/60 bg-muted/20 px-2.5 py-2 space-y-0.5"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {tracker.matched_list}
                  </Badge>
                  <Badge variant="secondary" className="font-mono text-[10px]">
                    {tracker.is_third_party ? "Third-party" : "First-party"}
                  </Badge>
                  <span className="text-[11px] text-muted-foreground">
                    {tracker.was_blocked ? "Blocked" : "Observed (not blocked)"}
                  </span>
                </div>
                <p className="break-all font-mono text-[11px] text-foreground">{tracker.url}</p>
                <p className="text-[11px] text-muted-foreground">{tracker.reason}</p>
              </div>
            ))}
            {trackers.length > 8 && (
              <button
                type="button"
                onClick={() => setShowAllTrackers((prev) => !prev)}
                className="text-xs font-medium text-primary hover:underline"
              >
                {showAllTrackers
                  ? "Show fewer tracker observations"
                  : `Show all ${trackers.length} filter-list matches`}
              </button>
            )}
          </div>
        )}
      </div>

      {/* Cookies (Metadata only — never raw values) */}
      <div className="space-y-1.5">
        <p className="flex items-center gap-1.5 text-xs font-medium text-foreground">
          <Cookie className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
          Observed Cookies ({cookies.length}) — metadata only, values omitted
        </p>
        {cookies.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            No cookies observed in this isolated scenario.
          </p>
        ) : (
          <div className="overflow-x-auto rounded border border-border/70">
            <table className="w-full text-left text-xs">
              <thead className="bg-muted/50 text-muted-foreground">
                <tr>
                  <th className="px-2.5 py-1.5 font-medium">Name</th>
                  <th className="px-2.5 py-1.5 font-medium">Domain</th>
                  <th className="px-2.5 py-1.5 font-medium">Secure</th>
                  <th className="px-2.5 py-1.5 font-medium">HttpOnly</th>
                  <th className="px-2.5 py-1.5 font-medium">SameSite</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {cookies.map((cookie, idx) => (
                  <tr key={`${cookie.name}-${cookie.domain}-${idx}`}>
                    <td className="px-2.5 py-1.5 font-mono text-[11px] text-foreground">
                      {cookie.name}
                    </td>
                    <td className="px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground">
                      {cookie.domain}
                    </td>
                    <td className="px-2.5 py-1.5">{cookie.secure ? "Yes" : "No"}</td>
                    <td className="px-2.5 py-1.5">{cookie.http_only ? "Yes" : "No"}</td>
                    <td className="px-2.5 py-1.5 font-mono text-[11px]">
                      {cookie.same_site ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

function AIExplanationSection({
  ai,
  scanStatus,
}: {
  ai?: AIExplanationResult | null
  scanStatus: ScanStatus
}) {
  if (!ai) {
    return null
  }

  const scanIndependenceNote =
    scanStatus === "completed"
      ? "The deterministic website scan and Act 843 assessment below completed independently."
      : scanStatus === "partial"
        ? "The partial website scan and deterministic Act 843 assessment below remain unaffected by AI status."
        : "The website scan failed (see scan error details above); deterministic statuses reflect the failed scan independently of AI status."

  if (ai.status === "generated") {
    const priorityActions = Array.isArray(ai.priority_actions) ? ai.priority_actions : []
    return (
      <Card className="border-primary/30 bg-primary/[0.03]">
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 font-serif text-lg">
              <Sparkles className="h-5 w-5 text-primary" aria-hidden="true" />
              AI-Assisted Summary &amp; Remediation Guide
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="secondary" className="text-xs">
                AI-Assisted (Advisory)
              </Badge>
              {ai.model && (
                <Badge variant="outline" className="font-mono text-xs">
                  {ai.provider ? `${ai.provider}: ` : ""}
                  {ai.model}
                </Badge>
              )}
            </div>
          </div>
          <CardDescription>
            Generated solely from deterministic Act 843 findings. AI explanations clarify observed indicators and suggest fixes, but never decide or alter rule statuses.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          {ai.executive_summary && (
            <div className="space-y-1">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Executive Summary
              </h4>
              <p className="leading-relaxed text-foreground">{ai.executive_summary}</p>
            </div>
          )}

          {priorityActions.length > 0 && (
            <div className="space-y-1.5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Priority Remediation Actions
              </h4>
              <ol className="list-decimal pl-5 space-y-1 text-foreground">
                {priorityActions.map((action, idx) => (
                  <li key={idx}>{action}</li>
                ))}
              </ol>
            </div>
          )}

          {ai.limitations_note && (
            <p className="rounded-md bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
              {ai.limitations_note}
            </p>
          )}
        </CardContent>
      </Card>
    )
  }

  if (ai.status === "disabled") {
    return (
      <Alert>
        <Info className="h-4 w-4" aria-hidden="true" />
        <AlertTitle>AI Explanations Disabled</AlertTitle>
        <AlertDescription>
          AI-assisted explanations are currently disabled on the server. {scanIndependenceNote}
        </AlertDescription>
      </Alert>
    )
  }

  if (ai.status === "unavailable") {
    return (
      <Alert>
        <Info className="h-4 w-4" aria-hidden="true" />
        <AlertTitle>AI Explanations Temporarily Unavailable</AlertTitle>
        <AlertDescription>
          AI-assisted explanations could not be provided right now{ai.error ? ` (${ai.error})` : ""}. {scanIndependenceNote}
        </AlertDescription>
      </Alert>
    )
  }

  return (
    <Alert>
      <AlertTriangle className="h-4 w-4" aria-hidden="true" />
      <AlertTitle>AI Explanations Could Not Be Generated</AlertTitle>
      <AlertDescription>
        An error occurred while generating optional AI explanations{ai.error ? `: ${ai.error}` : "."} {scanIndependenceNote}
      </AlertDescription>
    </Alert>
  )
}

export function AuditResults({ report }: AuditResultsProps) {
  const [techOpen, setTechOpen] = useState(false)

  const findings = useMemo(
    () => (Array.isArray(report.findings) ? report.findings : report.rules ?? []),
    [report.findings, report.rules]
  )

  const aiByRuleId = useMemo(() => {
    const map = new Map<string, AIRuleExplanation>()
    if (
      report.ai_explanation?.status === "generated" &&
      Array.isArray(report.ai_explanation.rule_explanations)
    ) {
      for (const item of report.ai_explanation.rule_explanations) {
        if (item?.rule_id && !map.has(item.rule_id)) {
          map.set(item.rule_id, item)
        }
      }
    }
    return map
  }, [report.ai_explanation])

  const summary = report.summary
  const scanBadge = SCAN_STATUS_LABELS[summary.scan_status] ?? SCAN_STATUS_LABELS.partial
  const errors = Array.isArray(report.errors) ? report.errors : []
  const limitations = Array.isArray(report.limitations) ? report.limitations : []
  const targetDisplay = report.normalized_url || report.site

  return (
    <div className="space-y-6">
      {/* 1. Assessment Summary Card */}
      <Card>
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1 min-w-0">
              <CardTitle className="flex items-center gap-2 font-serif text-xl">
                <Globe className="h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
                <span className="break-all">{targetDisplay}</span>
              </CardTitle>
              <CardDescription>
                Assessed against {summary.total_rules} selected sections of Ghana&apos;s Data Protection Act, 2012 (Act 843) ({summary.assessable_rules_evaluated} rules evaluated with automated website indicators).
              </CardDescription>
            </div>
            <Badge variant="outline" className={`font-mono text-xs ${scanBadge.badgeClass}`}>
              {scanBadge.label}
            </Badge>
          </div>
        </CardHeader>

        <CardContent className="space-y-5">
          {/* Five Status Counts */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            {FINDING_STATUS_ORDER.map((statusKey) => {
              const count = summary.counts?.[statusKey] ?? 0
              return (
                <div
                  key={statusKey}
                  className={`rounded-lg border p-3 space-y-2 ${STATUS_COUNT_CARD_STYLES[statusKey]}`}
                >
                  <StatusBadge status={statusKey} />
                  <p className="font-mono text-2xl font-bold text-foreground">{count}</p>
                </div>
              )
            })}
          </div>

          {/* Plain-language Status Definitions */}
          <div className="rounded-lg border border-border/70 bg-muted/30 p-3.5 space-y-2">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              What Each Assessment Status Means
            </p>
            <dl className="grid gap-2 text-xs sm:grid-cols-2">
              {FINDING_STATUS_ORDER.map((statusKey) => {
                const def = FINDING_STATUS_DEFINITIONS[statusKey]
                return (
                  <div key={statusKey} className="space-y-0.5">
                    <dt className="font-mono font-semibold text-foreground">{def.label}</dt>
                    <dd className="text-muted-foreground">{def.description}</dd>
                  </div>
                )
              })}
            </dl>
          </div>

          {/* Incomplete Scan or Scan Errors Notice */}
          {(summary.incomplete_reason || errors.length > 0) && (
            <Alert variant="destructive">
              <AlertCircle className="h-4 w-4" aria-hidden="true" />
              <AlertTitle>Incomplete Scan or Technical Errors</AlertTitle>
              <AlertDescription className="space-y-1">
                {summary.incomplete_reason && <p>{summary.incomplete_reason}</p>}
                {errors.length > 0 && (
                  <ul className="list-disc pl-4 space-y-0.5">
                    {errors.map((err, idx) => (
                      <li key={idx}>{err}</li>
                    ))}
                  </ul>
                )}
              </AlertDescription>
            </Alert>
          )}
        </CardContent>
      </Card>

      {/* 2. Legal Scope Disclaimer */}
      <Alert className="border-amber-300/80 bg-amber-50/70 text-amber-950 dark:border-amber-800 dark:bg-amber-950/30 dark:text-amber-100">
        <Scale className="h-4 w-4" aria-hidden="true" />
        <AlertTitle>Scope &amp; Non-Certification Notice</AlertTitle>
        <AlertDescription className="space-y-1 text-xs leading-relaxed">
          <p>
            {summary.disclaimer ||
              "CrawlSage performs an automated, website-level inspection of publicly observable privacy and security indicators. It is not a legal audit and does not certify legal compliance with Ghana's Data Protection Act, 2012 (Act 843)."}
          </p>
          <p>
            Public website crawling cannot verify internal organisational policies, consent records, retention schedules, or data-subject handling workflows. Sections marked NEEDS REVIEW or NOT ASSESSED require manual legal and organisational verification.
          </p>
        </AlertDescription>
      </Alert>

      {/* 3. Optional Gemini AI Explanations */}
      <AIExplanationSection ai={report.ai_explanation} scanStatus={summary.scan_status} />

      {/* 4. Act 843 Rule Findings (15 Sections) */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 font-serif text-lg">
            <ShieldAlert className="h-5 w-5 text-primary" aria-hidden="true" />
            Act 843 Section Findings ({findings.length})
          </CardTitle>
          <CardDescription>
            Select any section below to inspect its deterministic check results, captured evidence, assessment limitations, and available AI guidance.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {findings.map((rule) => (
            <RuleDetails
              key={rule.id}
              rule={rule}
              aiStatus={report.ai_explanation?.status ?? null}
              aiExplanation={aiByRuleId.get(rule.id) ?? null}
              defaultOpen={rule.status === "FAIL" || rule.status === "SCAN_ERROR"}
            />
          ))}
        </CardContent>
      </Card>

      {/* 5. Technical Browser & Privacy Policy Observations */}
      {(report.scenarios || limitations.length > 0) && (
        <Collapsible
          open={techOpen}
          onOpenChange={setTechOpen}
          className="rounded-lg border border-border bg-card"
        >
          <CollapsibleTrigger asChild>
            <button
              type="button"
              className="flex w-full items-center justify-between gap-3 p-4 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 rounded-lg"
              aria-expanded={techOpen}
            >
              <div>
                <h3 className="font-serif text-base font-semibold text-foreground">
                  Raw Browser &amp; Network Observations
                </h3>
                <p className="text-xs text-muted-foreground">
                  Inspect privacy policy discovery, isolated consent scenario comparisons, filter-list matches, and cookie metadata.
                </p>
              </div>
              {techOpen ? (
                <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              ) : (
                <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              )}
            </button>
          </CollapsibleTrigger>

          <CollapsibleContent className="border-t border-border/70 p-4 space-y-4">
            {report.scenarios?.privacy_policy && (
              <div className="rounded-lg border border-border bg-background p-4 space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <FileText className="h-4 w-4 text-primary" aria-hidden="true" />
                  <span className="font-serif text-sm font-semibold text-foreground">
                    Privacy Policy Discovery
                  </span>
                  <Badge variant="outline" className="font-mono text-[11px]">
                    {report.scenarios.privacy_policy.status}
                  </Badge>
                  {typeof report.scenarios.privacy_policy.http_status === "number" && (
                    <Badge variant="secondary" className="font-mono text-[11px]">
                      HTTP {report.scenarios.privacy_policy.http_status}
                    </Badge>
                  )}
                </div>
                {report.scenarios.privacy_policy.selected_url && (
                  <p className="break-all text-muted-foreground">
                    <span className="font-medium text-foreground">Policy URL: </span>
                    {report.scenarios.privacy_policy.selected_url}
                  </p>
                )}
                {report.scenarios.privacy_policy.error && (
                  <p className="text-destructive">
                    {report.scenarios.privacy_policy.error}
                  </p>
                )}
              </div>
            )}

            <div className="space-y-3">
              <ScenarioEvidencePanel
                title="Scenario A — Initial Visit (No Consent Click)"
                scenario={report.scenarios?.initial_visit}
              />
              <ScenarioEvidencePanel
                title="Scenario B — Accept Consent Context"
                scenario={report.scenarios?.accept_consent}
              />
              <ScenarioEvidencePanel
                title="Scenario C — Reject Consent Context"
                scenario={report.scenarios?.reject_consent}
              />
            </div>

            {limitations.length > 0 && (
              <div className="rounded-lg border border-border/70 bg-muted/30 p-3.5 space-y-1.5">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Scan Technical Limitations
                </h4>
                <ul className="list-disc pl-4 text-xs text-muted-foreground space-y-1">
                  {limitations.map((lim, idx) => (
                    <li key={idx}>{lim}</li>
                  ))}
                </ul>
              </div>
            )}
          </CollapsibleContent>
        </Collapsible>
      )}
    </div>
  )
}

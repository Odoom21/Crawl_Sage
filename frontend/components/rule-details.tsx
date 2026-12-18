"use client"

import { useState } from "react"
import { ChevronDown, ChevronRight, Sparkles } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { StatusBadge } from "@/components/status-badge"
import type { AIRuleExplanation, AIStatus, AssessmentScope, RuleFinding } from "@/lib/types"

interface RuleDetailsProps {
  rule: RuleFinding
  aiExplanation?: AIRuleExplanation | null
  aiStatus?: AIStatus | null
  defaultOpen?: boolean
}

const SCOPE_LABELS: Record<AssessmentScope, string> = {
  automated_observable: "Automated observable check",
  partial_automated_needs_review: "Partial automated indicator (requires human review)",
  organizational_not_assessable: "Organisational control (outside website scan scope)",
}

function formatObservedValue(value: unknown): string | null {
  if (value === null || value === undefined) {
    return null
  }
  if (typeof value === "string") {
    return value
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value)
  }
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

export function RuleDetails({
  rule,
  aiExplanation = null,
  aiStatus = null,
  defaultOpen = false,
}: RuleDetailsProps) {
  const [isOpen, setIsOpen] = useState(defaultOpen)

  const checks = Array.isArray(rule.checks) ? rule.checks : []
  const evidence = Array.isArray(rule.evidence) ? rule.evidence : []
  const limitations = Array.isArray(rule.limitations) ? rule.limitations : []
  const showAI = aiStatus === "generated" && aiExplanation !== null
  const scopeLabel = SCOPE_LABELS[rule.assessment_scope] ?? rule.assessment_scope

  return (
    <Collapsible
      open={isOpen}
      onOpenChange={setIsOpen}
      className="rounded-lg border border-border bg-card transition-colors hover:border-border/80"
    >
      <CollapsibleTrigger asChild>
        <button
          type="button"
          className="flex w-full items-start justify-between gap-3 p-4 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 rounded-lg"
          aria-expanded={isOpen}
        >
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="font-mono text-xs">
                Section {rule.section}
              </Badge>
              <span className="font-mono text-xs text-muted-foreground">{rule.id}</span>
              {showAI && (
                <Badge
                  variant="secondary"
                  className="inline-flex items-center gap-1 text-[11px] font-medium"
                >
                  <Sparkles className="h-3 w-3" aria-hidden="true" />
                  AI Explanation
                </Badge>
              )}
            </div>
            <h3 className="font-serif text-base font-semibold leading-snug text-foreground">
              {rule.title}
            </h3>
            {rule.statutory_heading && rule.statutory_heading !== rule.title && (
              <p className="text-xs text-muted-foreground">
                Statutory heading: {rule.statutory_heading}
              </p>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2 pt-0.5">
            <StatusBadge status={rule.status} />
            {isOpen ? (
              <ChevronDown className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
            ) : (
              <ChevronRight className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
            )}
          </div>
        </button>
      </CollapsibleTrigger>

      <CollapsibleContent className="border-t border-border/70 px-4 pb-4 pt-3 space-y-4">
        {/* Statutory Context & Deterministic Assessment */}
        <div className="space-y-2 text-sm">
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">Assessment Scope:</span>
            <span>{scopeLabel}</span>
          </div>
          {rule.description && (
            <p className="text-muted-foreground leading-relaxed">{rule.description}</p>
          )}
          <div className="rounded-md bg-muted/40 p-3 space-y-1.5">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              Deterministic Assessment
            </p>
            <p className="text-sm leading-relaxed text-foreground">{rule.explanation}</p>
            {rule.recommendation && (
              <p className="pt-1 text-xs text-muted-foreground">
                <span className="font-semibold text-foreground">Suggested Action: </span>
                {rule.recommendation}
              </p>
            )}
          </div>
        </div>

        {/* Technical Subchecks */}
        {checks.length > 0 && (
          <div className="space-y-2">
            <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              Technical Subchecks ({checks.length})
            </h4>
            <div className="space-y-2">
              {checks.map((check) => {
                const checkLimitations = Array.isArray(check.limitations) ? check.limitations : []
                return (
                  <div
                    key={check.check_id}
                    className="rounded-md border border-border/70 bg-background p-3 space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium text-foreground">
                        {check.check_id}
                      </span>
                      <StatusBadge status={check.status} />
                    </div>
                    <p className="text-sm text-foreground">{check.summary}</p>
                    {check.recommendation && (
                      <p className="text-xs text-muted-foreground">
                        <span className="font-medium text-foreground">Remediation note: </span>
                        {check.recommendation}
                      </p>
                    )}
                    {checkLimitations.length > 0 && (
                      <ul className="list-disc pl-4 text-xs text-muted-foreground space-y-0.5">
                        {checkLimitations.map((lim, idx) => (
                          <li key={idx}>{lim}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        )}

        {/* Observed Evidence (rendered only when artifacts were captured) */}
        {evidence.length > 0 && (
          <div className="space-y-2">
            <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              Observed Evidence ({evidence.length})
            </h4>
            <div className="space-y-2">
              {evidence.map((item) => {
                const formattedValue = formatObservedValue(item.observed_value)
                const itemLimitations = Array.isArray(item.limitations) ? item.limitations : []
                return (
                  <div
                    key={item.evidence_id}
                    className="rounded-md border border-border/70 bg-muted/20 p-3 space-y-1.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="font-mono text-[11px]">
                        {item.evidence_type}
                      </Badge>
                      <Badge variant="secondary" className="font-mono text-[11px]">
                        scenario: {item.scenario}
                      </Badge>
                    </div>
                    <p className="text-sm text-foreground">{item.relevance}</p>
                    {item.source_url && (
                      <p className="break-all text-muted-foreground">
                        <span className="font-medium text-foreground">Source URL: </span>
                        {item.source_url}
                      </p>
                    )}
                    {formattedValue && (
                      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-muted/60 p-2 font-mono text-[11px] text-foreground">
                        {formattedValue}
                      </pre>
                    )}
                    {item.snippet && (
                      <p className="rounded border border-border/50 bg-background p-2 text-muted-foreground">
                        <span className="font-medium text-foreground">Excerpt: </span>
                        {item.snippet}
                      </p>
                    )}
                    {itemLimitations.length > 0 && (
                      <ul className="list-disc pl-4 text-muted-foreground space-y-0.5">
                        {itemLimitations.map((lim, idx) => (
                          <li key={idx}>{lim}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        )}

        {/* Limitations */}
        {limitations.length > 0 && (
          <div className="space-y-1.5">
            <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              Assessment Limitations
            </h4>
            <ul className="list-disc pl-4 text-xs text-muted-foreground space-y-1">
              {limitations.map((lim, idx) => (
                <li key={idx}>{lim}</li>
              ))}
            </ul>
          </div>
        )}

        {/* AI-Assisted Explanation & Remediation */}
        {showAI && aiExplanation && (
          <div className="rounded-md border border-primary/25 bg-primary/5 p-3.5 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <Sparkles className="h-4 w-4 text-primary" aria-hidden="true" />
                <h4 className="text-xs font-semibold uppercase tracking-wide text-primary">
                  AI-Assisted Explanation &amp; Remediation
                </h4>
              </div>
              <span className="text-[11px] text-muted-foreground">
                Advisory only — does not determine legal status
              </span>
            </div>

            {aiExplanation.plain_language_explanation && (
              <p className="text-sm leading-relaxed text-foreground">
                {aiExplanation.plain_language_explanation}
              </p>
            )}

            {aiExplanation.evidence_grounded_note && (
              <p className="text-xs text-muted-foreground">
                <span className="font-medium text-foreground">Why this observation matters: </span>
                {aiExplanation.evidence_grounded_note}
              </p>
            )}

            {Array.isArray(aiExplanation.remediation_steps) &&
              aiExplanation.remediation_steps.length > 0 && (
                <div className="space-y-1">
                  <p className="text-xs font-semibold text-foreground">Recommended Remediation Steps</p>
                  <ul className="list-disc pl-4 text-xs text-foreground space-y-1">
                    {aiExplanation.remediation_steps.map((step, idx) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ul>
                </div>
              )}
          </div>
        )}
      </CollapsibleContent>
    </Collapsible>
  )
}

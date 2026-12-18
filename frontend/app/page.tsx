"use client"

import { useEffect, useRef, useState } from "react"
import Image from "next/image"
import { AlertTriangle, CheckCircle2, Globe, Loader2, Shield } from "lucide-react"
import { AuditForm } from "@/components/audit-form"
import { AuditResults } from "@/components/audit-results"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { AuditClientError, runWebsiteAudit } from "@/lib/audit-client"
import type { AuditReport } from "@/lib/types"

const CLIENT_REQUEST_TIMEOUT_MS = 150_000

export default function HomePage() {
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null)
  const [isLoading, setIsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [elapsedTime, setElapsedTime] = useState(0)
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const abortControllerRef = useRef<AbortController | null>(null)

  const clearTimer = () => {
    if (timerRef.current) {
      clearInterval(timerRef.current)
      timerRef.current = null
    }
  }

  const handleAudit = async (targetUrl: string) => {
    if (isLoading) {
      return
    }

    setIsLoading(true)
    setError(null)
    setAuditReport(null)
    setElapsedTime(0)

    clearTimer()
    timerRef.current = setInterval(() => {
      setElapsedTime((prev) => prev + 1)
    }, 1000)

    const controller = new AbortController()
    abortControllerRef.current = controller
    const timeoutId = setTimeout(() => controller.abort(), CLIENT_REQUEST_TIMEOUT_MS)

    try {
      const report = await runWebsiteAudit(targetUrl, controller.signal)
      setAuditReport(report)
    } catch (err: unknown) {
      if (err instanceof AuditClientError) {
        setError(err.message)
      } else if (err instanceof Error && err.name === "AbortError") {
        setError(
          "The assessment request timed out before completion. Please try again or check that the backend is responsive."
        )
      } else {
        setError(err instanceof Error ? err.message : "An unexpected error occurred during the assessment.")
      }
    } finally {
      clearTimeout(timeoutId)
      abortControllerRef.current = null
      clearTimer()
      setIsLoading(false)
    }
  }

  useEffect(() => {
    return () => {
      clearTimer()
      abortControllerRef.current?.abort()
    }
  }, [])

  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="border-b border-border bg-card shadow-sm" role="banner" aria-label="Main site header">
        <div className="container mx-auto flex flex-col items-center justify-between gap-4 px-4 py-6 md:flex-row md:gap-6">
          <div className="flex w-full items-center justify-center gap-3 md:w-auto md:justify-start md:gap-4">
            <Image
              src="/IMG-20250818-WA0004.jpg"
              alt="CrawlSage Logo"
              className="h-12 w-12 rounded-full border border-border object-cover shadow"
              style={{ maxWidth: "3rem", maxHeight: "3rem" }}
              priority
              width={48}
              height={48}
            />
            <div className="flex flex-col items-center md:items-start">
              <h1 className="font-sans text-center text-xl font-bold tracking-tight text-foreground md:text-left md:text-2xl">
                CrawlSage
              </h1>
              <p className="mt-1 font-sans text-center text-sm text-muted-foreground md:text-left">
                Observable Website Privacy Assessment for Ghana&apos;s Data Protection Act, 2012 (Act 843)
              </p>
            </div>
          </div>
          <div className="mt-2 flex min-w-[110px] flex-row items-center gap-2 md:mt-0 md:flex-col md:items-end md:gap-1">
            <span className="rounded-full bg-chart-5/10 px-3 py-0.5 text-xs font-semibold text-chart-5">
              Prototype
            </span>
            <span className="text-xs text-muted-foreground">FastAPI &amp; Next.js</span>
          </div>
        </div>
      </header>

      <main className="container mx-auto max-w-6xl px-4 py-8">
        {/* URL Input Section */}
        <div className="mb-8">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 font-sans">
                <Globe className="h-5 w-5 text-accent" aria-hidden="true" />
                Website Privacy Assessment
              </CardTitle>
              <CardDescription className="font-serif">
                Inspect publicly observable website privacy practices and security indicators against 15 selected sections of Ghana&apos;s Data Protection Act, 2012 (Act 843). Automated checks identify technical evidence and areas needing human review, and do not certify legal compliance.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <AuditForm onSubmit={handleAudit} isLoading={isLoading} />
            </CardContent>
          </Card>
        </div>

        {/* Loading State */}
        {isLoading && (
          <Card className="mb-8" aria-live="polite">
            <CardContent className="py-8">
              <div className="flex flex-col items-center gap-4 text-center">
                <Loader2 className="h-8 w-8 animate-spin text-accent" aria-hidden="true" />
                <div className="space-y-1">
                  <h2 className="font-sans font-semibold">Running Privacy Assessment</h2>
                  <p className="font-serif text-sm text-muted-foreground">
                    Capturing isolated initial, accept, and reject consent scenarios, cookies, requests, and privacy policy disclosures...
                  </p>
                  <div className="pt-1 font-mono text-xs text-muted-foreground">
                    Elapsed time: {elapsedTime}s
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Error State */}
        {error && (
          <Alert variant="destructive" className="mb-8" role="alert">
            <AlertTriangle className="h-4 w-4" aria-hidden="true" />
            <AlertTitle>Assessment Failed</AlertTitle>
            <AlertDescription className="space-y-1 font-serif">
              <p>{error}</p>
              <p className="text-xs opacity-80">Elapsed time: {elapsedTime}s</p>
            </AlertDescription>
          </Alert>
        )}

        {/* Results */}
        {auditReport && (
          <div className="space-y-4">
            <div className="text-sm text-muted-foreground">
              Assessment completed in <span className="font-mono">{elapsedTime}s</span>
            </div>
            <AuditResults report={auditReport} />
          </div>
        )}

        {/* Overview Before First Run */}
        {!auditReport && !isLoading && (
          <div className="grid gap-6 md:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="font-sans">What CrawlSage Observes</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 font-serif">
                <div className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-chart-5" aria-hidden="true" />
                  <div>
                    <p className="font-medium">Privacy Policy &amp; Collection Notices</p>
                    <p className="text-sm text-muted-foreground">
                      Checks discoverable privacy notices and form-level purpose disclosures.
                    </p>
                  </div>
                </div>
                <div className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-chart-5" aria-hidden="true" />
                  <div>
                    <p className="font-medium">Isolated Consent Scenarios</p>
                    <p className="text-sm text-muted-foreground">
                      Compares cookies and network requests across initial visit, accept, and reject browser contexts.
                    </p>
                  </div>
                </div>
                <div className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-chart-5" aria-hidden="true" />
                  <div>
                    <p className="font-medium">Technical Security Indicators</p>
                    <p className="text-sm text-muted-foreground">
                      Inspects HTTPS usage, response security headers, and cookie security flags (values omitted).
                    </p>
                  </div>
                </div>
                <div className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-chart-5" aria-hidden="true" />
                  <div>
                    <p className="font-medium">Data Subject Rights Indicators</p>
                    <p className="text-sm text-muted-foreground">
                      Looks for observable correction, access, and direct-marketing objection notices.
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="font-sans">Assessment Methodology</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 font-serif">
                <div className="flex items-start gap-3">
                  <Shield className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden="true" />
                  <div>
                    <p className="font-medium">Ghana Act 843 (15 Selected Sections)</p>
                    <p className="text-sm text-muted-foreground">
                      Covers Sections 17, 18, 19, 20, 21, 22, 23, 26, 28, 30, 31, 33, 35, 37, and 40 with transparent status categories.
                    </p>
                  </div>
                </div>
                <div className="flex items-start gap-3">
                  <Shield className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden="true" />
                  <div>
                    <p className="font-medium">Deterministic Rules &amp; Optional AI</p>
                    <p className="text-sm text-muted-foreground">
                      Rule statuses are computed deterministically. Optional Gemini AI explanations clarify findings without altering outcomes.
                    </p>
                  </div>
                </div>
                <div className="flex items-start gap-3">
                  <Shield className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden="true" />
                  <div>
                    <p className="font-medium">Clear Assessment Boundaries</p>
                    <p className="text-sm text-muted-foreground">
                      Technical scan errors never turn into legal failures, and internal organisational practices remain marked for review or unassessed.
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        )}
      </main>
    </div>
  )
}

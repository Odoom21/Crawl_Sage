import type { AuditReport } from "@/lib/types"

export class AuditClientError extends Error {
  readonly status: number
  readonly isTimeout: boolean

  constructor(message: string, status = 500, isTimeout = false) {
    super(message)
    this.name = "AuditClientError"
    this.status = status
    this.isTimeout = isTimeout
  }
}

export async function runWebsiteAudit(
  domain: string,
  signal?: AbortSignal
): Promise<AuditReport> {
  let response: Response
  try {
    response = await fetch("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain }),
      signal,
    })
  } catch (err: unknown) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new AuditClientError(
        "The assessment timed out before the server responded. Please try again.",
        504,
        true
      )
    }
    throw new AuditClientError(
      err instanceof Error ? err.message : "Network error while contacting the assessment API.",
      503
    )
  }

  let payload: unknown = null
  try {
    payload = await response.json()
  } catch {
    payload = null
  }

  if (!response.ok) {
    const errMsg =
      payload &&
      typeof payload === "object" &&
      "error" in payload &&
      typeof (payload as { error?: unknown }).error === "string"
        ? (payload as { error: string }).error
        : `Assessment request failed (HTTP ${response.status}).`

    throw new AuditClientError(errMsg, response.status, response.status === 504)
  }

  if (!payload || typeof payload !== "object") {
    throw new AuditClientError("Received an empty or invalid assessment response.", 502)
  }

  const report = payload as Partial<AuditReport>
  const findings = Array.isArray(report.findings)
    ? report.findings
    : Array.isArray(report.rules)
      ? report.rules
      : null

  if (!report.site || !report.summary || !findings) {
    throw new AuditClientError(
      "Assessment response is missing required summary or findings fields.",
      502
    )
  }

  return {
    ...report,
    site: report.site,
    summary: report.summary,
    findings,
    errors: Array.isArray(report.errors) ? report.errors : [],
  }
}

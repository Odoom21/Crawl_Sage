import { NextRequest, NextResponse } from "next/server"

const DEFAULT_BACKEND_URL = "http://127.0.0.1:8000"
const BACKEND_TIMEOUT_MS = 120_000

function resolveBackendUrl(): string {
  const configured = process.env.BACKEND_URL?.trim() || DEFAULT_BACKEND_URL
  const parsed = new URL(configured)
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Invalid BACKEND_URL protocol")
  }
  return parsed.toString().replace(/\/+$/, "")
}

function extractBackendErrorDetail(payload: unknown): string | null {
  if (!payload || typeof payload !== "object") {
    return null
  }
  const record = payload as Record<string, unknown>
  if (typeof record.error === "string" && record.error.trim()) {
    return record.error.trim()
  }
  if (typeof record.detail === "string" && record.detail.trim()) {
    return record.detail.trim()
  }
  if (Array.isArray(record.detail) && record.detail.length > 0) {
    const first = record.detail[0]
    if (first && typeof first === "object" && "msg" in first) {
      const msg = (first as { msg?: unknown }).msg
      if (typeof msg === "string" && msg.trim()) {
        return msg.trim()
      }
    }
  }
  return null
}

export async function POST(request: NextRequest) {
  let rawDomain = ""
  try {
    const body = (await request.json()) as { domain?: unknown }
    if (typeof body?.domain !== "string" || !body.domain.trim()) {
      return NextResponse.json(
        { error: "A website domain or URL is required." },
        { status: 400 }
      )
    }
    rawDomain = body.domain.trim()
  } catch {
    return NextResponse.json(
      { error: "Invalid request payload. Expected JSON with a 'domain' field." },
      { status: 400 }
    )
  }

  let backendUrl: string
  try {
    backendUrl = resolveBackendUrl()
  } catch {
    console.error("Invalid BACKEND_URL server configuration.")
    return NextResponse.json(
      { error: "Server configuration error: backend URL is invalid." },
      { status: 500 }
    )
  }

  const controller = new AbortController()
  const timeoutId = setTimeout(() => controller.abort(), BACKEND_TIMEOUT_MS)

  try {
    const response = await fetch(`${backendUrl}/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ domain: rawDomain }),
      signal: controller.signal,
      cache: "no-store",
    })

    const rawText = await response.text()
    let parsed: unknown = null
    if (rawText) {
      try {
        parsed = JSON.parse(rawText)
      } catch {
        parsed = null
      }
    }

    if (!response.ok) {
      const backendMsg = extractBackendErrorDetail(parsed)
      if (response.status === 400 || response.status === 422) {
        return NextResponse.json(
          { error: backendMsg || "The submitted URL or domain is not valid for scanning." },
          { status: 400 }
        )
      }
      return NextResponse.json(
        {
          error:
            backendMsg ||
            `Assessment backend returned an unexpected error (HTTP ${response.status}).`,
        },
        { status: response.status >= 500 ? 502 : response.status }
      )
    }

    if (!parsed || typeof parsed !== "object") {
      return NextResponse.json(
        { error: "Assessment backend returned an invalid response format." },
        { status: 502 }
      )
    }

    return NextResponse.json(parsed, { status: 200 })
  } catch (error: unknown) {
    if (error instanceof Error && error.name === "AbortError") {
      return NextResponse.json(
        { error: "Assessment timed out while waiting for the backend scanner." },
        { status: 504 }
      )
    }

    return NextResponse.json(
      {
        error:
          "Could not connect to the CrawlSage assessment backend. Verify that the FastAPI server is running.",
      },
      { status: 503 }
    )
  } finally {
    clearTimeout(timeoutId)
  }
}

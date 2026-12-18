"use client"

import type React from "react"
import { useState } from "react"
import { AlertCircle, Loader2, Search } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"

interface AuditFormProps {
  onSubmit: (targetUrl: string) => void
  isLoading: boolean
}

function validateTargetInput(rawValue: string): { valid: true; normalizedInput: string } | { valid: false; error: string } {
  const trimmed = rawValue.trim()
  if (!trimmed) {
    return { valid: false, error: "Please enter a website URL or domain (for example, https://example.com)." }
  }

  if (/\s/.test(trimmed)) {
    return { valid: false, error: "Website URL cannot contain spaces." }
  }

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    return { valid: false, error: "Only http:// and https:// website URLs are supported." }
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`

  try {
    const parsed = new URL(candidate)
    if (parsed.username || parsed.password) {
      return { valid: false, error: "URLs with embedded username or password credentials are not allowed." }
    }
    if (!parsed.hostname || (!parsed.hostname.includes(".") && parsed.hostname !== "localhost")) {
      return { valid: false, error: "Please enter a valid website domain or URL (for example, https://example.com)." }
    }
  } catch {
    return { valid: false, error: "Please enter a valid website domain or URL (for example, https://example.com)." }
  }

  return { valid: true, normalizedInput: trimmed }
}

export function AuditForm({ onSubmit, isLoading }: AuditFormProps) {
  const [target, setTarget] = useState("")
  const [validationError, setValidationError] = useState<string | null>(null)

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (isLoading) {
      return
    }

    const result = validateTargetInput(target)
    if (!result.valid) {
      setValidationError(result.error)
      return
    }

    setValidationError(null)
    onSubmit(result.normalizedInput)
  }

  const errorId = validationError ? "audit-target-error" : undefined

  return (
    <form onSubmit={handleSubmit} className="space-y-3" noValidate>
      <div className="space-y-2">
        <Label htmlFor="audit-target" className="font-serif text-sm font-medium">
          Website URL or Domain
        </Label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            id="audit-target"
            name="domain"
            type="url"
            inputMode="url"
            autoComplete="url"
            placeholder="https://example.com or example.com"
            value={target}
            onChange={(e) => {
              setTarget(e.target.value)
              if (validationError) {
                setValidationError(null)
              }
            }}
            disabled={isLoading}
            aria-invalid={Boolean(validationError)}
            aria-describedby={errorId ? `${errorId} audit-target-hint` : "audit-target-hint"}
            className="flex-1"
          />
          <Button
            type="submit"
            disabled={isLoading}
            aria-busy={isLoading}
            className="w-full sm:w-auto sm:min-w-44"
          >
            {isLoading ? (
              <>
                <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />
                Assessing...
              </>
            ) : (
              <>
                <Search className="mr-2 h-4 w-4" aria-hidden="true" />
                Assess Website
              </>
            )}
          </Button>
        </div>
        <p id="audit-target-hint" className="text-xs text-muted-foreground">
          Assesses publicly observable homepage, cookie, network request, and privacy policy indicators against 15 sections of Ghana&apos;s Act 843.
        </p>
      </div>

      {validationError && (
        <div
          id="audit-target-error"
          role="alert"
          className="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive"
        >
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{validationError}</span>
        </div>
      )}
    </form>
  )
}

import { AlertOctagon, AlertTriangle, CheckCircle2, MinusCircle, XCircle } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import type { FindingStatus } from "@/lib/types"
import { cn } from "@/lib/utils"

interface StatusBadgeProps {
  status: FindingStatus
  className?: string
  showIcon?: boolean
}

const STATUS_META: Record<
  FindingStatus,
  {
    label: string
    classes: string
    Icon: typeof CheckCircle2
  }
> = {
  PASS: {
    label: "PASS",
    classes: "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300",
    Icon: CheckCircle2,
  },
  FAIL: {
    label: "FAIL",
    classes: "border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950/60 dark:text-red-300",
    Icon: XCircle,
  },
  NEEDS_REVIEW: {
    label: "NEEDS REVIEW",
    classes: "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300",
    Icon: AlertTriangle,
  },
  NOT_ASSESSED: {
    label: "NOT ASSESSED",
    classes: "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300",
    Icon: MinusCircle,
  },
  SCAN_ERROR: {
    label: "SCAN ERROR",
    classes: "border-purple-300 bg-purple-50 text-purple-800 dark:border-purple-800 dark:bg-purple-950/60 dark:text-purple-300",
    Icon: AlertOctagon,
  },
}

export function StatusBadge({ status, className, showIcon = true }: StatusBadgeProps) {
  const meta = STATUS_META[status] ?? STATUS_META.NEEDS_REVIEW
  const Icon = meta.Icon

  return (
    <Badge
      variant="outline"
      className={cn("inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold tracking-wide", meta.classes, className)}
    >
      {showIcon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
      <span>{meta.label}</span>
    </Badge>
  )
}

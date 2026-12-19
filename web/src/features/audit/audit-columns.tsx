import type { ColumnDef } from "@tanstack/react-table"
import { ChevronRight } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import type { AuditEntry } from "@/lib/api"
import {
  formatDateTime,
  formatLatency,
  formatShortTime,
  getDecisionBadgeProps,
  getRouteTierLabelKey,
} from "@/lib/format"
import { translate, type Locale } from "@/lib/i18n"
import { cn } from "@/lib/utils"

export function getAuditColumnLabels(locale: Locale): Record<string, string> {
  return {
    occurred_at: translate(locale, "audit.colTime"),
    platform_id: translate(locale, "audit.colPlatform"),
    request: translate(locale, "audit.colRequest"),
    actor: translate(locale, "audit.colActor"),
    route_tier: translate(locale, "audit.colRouteTier"),
    decision: translate(locale, "audit.colDecisionHeader"),
    client_ip: translate(locale, "audit.colClientIp"),
    latency_ms: translate(locale, "audit.colLatency"),
  }
}

export function createAuditColumns(
  locale: Locale,
  onInspect: (entry: AuditEntry) => void
): ColumnDef<AuditEntry>[] {
  return [
    {
      id: "occurred_at",
      accessorKey: "occurred_at",
      header: translate(locale, "audit.colTime"),
      cell: ({ row }) => (
        <Tooltip>
          <TooltipTrigger asChild>
            <span className="cursor-default whitespace-nowrap font-mono text-xs text-muted-foreground tabular-nums">
              {formatShortTime(row.original.occurred_at, locale)}
            </span>
          </TooltipTrigger>
          <TooltipContent className="font-mono tabular-nums">
            {formatDateTime(row.original.occurred_at, locale)}
          </TooltipContent>
        </Tooltip>
      ),
    },
    {
      id: "platform_id",
      accessorKey: "platform_id",
      header: translate(locale, "audit.colPlatform"),
      cell: ({ row }) => (
        <span className="font-mono text-xs text-muted-foreground">
          {row.original.platform_id || "—"}
        </span>
      ),
    },
    {
      id: "request",
      header: translate(locale, "audit.colRequest"),
      enableHiding: false,
      cell: ({ row }) => {
        const ev = row.original
        const method = (ev.http_method || "TCP").toUpperCase()
        return (
          <div className="flex min-w-0 max-w-xs flex-col gap-0.5 xl:max-w-sm">
            <div className="flex items-center gap-2 font-mono text-xs">
              <span
                className={cn(
                  "shrink-0 font-medium",
                  method === "DELETE"
                    ? "text-destructive"
                    : "text-muted-foreground"
                )}
              >
                {method}
              </span>
              <span className="truncate font-medium">
                {ev.target_host}
                {ev.target_port !== 443 ? `:${ev.target_port}` : ""}
              </span>
            </div>
            {ev.http_path && (
              <p className="truncate font-mono text-xs text-muted-foreground">
                {ev.http_path}
                {ev.mcp_method && (
                  <span className="ml-1.5 text-foreground/80">
                    [{ev.mcp_method}
                    {ev.mcp_tool ? `:${ev.mcp_tool}` : ""}]
                  </span>
                )}
              </p>
            )}
            {!ev.http_path && ev.mcp_method && (
              <p className="truncate font-mono text-xs text-foreground/80">
                [{ev.mcp_method}
                {ev.mcp_tool ? `:${ev.mcp_tool}` : ""}]
              </p>
            )}
          </div>
        )
      },
    },
    {
      id: "actor",
      header: translate(locale, "audit.colActor"),
      cell: ({ row }) => (
        <span className="block max-w-44 truncate text-xs text-muted-foreground">
          {row.original.user_email}
        </span>
      ),
    },
    {
      id: "route_tier",
      accessorKey: "route_tier",
      header: translate(locale, "audit.colRouteTier"),
      cell: ({ row }) => {
        const tier = row.original.route_tier
        const labelKey = getRouteTierLabelKey(tier)
        return (
          <span className="text-xs text-muted-foreground">
            {labelKey ? translate(locale, labelKey) : tier}
          </span>
        )
      },
    },
    {
      id: "decision",
      accessorKey: "decision",
      header: translate(locale, "audit.colDecisionHeader"),
      enableHiding: false,
      cell: ({ row }) => {
        const { variant, labelKey } = getDecisionBadgeProps(
          row.original.decision
        )
        const statusCode = row.original.status_code
        return (
          <div className="flex items-center gap-2">
            <Badge variant={variant}>
              {labelKey ? translate(locale, labelKey) : row.original.decision}
            </Badge>
            {statusCode != null && (
              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                {statusCode}
              </span>
            )}
          </div>
        )
      },
    },
    {
      id: "client_ip",
      accessorKey: "client_ip",
      header: translate(locale, "audit.colClientIp"),
      cell: ({ row }) => (
        <span className="font-mono text-xs text-muted-foreground tabular-nums">
          {row.original.client_ip}
        </span>
      ),
    },
    {
      id: "latency_ms",
      accessorKey: "latency_ms",
      header: () => (
        <div className="text-right">
          {translate(locale, "audit.colLatency")}
        </div>
      ),
      cell: ({ row }) => (
        <div className="text-right font-mono text-xs text-muted-foreground tabular-nums">
          {formatLatency(row.original.latency_ms)}
        </div>
      ),
    },
    {
      id: "actions",
      enableHiding: false,
      header: () => (
        <span className="sr-only">{translate(locale, "audit.colDetail")}</span>
      ),
      cell: ({ row }) => (
        <div className="flex justify-end">
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            aria-label={translate(locale, "audit.inspectAria", {
              id: row.original.id,
            })}
            onClick={(e) => {
              e.stopPropagation()
              onInspect(row.original)
            }}
          >
            <ChevronRight />
          </Button>
        </div>
      ),
    },
  ]
}

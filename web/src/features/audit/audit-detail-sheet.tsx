import {
  Ban,
  Blocks,
  Check,
  Copy,
  Filter,
  Globe,
  Network,
  Play,
  ShieldAlert,
  ShieldPlus,
  User,
} from "lucide-react"
import { useState, type ReactNode } from "react"
import { toast } from "sonner"
import { Alert, AlertDescription } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { ScrollArea } from "@/components/ui/scroll-area"
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { Spinner } from "@/components/ui/spinner"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { useRevokeSessionMutation } from "@/hooks/use-console-queries"
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard"
import { getErrorMessage, type AuditEntry } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import {
  formatDateTime,
  formatLatency,
  getDecisionBadgeProps,
  getRouteTierLabelKey,
} from "@/lib/format"
import { useI18n } from "@/lib/i18n"
import { cn } from "@/lib/utils"

interface AuditDetailSheetProps {
  event: AuditEntry | null
  onClose: () => void
  onQuickFilter?: (filter: {
    profile?: string
    platform?: string
    search?: string
  }) => void
  onTestInSimulator?: (event: AuditEntry, openAllowRule?: boolean) => void
}

interface MetadataRow {
  key: string
  label: string
  content: ReactNode
  mono?: boolean
  span2?: boolean
  copyValue?: string
  copyLabel?: string
}

export function AuditDetailSheet({
  event,
  onClose,
  onQuickFilter,
  onTestInSimulator,
}: AuditDetailSheetProps) {
  const { session } = useAuth()
  const { locale, t } = useI18n()
  const { copiedKey, copy } = useCopyToClipboard()
  const [confirmRevoke, setConfirmRevoke] = useState(false)
  const revokeSession = useRevokeSessionMutation()
  const isAdmin = Boolean(session?.context.admin)

  const mcpTag = event?.mcp_method
    ? ` [${event.mcp_method}${event.mcp_tool ? `:${event.mcp_tool}` : ""}]`
    : ""
  const requestLine = event
    ? `${(event.http_method ?? "TCP").toUpperCase()} ${event.target_host}${event.target_port !== 443 ? `:${event.target_port}` : ""}${event.http_path ?? ""}${mcpTag}`
    : ""

  async function handleRevokeSession() {
    if (!event) return
    try {
      await revokeSession.mutateAsync(event.session_id)
      toast.success(t("auditDetail.toastRevoked", { id: event.session_id }))
      setConfirmRevoke(false)
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const decisionBadge = event ? getDecisionBadgeProps(event.decision) : null
  const routeTierKey = event ? getRouteTierLabelKey(event.route_tier) : null

  const metadataRows: MetadataRow[] = event
    ? [
        {
          key: "user-email",
          label: t("auditDetail.userEmail"),
          content: event.user_email,
          span2: true,
          copyValue: event.user_email,
          copyLabel: t("auditDetail.copyLabel", {
            label: t("auditDetail.userEmail"),
          }),
        },
        {
          key: "platform",
          label: t("auditDetail.platform"),
          content: event.platform_id || "—",
          mono: true,
        },
        {
          key: "profile",
          label: t("auditDetail.profile"),
          content: event.profile_name,
          mono: true,
        },
        {
          key: "route-tier",
          label: t("auditDetail.routeTier"),
          content: routeTierKey ? t(routeTierKey) : event.route_tier,
        },
        ...(event.mcp_method
          ? [
              {
                key: "mcp-method",
                label: t("auditDetail.mcpMethod"),
                content: event.mcp_method,
                mono: true,
              },
            ]
          : []),
        ...(event.mcp_tool
          ? [
              {
                key: "mcp-tool",
                label: t("auditDetail.mcpTool"),
                content: event.mcp_tool,
                mono: true,
              },
            ]
          : []),
        {
          key: "latency",
          label: t("auditDetail.latency"),
          content: formatLatency(event.latency_ms),
          mono: true,
        },
        {
          key: "client-ip",
          label: t("auditDetail.clientIp"),
          content: event.client_ip,
          mono: true,
          copyValue: event.client_ip,
          copyLabel: t("auditDetail.copyLabel", {
            label: t("auditDetail.clientIp"),
          }),
        },
        {
          key: "session-id",
          label: t("auditDetail.sessionId"),
          content: event.session_id,
          mono: true,
          copyValue: event.session_id,
          copyLabel: t("auditDetail.copyLabel", {
            label: t("auditDetail.sessionId"),
          }),
        },
      ]
    : []

  return (
    <>
      <Sheet open={Boolean(event)} onOpenChange={(open) => !open && onClose()}>
        <SheetContent
          onOpenAutoFocus={(e) => e.preventDefault()}
          className="flex w-full flex-col gap-0 p-0 sm:max-w-md"
        >
          {event && decisionBadge && (
            <>
              <SheetHeader className="border-b">
                <div className="flex flex-wrap items-center gap-2 pr-8">
                  <Badge variant={decisionBadge.variant}>
                    {decisionBadge.labelKey
                      ? t(decisionBadge.labelKey)
                      : event.decision}
                  </Badge>
                  {event.status_code != null && (
                    <span className="font-mono text-xs text-muted-foreground tabular-nums">
                      {event.status_code}
                    </span>
                  )}
                  <span className="font-mono text-xs text-muted-foreground tabular-nums">
                    #{event.id}
                  </span>
                </div>
                <div className="mt-1 flex items-start gap-1.5">
                  <SheetTitle className="min-w-0 flex-1 break-all font-mono text-xs leading-relaxed">
                    {requestLine}
                  </SheetTitle>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        className="shrink-0 text-muted-foreground"
                        aria-label={t("auditDetail.copyRequestLine")}
                        onClick={() =>
                          void copy(requestLine, {
                            key: "request-line",
                            toast: true,
                          })
                        }
                      >
                        {copiedKey === "request-line" ? <Check /> : <Copy />}
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>
                      {copiedKey === "request-line"
                        ? t("common.copied")
                        : t("auditDetail.copyRequestLine")}
                    </TooltipContent>
                  </Tooltip>
                </div>
                <SheetDescription className="text-xs tabular-nums">
                  {formatDateTime(event.occurred_at, locale)}
                </SheetDescription>
              </SheetHeader>

              <ScrollArea className="min-h-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
                <div className="flex flex-col gap-4 p-4">
                  {event.deny_reason && (
                    <Alert variant="destructive">
                      <ShieldAlert />
                      <AlertDescription className="break-words font-mono text-xs">
                        {event.deny_reason}
                      </AlertDescription>
                    </Alert>
                  )}

                  <div className="grid grid-cols-2 gap-x-4 gap-y-3 rounded-lg border p-3.5">
                    {metadataRows.map((row) => (
                      <div
                        key={row.key}
                        className={cn(
                          "flex min-w-0 flex-col gap-0.5",
                          row.span2 && "col-span-2"
                        )}
                      >
                        <span className="text-xs text-muted-foreground">
                          {row.label}
                        </span>
                        <div className="flex min-w-0 items-center gap-1">
                          <span
                            className={cn(
                              "min-w-0 truncate text-xs",
                              row.mono
                                ? "font-mono tabular-nums"
                                : "font-medium"
                            )}
                          >
                            {row.content}
                          </span>
                          {row.copyValue && (
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon-xs"
                                  className="shrink-0 text-muted-foreground"
                                  aria-label={row.copyLabel}
                                  onClick={() =>
                                    void copy(row.copyValue!, {
                                      key: row.key,
                                      toast: true,
                                    })
                                  }
                                >
                                  {copiedKey === row.key ? <Check /> : <Copy />}
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>
                                {copiedKey === row.key
                                  ? t("common.copied")
                                  : row.copyLabel}
                              </TooltipContent>
                            </Tooltip>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  {((onTestInSimulator && event.platform_id) ||
                    onQuickFilter) && (
                    <div className="flex flex-wrap items-center gap-2">
                      {onTestInSimulator && event.platform_id && (
                        <>
                          {isAdmin && event.decision === "deny" && (
                            <Button
                              type="button"
                              size="sm"
                              onClick={() => onTestInSimulator(event, true)}
                            >
                              <ShieldPlus data-icon="inline-start" />
                              {t("auditDetail.createAllowRule")}
                            </Button>
                          )}
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => onTestInSimulator(event, false)}
                          >
                            <Play data-icon="inline-start" />
                            {t("auditDetail.testInSimulator")}
                          </Button>
                        </>
                      )}

                      {onQuickFilter && (
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              className="ml-auto"
                            >
                              <Filter data-icon="inline-start" />
                              {t("auditDetail.quickFilter")}
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuGroup>
                              <DropdownMenuItem
                                onSelect={() =>
                                  onQuickFilter({ search: event.target_host })
                                }
                              >
                                <Globe />
                                {t("auditDetail.onlyThisHost")}
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onSelect={() =>
                                  onQuickFilter({ search: event.user_email })
                                }
                              >
                                <User />
                                {t("auditDetail.onlyThisUser")}
                              </DropdownMenuItem>
                              {event.platform_id && (
                                <DropdownMenuItem
                                  onSelect={() =>
                                    onQuickFilter({
                                      platform: event.platform_id ?? undefined,
                                    })
                                  }
                                >
                                  <Blocks />
                                  {t("auditDetail.onlyThisPlatform")}
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuItem
                                onSelect={() =>
                                  onQuickFilter({ search: event.session_id })
                                }
                              >
                                <Network />
                                {t("auditDetail.traceSession")}
                              </DropdownMenuItem>
                            </DropdownMenuGroup>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      )}
                    </div>
                  )}
                </div>
              </ScrollArea>

              <SheetFooter className="flex-row justify-end border-t bg-muted/50">
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => setConfirmRevoke(true)}
                  disabled={revokeSession.isPending}
                >
                  <Ban data-icon="inline-start" />
                  {t("auditDetail.revokeTitle")}
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <AlertDialog open={confirmRevoke} onOpenChange={setConfirmRevoke}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("auditDetail.revokeConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("auditDetail.revokeConfirmBefore")}{" "}
              <code className="font-mono text-xs text-foreground">
                {event?.session_id}
              </code>{" "}
              {t("auditDetail.revokeConfirmAfter")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revokeSession.isPending}>
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={(e) => {
                e.preventDefault()
                void handleRevokeSession()
              }}
              disabled={revokeSession.isPending}
            >
              {revokeSession.isPending && <Spinner data-icon="inline-start" />}
              {revokeSession.isPending
                ? t("auditDetail.revoking")
                : t("auditDetail.confirmRevoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Blocks,
  Check,
  ChevronRight,
  CircleAlert,
  Clock,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Terminal,
} from "lucide-react"
import { useMemo, useState } from "react"
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart"
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
  InputGroupText,
} from "@/components/ui/input-group"
import {
  Item,
  ItemActions,
  ItemContent,
  ItemDescription,
  ItemGroup,
  ItemMedia,
  ItemTitle,
} from "@/components/ui/item"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { AuditDetailSheet } from "@/features/audit/audit-detail-sheet"
import { useRecentAuditQuery } from "@/hooks/use-console-queries"
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard"
import type { AppRoute } from "@/hooks/use-hash-route"
import { getErrorMessage, type AuditEntry } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import {
  formatLatency,
  formatRelativeTime,
  getDecisionBadgeProps,
} from "@/lib/format"
import { useI18n } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import { isCustomImageIcon, ProviderGlyph } from "@/lib/provider-glyphs"
import { cn } from "@/lib/utils"

interface OverviewPageProps {
  onNavigate: (route: AppRoute, params?: Record<string, string>) => void
}

export function OverviewPage({ onNavigate }: OverviewPageProps) {
  const { session, refreshContext } = useAuth()
  const { activeProfile, activeProfileMeta, setCreateDialogOpen } =
    useActiveProfile()
  const { locale, t } = useI18n()
  const recentAudit = useRecentAuditQuery(activeProfile)
  const { copiedKey, copy } = useCopyToClipboard()
  const [activityTab, setActivityTab] = useState<
    "requests" | "latency" | "hosts"
  >("requests")
  const [cliDialogOpen, setCliDialogOpen] = useState(false)
  const [selectedEvent, setSelectedEvent] = useState<AuditEntry | null>(null)

  const latencyChartConfig = useMemo(
    () =>
      ({
        latency: {
          label: t("overview.chartLatencyLabel"),
          color: "var(--chart-1)",
        },
      }) satisfies ChartConfig,
    [t]
  )

  const hostChartConfig = useMemo(
    () =>
      ({
        allow: {
          label: t("common.allow"),
          color: "var(--chart-2)",
        },
        deny: {
          label: t("common.deny"),
          color: "var(--destructive)",
        },
      }) satisfies ChartConfig,
    [t]
  )

  const events = recentAudit.data?.events ?? []
  const platforms = activeProfileMeta?.platforms ?? []

  const quickCliCommand = useMemo(() => {
    const profileFlag =
      activeProfile && activeProfile !== "default"
        ? ` -p ${activeProfile}`
        : ""
    if (platforms.some((p) => p.provider_id === "github")) {
      return `cx exec${profileFlag} gh api user`
    }
    const firstHost = platforms[0]?.inject_hosts[0]
    if (firstHost) {
      return `cx exec${profileFlag} curl -sS https://${firstHost}`
    }
    return `cx exec${profileFlag} <command>`
  }, [activeProfile, platforms])

  const cliLoginCommand = useMemo(() => {
    const origin =
      typeof window !== "undefined"
        ? window.location.origin
        : "http://127.0.0.1:8080"
    const profileArg = activeProfile ? ` --default-profile ${activeProfile}` : ""
    return `cx login --server ${origin}${profileArg}`
  }, [activeProfile])

  const stats = useMemo(() => {
    const total = events.length
    const allow = events.filter((e) => e.decision === "allow").length
    const deny = events.filter((e) => e.decision === "deny").length
    const allowRate = total > 0 ? Math.round((allow / total) * 100) : null
    const avgLatency =
      total > 0
        ? Math.round(events.reduce((s, e) => s + e.latency_ms, 0) / total)
        : null
    const maxLatency =
      total > 0 ? Math.max(...events.map((e) => e.latency_ms)) : null
    return { total, allow, deny, allowRate, avgLatency, maxLatency }
  }, [events])

  const latencySeries = useMemo(
    () =>
      [...events]
        .slice(0, 20)
        .reverse()
        .map((ev) => ({
          id: `#${ev.id}`,
          latency: ev.latency_ms,
        })),
    [events]
  )

  const hostSeries = useMemo(() => {
    const map = new Map<
      string,
      { host: string; allow: number; deny: number; total: number }
    >()
    for (const ev of events) {
      const entry = map.get(ev.target_host) ?? {
        host: ev.target_host,
        allow: 0,
        deny: 0,
        total: 0,
      }
      if (ev.decision === "deny") entry.deny += 1
      else entry.allow += 1
      entry.total += 1
      map.set(ev.target_host, entry)
    }
    return [...map.values()].sort((a, b) => b.total - a.total).slice(0, 6)
  }, [events])

  if (!session) return null

  if (!activeProfileMeta) {
    return (
      <Empty className="border py-16">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <Blocks />
          </EmptyMedia>
          <EmptyTitle>{t("overview.emptyTitle")}</EmptyTitle>
          <EmptyDescription>
            {session.context.admin
              ? t("overview.emptyAdmin")
              : t("overview.emptyMember")}
          </EmptyDescription>
        </EmptyHeader>
        {session.context.admin && (
          <EmptyContent>
            <Button size="sm" onClick={() => setCreateDialogOpen(true)}>
              <Plus data-icon="inline-start" />
              {t("overview.createFirst")}
            </Button>
          </EmptyContent>
        )}
      </Empty>
    )
  }

  const platformsActionLabel = session.context.admin
    ? t("overview.managePlatforms")
    : t("overview.viewPlatforms")
  const denyLogsLabel = `${t("overview.allLogs")} · ${t("common.deny")}`
  const isLoginCopied = copiedKey === "cli-login"
  const isExecCopied = copiedKey === "cli-exec"

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-center justify-end">
        <ButtonGroup>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setCliDialogOpen(true)}
          >
            <Terminal data-icon="inline-start" />
            {t("overview.cliButton")}
          </Button>
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="icon-sm"
                aria-label={t("common.refresh")}
                onClick={() => {
                  void Promise.all([refreshContext(), recentAudit.refetch()])
                }}
                disabled={recentAudit.isFetching}
              >
                <RefreshCw
                  className={cn(recentAudit.isFetching && "animate-spin")}
                />
              </Button>
            </TooltipTrigger>
            <TooltipContent>{t("common.refresh")}</TooltipContent>
          </Tooltip>
        </ButtonGroup>
      </div>

      {recentAudit.isError && (
        <Alert variant="destructive" role="alert">
          <CircleAlert />
          <AlertDescription>{getErrorMessage(recentAudit.error)}</AlertDescription>
        </Alert>
      )}

      {/* KPI Section Cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Card>
          <CardHeader>
            <CardDescription>{t("overview.metricRecent")}</CardDescription>
            <CardTitle className="text-2xl font-semibold tabular-nums">
              {recentAudit.isLoading ? (
                <Skeleton className="h-8 w-14" />
              ) : (
                stats.total
              )}
            </CardTitle>
            <CardAction>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={t("overview.allLogs")}
                    onClick={() => onNavigate("audit")}
                  >
                    <ArrowUpRight />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{t("overview.allLogs")}</TooltipContent>
              </Tooltip>
            </CardAction>
          </CardHeader>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>{t("overview.metricDenied")}</CardDescription>
            <CardTitle className="text-2xl font-semibold tabular-nums">
              {recentAudit.isLoading ? (
                <Skeleton className="h-8 w-14" />
              ) : (
                stats.deny
              )}
            </CardTitle>
            <CardAction>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={denyLogsLabel}
                    onClick={() => onNavigate("audit", { decision: "deny" })}
                  >
                    <ArrowUpRight />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{denyLogsLabel}</TooltipContent>
              </Tooltip>
            </CardAction>
          </CardHeader>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>{t("overview.metricAvgLatency")}</CardDescription>
            <CardTitle className="text-2xl font-semibold tabular-nums">
              {recentAudit.isLoading ? (
                <Skeleton className="h-8 w-20" />
              ) : stats.avgLatency !== null ? (
                formatLatency(stats.avgLatency)
              ) : (
                "—"
              )}
            </CardTitle>
            <CardAction>
              <Clock
                className="size-4 text-muted-foreground"
                aria-hidden="true"
              />
            </CardAction>
          </CardHeader>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>{t("overview.metricPlatforms")}</CardDescription>
            <CardTitle className="text-2xl font-semibold tabular-nums">
              {platforms.length}
            </CardTitle>
            <CardAction>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={platformsActionLabel}
                    onClick={() => onNavigate("platforms")}
                  >
                    <ArrowUpRight />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{platformsActionLabel}</TooltipContent>
              </Tooltip>
            </CardAction>
          </CardHeader>
        </Card>
      </div>

      {/* Mounted Platforms */}
      <section className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="font-heading text-sm font-medium">
            {t("overview.mountedPlatforms")}
          </h2>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => onNavigate("platforms")}
          >
            {platformsActionLabel}
            <ArrowRight data-icon="inline-end" />
          </Button>
        </div>

        {platforms.length === 0 ? (
          <Empty className="border py-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Blocks />
              </EmptyMedia>
              <EmptyDescription>{t("overview.noPlatforms")}</EmptyDescription>
            </EmptyHeader>
            {session.context.admin && (
              <EmptyContent>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => onNavigate("platforms")}
                >
                  <Plus data-icon="inline-start" />
                  {t("overview.addPlatform")}
                </Button>
              </EmptyContent>
            )}
          </Empty>
        ) : (
          <ItemGroup
            className={cn(
              "grid gap-3 sm:grid-cols-2",
              platforms.length >= 3 && "lg:grid-cols-3"
            )}
          >
            {platforms.map((plat) => {
              const missingSecret =
                plat.secrets.some((s) => !s.configured) &&
                !plat.web_identity_role_arn
              const isNamed = plat.id === plat.provider_id
              const primaryHost = plat.inject_hosts[0] ?? null
              const targetParams: Record<string, string> = {
                platform: plat.id,
                ...(missingSecret ? { tab: "secrets" } : {}),
              }
              const hrefParams = new URLSearchParams()
              if (activeProfile) hrefParams.set("profile", activeProfile)
              hrefParams.set("platform", plat.id)
              if (missingSecret) hrefParams.set("tab", "secrets")
              const href = `#/platforms?${hrefParams.toString()}`

              return (
                <Item key={plat.id} variant="outline" asChild>
                  <a
                    href={href}
                    onClick={(e) => {
                      if (
                        !e.metaKey &&
                        !e.ctrlKey &&
                        !e.shiftKey &&
                        !e.altKey &&
                        e.button === 0
                      ) {
                        e.preventDefault()
                        onNavigate("platforms", targetParams)
                      }
                    }}
                  >
                    <ItemMedia>
                      <Avatar>
                        {isCustomImageIcon(plat.provider_icon) && (
                          <AvatarImage
                            src={plat.provider_icon}
                            alt={plat.provider_name}
                          />
                        )}
                        <AvatarFallback>
                          <ProviderGlyph
                            icon={plat.provider_icon}
                            providerId={plat.provider_id}
                            className="size-4"
                          />
                        </AvatarFallback>
                      </Avatar>
                    </ItemMedia>
                    <ItemContent className="min-w-0">
                      <ItemTitle className="w-full">
                        <span className="truncate">
                          {isNamed ? plat.provider_name : plat.id}
                        </span>
                        {missingSecret && (
                          <Badge variant="outline" className="ml-auto shrink-0">
                            {t("overview.secretPending")}
                          </Badge>
                        )}
                      </ItemTitle>
                      {primaryHost && (
                        <ItemDescription className="truncate font-mono text-xs">
                          {primaryHost}
                        </ItemDescription>
                      )}
                    </ItemContent>
                    <ItemActions>
                      <ChevronRight
                        className="size-4 text-muted-foreground"
                        aria-hidden="true"
                      />
                    </ItemActions>
                  </a>
                </Item>
              )
            })}
          </ItemGroup>
        )}
      </section>

      {/* Recent Activity */}
      <Tabs
        value={activityTab}
        onValueChange={(v) =>
          setActivityTab(v as "requests" | "latency" | "hosts")
        }
        className="flex flex-col gap-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="font-heading text-sm font-medium">
              {t("overview.activityTitle")}
            </h2>
            <TabsList>
              <TabsTrigger value="requests">
                {t("overview.activityTabRequests")}
              </TabsTrigger>
              <TabsTrigger value="latency">
                {t("overview.chartLatency")}
              </TabsTrigger>
              <TabsTrigger value="hosts">
                {t("overview.chartHosts")}
              </TabsTrigger>
            </TabsList>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => onNavigate("audit")}
          >
            {t("overview.allLogs")}
            <ArrowRight data-icon="inline-end" />
          </Button>
        </div>

        <TabsContent value="requests">
          {recentAudit.isLoading ? (
            <div className="flex flex-col gap-2">
              {Array.from({ length: 4 }).map((_, i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : events.length === 0 ? (
            <Empty className="border py-12">
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <Activity />
                </EmptyMedia>
                <EmptyDescription>
                  {t("overview.noRecentRequests")}
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="overflow-hidden rounded-lg border">
              <Table>
                <TableHeader className="bg-muted/40">
                  <TableRow className="hover:bg-transparent">
                    <TableHead>{t("overview.colRequest")}</TableHead>
                    <TableHead>{t("overview.colDecision")}</TableHead>
                    <TableHead className="text-right">
                      {t("overview.colLatency")}
                    </TableHead>
                    <TableHead className="text-right">
                      {t("overview.colTime")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {events.slice(0, 8).map((ev) => {
                    const decisionBadge = getDecisionBadgeProps(ev.decision)
                    const methodLabel = (ev.http_method || "TCP").toUpperCase()
                    const isDestructiveMethod = methodLabel === "DELETE"

                    return (
                      <TableRow
                        key={ev.id}
                        tabIndex={0}
                        onClick={() => setSelectedEvent(ev)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault()
                            setSelectedEvent(ev)
                          }
                        }}
                        className="cursor-pointer focus-visible:bg-muted/60 focus-visible:outline-none"
                      >
                        <TableCell>
                          <div className="flex min-w-0 max-w-lg items-center gap-2 font-mono text-xs">
                            <span
                              className={cn(
                                "w-12 shrink-0 font-medium",
                                isDestructiveMethod
                                  ? "text-destructive"
                                  : "text-muted-foreground"
                              )}
                            >
                              {methodLabel}
                            </span>
                            <span className="truncate">
                              {ev.target_host}
                              {ev.http_path && (
                                <span className="text-muted-foreground">
                                  {ev.http_path}
                                </span>
                              )}
                              {ev.mcp_method && (
                                <span className="ml-1.5 font-mono text-xs text-foreground/80">
                                  [{ev.mcp_method}
                                  {ev.mcp_tool ? `:${ev.mcp_tool}` : ""}]
                                </span>
                              )}
                            </span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Badge variant={decisionBadge.variant}>
                              {decisionBadge.labelKey
                                ? t(decisionBadge.labelKey)
                                : ev.decision}
                            </Badge>
                            {ev.status_code != null && (
                              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                                {ev.status_code}
                              </span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs text-muted-foreground tabular-nums">
                          {formatLatency(ev.latency_ms)}
                        </TableCell>
                        <TableCell className="text-right text-xs text-muted-foreground">
                          {formatRelativeTime(ev.occurred_at, locale)}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </TabsContent>

        <TabsContent value="latency">
          {recentAudit.isLoading ? (
            <Skeleton className="h-[252px] w-full rounded-xl" />
          ) : events.length === 0 ? (
            <Empty className="border py-12">
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <Clock />
                </EmptyMedia>
                <EmptyDescription>{t("overview.chartEmpty")}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <Card>
              <CardContent>
                <ChartContainer
                  config={latencyChartConfig}
                  className="h-[220px] w-full"
                >
                  <BarChart
                    data={latencySeries}
                    margin={{ top: 8, right: 8, left: -18, bottom: 0 }}
                  >
                    <CartesianGrid vertical={false} strokeDasharray="3 3" />
                    <XAxis
                      dataKey="id"
                      tickLine={false}
                      axisLine={false}
                      tickMargin={8}
                      fontSize={11}
                    />
                    <YAxis
                      tickLine={false}
                      axisLine={false}
                      tickMargin={6}
                      fontSize={11}
                    />
                    <ChartTooltip
                      content={
                        <ChartTooltipContent
                          formatter={(val) => `${val} ms`}
                          indicator="dot"
                        />
                      }
                    />
                    <Bar
                      dataKey="latency"
                      fill="var(--color-latency)"
                      radius={[4, 4, 0, 0]}
                      maxBarSize={24}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ChartContainer>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        <TabsContent value="hosts">
          {recentAudit.isLoading ? (
            <Skeleton className="h-[272px] w-full rounded-xl" />
          ) : events.length === 0 ? (
            <Empty className="border py-12">
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <Activity />
                </EmptyMedia>
                <EmptyDescription>{t("overview.chartEmpty")}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <Card>
              <CardContent>
                <ChartContainer
                  config={hostChartConfig}
                  className="h-[240px] w-full"
                >
                  <BarChart
                    data={hostSeries}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 4, bottom: 0 }}
                  >
                    <CartesianGrid horizontal={false} strokeDasharray="3 3" />
                    <XAxis
                      type="number"
                      allowDecimals={false}
                      tickLine={false}
                      axisLine={false}
                      fontSize={11}
                    />
                    <YAxis
                      type="category"
                      dataKey="host"
                      width={150}
                      tickLine={false}
                      axisLine={false}
                      fontSize={11}
                    />
                    <ChartTooltip content={<ChartTooltipContent />} />
                    <ChartLegend content={<ChartLegendContent />} />
                    <Bar
                      dataKey="allow"
                      stackId="a"
                      fill="var(--color-allow)"
                      radius={[0, 3, 3, 0]}
                      barSize={16}
                      isAnimationActive={false}
                    />
                    <Bar
                      dataKey="deny"
                      stackId="a"
                      fill="var(--color-deny)"
                      radius={[0, 3, 3, 0]}
                      barSize={16}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ChartContainer>
              </CardContent>
            </Card>
          )}
        </TabsContent>
      </Tabs>

      {/* CLI Quick Start Dialog */}
      <Dialog open={cliDialogOpen} onOpenChange={setCliDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("overview.cliTitle")}</DialogTitle>
            <DialogDescription className="sr-only">
              {t("overview.cliDesc")}
            </DialogDescription>
          </DialogHeader>

          <FieldGroup className="gap-4">
            <Field>
              <FieldLabel htmlFor="cli-login-cmd">
                {t("overview.cliLoginStep")}
              </FieldLabel>
              <InputGroup>
                <InputGroupAddon>
                  <InputGroupText className="font-mono text-xs">
                    $
                  </InputGroupText>
                </InputGroupAddon>
                <InputGroupInput
                  id="cli-login-cmd"
                  readOnly
                  value={cliLoginCommand}
                  onFocus={(e) => e.target.select()}
                  className="font-mono text-xs"
                />
                <InputGroupAddon align="inline-end">
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <InputGroupButton
                        size="icon-xs"
                        aria-label={
                          isLoginCopied
                            ? t("common.copied")
                            : t("overview.cliCopy")
                        }
                        onClick={() =>
                          void copy(cliLoginCommand, {
                            key: "cli-login",
                            toast: true,
                          })
                        }
                      >
                        {isLoginCopied ? <Check /> : <Copy />}
                      </InputGroupButton>
                    </TooltipTrigger>
                    <TooltipContent>
                      {isLoginCopied
                        ? t("common.copied")
                        : t("overview.cliCopy")}
                    </TooltipContent>
                  </Tooltip>
                </InputGroupAddon>
              </InputGroup>
            </Field>

            <Field>
              <FieldLabel htmlFor="cli-exec-cmd">
                {t("overview.cliExecStep")}
              </FieldLabel>
              <InputGroup>
                <InputGroupAddon>
                  <InputGroupText className="font-mono text-xs">
                    $
                  </InputGroupText>
                </InputGroupAddon>
                <InputGroupInput
                  id="cli-exec-cmd"
                  readOnly
                  value={quickCliCommand}
                  onFocus={(e) => e.target.select()}
                  className="font-mono text-xs"
                />
                <InputGroupAddon align="inline-end">
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <InputGroupButton
                        size="icon-xs"
                        aria-label={
                          isExecCopied
                            ? t("common.copied")
                            : t("overview.cliCopy")
                        }
                        onClick={() =>
                          void copy(quickCliCommand, {
                            key: "cli-exec",
                            toast: true,
                          })
                        }
                      >
                        {isExecCopied ? <Check /> : <Copy />}
                      </InputGroupButton>
                    </TooltipTrigger>
                    <TooltipContent>
                      {isExecCopied
                        ? t("common.copied")
                        : t("overview.cliCopy")}
                    </TooltipContent>
                  </Tooltip>
                </InputGroupAddon>
              </InputGroup>
            </Field>
          </FieldGroup>

          <DialogFooter>
            {activeProfileMeta.can_issue_keys && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="sm:mr-auto"
                onClick={() => {
                  setCliDialogOpen(false)
                  onNavigate("tokens")
                }}
              >
                <KeyRound data-icon="inline-start" />
                {t("overview.cliIssueToken")}
              </Button>
            )}
            <DialogClose asChild>
              <Button type="button" size="sm">
                {t("common.done")}
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AuditDetailSheet
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onQuickFilter={(filter) => {
          setSelectedEvent(null)
          const navParams: Record<string, string> = {}
          if (filter.search) navParams.q = filter.search
          if (filter.platform) navParams.platform = filter.platform
          onNavigate(
            "audit",
            Object.keys(navParams).length ? navParams : undefined
          )
        }}
        onTestInSimulator={(ev, openAllowRule) => {
          if (!ev.platform_id) return
          setSelectedEvent(null)
          const isMcpTarget = (activeProfileMeta?.mcp_servers ?? []).some(
            (m) => m.id === ev.platform_id
          )
          const navParams: Record<string, string> = isMcpTarget
            ? {
                mcp: ev.platform_id,
                sim_host: ev.target_host,
              }
            : {
                platform: ev.platform_id,
                sim_host: ev.target_host,
              }
          if (ev.http_method) navParams.sim_method = ev.http_method
          if (ev.http_path) navParams.sim_path = ev.http_path
          if (ev.mcp_method) navParams.sim_mcp_method = ev.mcp_method
          if (ev.mcp_tool) navParams.sim_mcp_tool = ev.mcp_tool
          if (openAllowRule) navParams.sim_allow = "1"
          onNavigate(isMcpTarget ? "mcp" : "platforms", navParams)
        }}
      />
    </div>
  )
}

import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type VisibilityState,
} from "@tanstack/react-table"
import {
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  Columns3,
  Download,
  Inbox,
  RefreshCw,
  RotateCcw,
  Search,
  X,
} from "lucide-react"
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Empty,
  EmptyContent,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import { Field, FieldLabel } from "@/components/ui/field"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import {
  createAuditColumns,
  getAuditColumnLabels,
} from "@/features/audit/audit-columns"
import { AuditDetailSheet } from "@/features/audit/audit-detail-sheet"
import { useAuditPageQuery } from "@/hooks/use-console-queries"
import type { AppRoute } from "@/hooks/use-hash-route"
import {
  getErrorMessage,
  type AuditEntry,
  type AuditQueryParams,
} from "@/lib/api"
import { exportAuditAsCsv, exportAuditAsJson } from "@/lib/format"
import { useI18n } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import { cn } from "@/lib/utils"

const SKELETON_ROW_COUNT = 6

interface AuditPageProps {
  initialSearch?: string
  initialPlatform?: string
  initialDecision?: string
  onFilterChange?: (filters: {
    q?: string
    platform?: string
    decision?: string
  }) => void
  onNavigate?: (route: AppRoute, params?: Record<string, string>) => void
}

export function AuditPage({
  initialSearch,
  initialPlatform,
  initialDecision,
  onFilterChange,
  onNavigate,
}: AuditPageProps) {
  const { activeProfile, activeProfileMeta } = useActiveProfile()
  const { locale, t } = useI18n()
  const [searchInput, setSearchInput] = useState(initialSearch ?? "")
  const [search, setSearch] = useState(initialSearch ?? "")
  const [platform, setPlatform] = useState(initialPlatform ?? "all")
  const [decision, setDecision] = useState(
    initialDecision === "allow" || initialDecision === "deny"
      ? initialDecision
      : "all"
  )
  const [cursors, setCursors] = useState<number[]>([])
  const [autoRefresh, setAutoRefresh] = useState(false)
  const [selected, setSelected] = useState<AuditEntry | null>(null)
  const [columnVisibility, setColumnVisibility] = useState<VisibilityState>({
    client_ip: false,
  })
  const searchInputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) {
        return
      }
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable)
      ) {
        return
      }
      event.preventDefault()
      searchInputRef.current?.focus()
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [])

  const platforms = activeProfileMeta?.platforms ?? []

  useEffect(() => {
    setPlatform("all")
    setCursors([])
    setSelected(null)
  }, [activeProfile])

  useEffect(() => {
    if (initialSearch !== undefined) {
      setSearchInput(initialSearch)
      setSearch(initialSearch)
      setCursors([])
    }
  }, [initialSearch])

  useEffect(() => {
    if (initialPlatform) {
      setPlatform(initialPlatform)
      setCursors([])
    }
  }, [initialPlatform])

  useEffect(() => {
    if (initialDecision === "allow" || initialDecision === "deny") {
      setDecision(initialDecision)
      setCursors([])
    }
  }, [initialDecision])

  function syncUrlFilters(next: {
    search?: string
    platform?: string
    decision?: string
  }) {
    const q = next.search !== undefined ? next.search : search
    const p = next.platform !== undefined ? next.platform : platform
    const d = next.decision !== undefined ? next.decision : decision
    onFilterChange?.({
      q: q || undefined,
      platform: p !== "all" ? p : undefined,
      decision: d !== "all" ? d : undefined,
    })
  }

  const queryParams = useMemo<AuditQueryParams>(() => {
    const params: AuditQueryParams = {}
    if (activeProfile) params.profile = activeProfile
    if (platform !== "all") params.platform = platform
    if (decision !== "all") params.decision = decision
    if (search) params.search = search
    const before = cursors.at(-1)
    if (before !== undefined) params.before = before
    return params
  }, [activeProfile, platform, decision, search, cursors])

  const auditQuery = useAuditPageQuery(queryParams, {
    autoRefresh: autoRefresh && cursors.length === 0,
    enabled: Boolean(activeProfile),
  })

  const events = auditQuery.data?.events ?? []
  const columns = useMemo(
    () => createAuditColumns(locale, (entry) => setSelected(entry)),
    [locale]
  )
  const columnLabels = useMemo(() => getAuditColumnLabels(locale), [locale])

  const table = useReactTable({
    data: events,
    columns,
    state: { columnVisibility },
    onColumnVisibilityChange: setColumnVisibility,
    getCoreRowModel: getCoreRowModel(),
  })

  const hideableColumns = table
    .getAllColumns()
    .filter((column) => column.getCanHide())
  const visibleColumns = table.getVisibleLeafColumns()

  const hasActiveFilters =
    platform !== "all" || decision !== "all" || search.length > 0

  function handleSearchSubmit(event: FormEvent) {
    event.preventDefault()
    const trimmed = searchInput.trim()
    setSearch(trimmed)
    setCursors([])
    syncUrlFilters({ search: trimmed })
  }

  function resetFilters() {
    setSearchInput("")
    setSearch("")
    setPlatform("all")
    setDecision("all")
    setCursors([])
    syncUrlFilters({ search: "", platform: "all", decision: "all" })
  }

  return (
    <div className="flex flex-col gap-6">
      {auditQuery.isError && (
        <Alert variant="destructive" role="alert">
          <CircleAlert />
          <AlertDescription>
            {getErrorMessage(auditQuery.error)}
          </AlertDescription>
        </Alert>
      )}

      <div className="flex flex-col gap-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
            <div className="flex w-full min-w-0 flex-wrap items-center gap-2 sm:w-auto sm:flex-1">
              <form
                onSubmit={handleSearchSubmit}
                className="w-full sm:w-64 md:w-72"
              >
                <InputGroup>
                  <InputGroupAddon>
                    <Search aria-hidden="true" />
                  </InputGroupAddon>
                  <InputGroupInput
                    ref={searchInputRef}
                    placeholder={t("audit.searchPlaceholder")}
                    aria-label={t("audit.searchAria")}
                    value={searchInput}
                    maxLength={120}
                    className="text-xs"
                    onChange={(e) => {
                      const next = e.target.value
                      setSearchInput(next)
                      if (!next) {
                        setSearch("")
                        setCursors([])
                        syncUrlFilters({ search: "" })
                      }
                    }}
                  />
                  {searchInput && (
                    <InputGroupAddon align="inline-end">
                      <InputGroupButton
                        type="button"
                        size="icon-xs"
                        aria-label={t("common.clearSearch")}
                        onClick={() => {
                          setSearchInput("")
                          setSearch("")
                          setCursors([])
                          syncUrlFilters({ search: "" })
                        }}
                      >
                        <X />
                      </InputGroupButton>
                    </InputGroupAddon>
                  )}
                </InputGroup>
              </form>

              {platforms.length > 1 && (
                <Select
                  value={platform}
                  onValueChange={(value) => {
                    setPlatform(value)
                    setCursors([])
                    syncUrlFilters({ platform: value })
                  }}
                >
                  <SelectTrigger
                    className="w-32 font-mono text-xs"
                    aria-label={t("audit.filterPlatformAria")}
                  >
                    <SelectValue placeholder={t("audit.allPlatforms")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="all">
                        {t("audit.allPlatforms")}
                      </SelectItem>
                      {platforms.map((p) => (
                        <SelectItem key={p.id} value={p.id}>
                          {p.id === p.provider_id ? p.provider_name : p.id}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              )}

              <ToggleGroup
                type="single"
                variant="outline"
                spacing={0}
                value={decision}
                onValueChange={(value) => {
                  if (!value) return
                  setDecision(value)
                  setCursors([])
                  syncUrlFilters({ decision: value })
                }}
                aria-label={t("audit.filterDecisionAria")}
              >
                <ToggleGroupItem value="all">{t("common.all")}</ToggleGroupItem>
                <ToggleGroupItem value="allow">
                  {t("common.allow")}
                </ToggleGroupItem>
                <ToggleGroupItem value="deny">
                  {t("common.deny")}
                </ToggleGroupItem>
              </ToggleGroup>

              {hasActiveFilters && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={resetFilters}
                >
                  <X data-icon="inline-start" />
                  {t("common.reset")}
                </Button>
              )}
            </div>

            <div className="flex items-center justify-end gap-3">
              <Tooltip open={cursors.length > 0 ? undefined : false}>
                <TooltipTrigger asChild>
                  <Field
                    orientation="horizontal"
                    data-disabled={cursors.length > 0 || undefined}
                    className="w-auto gap-2"
                  >
                    <Switch
                      id="audit-auto-refresh"
                      checked={autoRefresh}
                      onCheckedChange={setAutoRefresh}
                      disabled={cursors.length > 0}
                    />
                    <FieldLabel
                      htmlFor="audit-auto-refresh"
                      className="cursor-pointer text-xs font-normal text-muted-foreground"
                    >
                      {t("audit.autoRefresh")}
                    </FieldLabel>
                  </Field>
                </TooltipTrigger>
                <TooltipContent side="bottom">
                  {t("audit.autoRefreshPageOneOnly")}
                </TooltipContent>
              </Tooltip>

              <ButtonGroup>
                {hideableColumns.length > 0 && (
                  <DropdownMenu>
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <DropdownMenuTrigger asChild>
                          <Button
                            type="button"
                            variant="outline"
                            size="icon-sm"
                            aria-label={t("common.columns")}
                          >
                            <Columns3 />
                          </Button>
                        </DropdownMenuTrigger>
                      </TooltipTrigger>
                      <TooltipContent>{t("common.columns")}</TooltipContent>
                    </Tooltip>
                    <DropdownMenuContent align="end" className="w-40">
                      <DropdownMenuGroup>
                        {hideableColumns.map((column) => (
                          <DropdownMenuCheckboxItem
                            key={column.id}
                            checked={column.getIsVisible()}
                            onCheckedChange={(value) =>
                              column.toggleVisibility(Boolean(value))
                            }
                          >
                            {columnLabels[column.id] ?? column.id}
                          </DropdownMenuCheckboxItem>
                        ))}
                      </DropdownMenuGroup>
                    </DropdownMenuContent>
                  </DropdownMenu>
                )}

                <DropdownMenu>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <DropdownMenuTrigger asChild>
                        <Button
                          type="button"
                          variant="outline"
                          size="icon-sm"
                          aria-label={t("common.export")}
                          disabled={events.length === 0}
                        >
                          <Download />
                        </Button>
                      </DropdownMenuTrigger>
                    </TooltipTrigger>
                    <TooltipContent>{t("common.export")}</TooltipContent>
                  </Tooltip>
                  <DropdownMenuContent align="end">
                    <DropdownMenuGroup>
                      <DropdownMenuItem onSelect={() => exportAuditAsCsv(events)}>
                        {t("audit.exportCsv")}
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        onSelect={() => exportAuditAsJson(events)}
                      >
                        {t("audit.exportJson")}
                      </DropdownMenuItem>
                    </DropdownMenuGroup>
                  </DropdownMenuContent>
                </DropdownMenu>

                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button
                      type="button"
                      variant="outline"
                      size="icon-sm"
                      aria-label={t("common.refresh")}
                      onClick={() => {
                        setCursors([])
                        void auditQuery.refetch()
                      }}
                      disabled={auditQuery.isFetching}
                    >
                      <RefreshCw
                        className={cn(auditQuery.isFetching && "animate-spin")}
                      />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>{t("common.refresh")}</TooltipContent>
                </Tooltip>
              </ButtonGroup>
            </div>
          </div>

          <div className="overflow-hidden rounded-lg border">
            <Table aria-busy={auditQuery.isLoading || undefined}>
              <TableHeader className="bg-muted/40">
                {table.getHeaderGroups().map((headerGroup) => (
                  <TableRow
                    key={headerGroup.id}
                    className="hover:bg-transparent"
                  >
                    {headerGroup.headers.map((header) => (
                      <TableHead key={header.id}>
                        {header.isPlaceholder
                          ? null
                          : flexRender(
                              header.column.columnDef.header,
                              header.getContext()
                            )}
                      </TableHead>
                    ))}
                  </TableRow>
                ))}
              </TableHeader>
              <TableBody>
                {auditQuery.isLoading ? (
                  Array.from({ length: SKELETON_ROW_COUNT }).map(
                    (_, rowIndex) => (
                      <TableRow
                        key={`skeleton-${rowIndex}`}
                        className="hover:bg-transparent"
                      >
                        {visibleColumns.map((column) => (
                          <TableCell key={column.id}>
                            <Skeleton
                              className={cn(
                                "h-5",
                                column.id === "actions"
                                  ? "ml-auto w-6"
                                  : column.id === "request"
                                    ? "w-48 max-w-full"
                                    : column.id === "latency_ms"
                                      ? "ml-auto w-14"
                                      : "w-24 max-w-full"
                              )}
                            />
                          </TableCell>
                        ))}
                      </TableRow>
                    )
                  )
                ) : table.getRowModel().rows.length === 0 ? (
                  <TableRow className="hover:bg-transparent">
                    <TableCell
                      colSpan={visibleColumns.length}
                      className="p-0 text-center"
                    >
                      <Empty className="py-12">
                        <EmptyHeader>
                          <EmptyMedia variant="icon">
                            <Inbox />
                          </EmptyMedia>
                          <EmptyTitle>{t("audit.emptyTitle")}</EmptyTitle>
                        </EmptyHeader>
                        {hasActiveFilters && (
                          <EmptyContent>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={resetFilters}
                            >
                              <RotateCcw data-icon="inline-start" />
                              {t("common.resetFilters")}
                            </Button>
                          </EmptyContent>
                        )}
                      </Empty>
                    </TableCell>
                  </TableRow>
                ) : (
                  table.getRowModel().rows.map((row) => {
                    const isSelected = selected?.id === row.original.id
                    return (
                      <TableRow
                        key={row.id}
                        data-state={isSelected ? "selected" : undefined}
                        onClick={() => setSelected(row.original)}
                        className="cursor-pointer"
                      >
                        {row.getVisibleCells().map((cell) => (
                          <TableCell key={cell.id}>
                            {flexRender(
                              cell.column.columnDef.cell,
                              cell.getContext()
                            )}
                          </TableCell>
                        ))}
                      </TableRow>
                    )
                  })
                )}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              {cursors.length > 0 && (
                <Button
                  type="button"
                  variant="link"
                  size="xs"
                  className="h-auto p-0 text-muted-foreground"
                  onClick={() => setCursors([])}
                >
                  {t("audit.backToLatest")}
                </Button>
              )}
            </div>

          <ButtonGroup>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  type="button"
                  variant="outline"
                  size="icon-sm"
                  aria-label={t("audit.prevPage")}
                  disabled={cursors.length === 0 || auditQuery.isFetching}
                  onClick={() => setCursors((prev) => prev.slice(0, -1))}
                >
                  <ChevronLeft />
                </Button>
              </TooltipTrigger>
              <TooltipContent>{t("audit.prevPage")}</TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  type="button"
                  variant="outline"
                  size="icon-sm"
                  aria-label={t("audit.nextPage")}
                  disabled={!auditQuery.data?.next || auditQuery.isFetching}
                  onClick={() => {
                    const nextCursor = auditQuery.data?.next
                    if (nextCursor) setCursors((prev) => [...prev, nextCursor])
                  }}
                >
                  <ChevronRight />
                </Button>
              </TooltipTrigger>
              <TooltipContent>{t("audit.nextPage")}</TooltipContent>
            </Tooltip>
          </ButtonGroup>
        </div>
      </div>

      <AuditDetailSheet
        event={selected}
        onClose={() => setSelected(null)}
        onQuickFilter={(filter) => {
          const nextSearch =
            filter.search !== undefined ? filter.search : search
          const nextPlatform =
            filter.platform !== undefined ? filter.platform : platform
          if (filter.search !== undefined) {
            setSearchInput(filter.search)
            setSearch(filter.search)
          }
          if (filter.platform !== undefined) {
            setPlatform(filter.platform)
          }
          setCursors([])
          setSelected(null)
          syncUrlFilters({ search: nextSearch, platform: nextPlatform })
        }}
        onTestInSimulator={
          onNavigate
            ? (ev, openAllowRule) => {
                if (!ev.platform_id) return
                setSelected(null)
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
              }
            : undefined
        }
      />
    </div>
  )
}

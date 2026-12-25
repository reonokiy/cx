import {
  CircleAlert,
  Laptop,
  LogOut,
  Monitor,
  RefreshCw,
  Search,
  Shield,
  Users,
  X,
} from "lucide-react"
import { useMemo, useState } from "react"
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
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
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
  useDevicesQuery,
  useRevokeDeviceMutation,
} from "@/hooks/use-console-queries"
import { getErrorMessage, type DeviceSummary } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelativeTime } from "@/lib/format"
import { useI18n } from "@/lib/i18n"
import { cn } from "@/lib/utils"

type StatusFilter = "all" | "active" | "revoked"
type ScopeFilter = "mine" | "all"

function formatPlatformMeta(device: DeviceSummary): string {
  const parts: string[] = []
  if (device.os && device.arch) {
    parts.push(`${device.os}/${device.arch}`)
  } else if (device.os) {
    parts.push(device.os)
  } else if (device.arch) {
    parts.push(device.arch)
  }
  if (device.cli_version) {
    parts.push(`v${device.cli_version}`)
  }
  return parts.join(" · ")
}

export function DevicesPage() {
  const { session } = useAuth()
  const { locale, t } = useI18n()
  const isAdmin = Boolean(session?.context.admin)

  const [scope, setScope] = useState<ScopeFilter>(isAdmin ? "all" : "mine")
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all")
  const [search, setSearch] = useState("")
  const [revokeTarget, setRevokeTarget] = useState<DeviceSummary | null>(null)

  const showAllUsers = isAdmin && scope === "all"
  const devicesQuery = useDevicesQuery(showAllUsers)
  const revokeMutation = useRevokeDeviceMutation()

  const devices = devicesQuery.data ?? []

  const counts = useMemo(() => {
    let active = 0
    let revoked = 0
    for (const d of devices) {
      if (d.revoked_at) revoked += 1
      else active += 1
    }
    return { all: devices.length, active, revoked }
  }, [devices])

  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase()
    return devices.filter((device) => {
      const isRevoked = Boolean(device.revoked_at)
      if (statusFilter === "active" && isRevoked) return false
      if (statusFilter === "revoked" && !isRevoked) return false
      if (!q) return true
      const haystack = [
        device.device_name,
        device.user_display_name,
        device.user_email,
        device.os ?? "",
        device.arch ?? "",
        device.cli_version ?? "",
        device.last_ip ?? "",
        ...(device.allowed_profiles ?? []),
      ]
        .join(" ")
        .toLowerCase()
      return haystack.includes(q)
    })
  }, [devices, statusFilter, search])

  async function handleConfirmRevoke() {
    if (!revokeTarget) return
    const target = revokeTarget
    try {
      await revokeMutation.mutateAsync(target.id)
      toast.success(t("devices.toastRevoked", { name: target.device_name }))
      setRevokeTarget(null)
    } catch (error) {
      toast.error(getErrorMessage(error))
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">
            {t("devices.title")}
          </h1>
          <p className="text-sm text-muted-foreground">{t("devices.desc")}</p>
        </div>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              value={scope}
              onValueChange={(val) => {
                if (val === "mine" || val === "all") setScope(val)
              }}
            >
              <ToggleGroupItem value="mine" className="gap-1.5 px-2.5">
                <Laptop className="size-3.5" />
                {t("devices.scopeMine")}
              </ToggleGroupItem>
              <ToggleGroupItem value="all" className="gap-1.5 px-2.5">
                <Users className="size-3.5" />
                {t("devices.scopeAll")}
              </ToggleGroupItem>
            </ToggleGroup>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void devicesQuery.refetch()}
            disabled={devicesQuery.isFetching}
          >
            <RefreshCw
              className={cn(
                "size-3.5",
                devicesQuery.isFetching && "animate-spin"
              )}
              data-icon="inline-start"
            />
            {t("common.refresh")}
          </Button>
        </div>
      </div>

      {devicesQuery.isError && (
        <Alert variant="destructive">
          <CircleAlert />
          <AlertDescription>
            {getErrorMessage(devicesQuery.error)}
          </AlertDescription>
        </Alert>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <InputGroup className="w-full sm:max-w-xs">
          <InputGroupAddon align="inline-start">
            <Search className="size-3.5 text-muted-foreground" />
          </InputGroupAddon>
          <InputGroupInput
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("devices.searchPlaceholder")}
          />
          {search && (
            <InputGroupAddon align="inline-end">
              <InputGroupButton
                size="icon-xs"
                variant="ghost"
                aria-label={t("common.clearSearch")}
                onClick={() => setSearch("")}
              >
                <X className="size-3.5" />
              </InputGroupButton>
            </InputGroupAddon>
          )}
        </InputGroup>

        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={statusFilter}
          onValueChange={(val) => {
            if (val === "all" || val === "active" || val === "revoked") {
              setStatusFilter(val)
            }
          }}
        >
          <ToggleGroupItem value="all" className="px-2.5">
            {t("devices.filterAll")} ({counts.all})
          </ToggleGroupItem>
          <ToggleGroupItem value="active" className="px-2.5">
            {t("devices.filterActive")} ({counts.active})
          </ToggleGroupItem>
          <ToggleGroupItem value="revoked" className="px-2.5">
            {t("devices.filterRevoked")} ({counts.revoked})
          </ToggleGroupItem>
        </ToggleGroup>
      </div>

      {devicesQuery.isPending ? (
        <div className="flex flex-col gap-2">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-14 w-full rounded-lg" />
          ))}
        </div>
      ) : devices.length === 0 ? (
        <Empty className="border">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Monitor />
            </EmptyMedia>
            <EmptyTitle>{t("devices.empty")}</EmptyTitle>
            <EmptyDescription>{t("devices.emptyDesc")}</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : filteredDevices.length === 0 ? (
        <Empty className="border">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Search />
            </EmptyMedia>
            <EmptyTitle>{t("devices.emptyFiltered")}</EmptyTitle>
          </EmptyHeader>
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("devices.colDevice")}</TableHead>
                {showAllUsers && <TableHead>{t("devices.colUser")}</TableHead>}
                <TableHead>{t("devices.colProfiles")}</TableHead>
                <TableHead>{t("devices.colLastSeen")}</TableHead>
                <TableHead>{t("devices.colStatus")}</TableHead>
                <TableHead className="w-24 text-right">
                  {t("devices.colActions")}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredDevices.map((device) => {
                const isRevoked = Boolean(device.revoked_at)
                const platformMeta = formatPlatformMeta(device)
                return (
                  <TableRow
                    key={device.id}
                    className={cn(isRevoked && "opacity-60")}
                  >
                    <TableCell>
                      <div className="flex items-start gap-2.5">
                        <Monitor className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                        <div className="flex min-w-0 flex-col gap-0.5">
                          <span className="truncate font-medium">
                            {device.device_name}
                          </span>
                          <span className="truncate font-mono text-xs text-muted-foreground">
                            {platformMeta ? `${platformMeta} · ` : ""}
                            {t("devices.loggedInAt", {
                              time: formatRelativeTime(
                                device.created_at,
                                locale
                              ),
                            })}
                          </span>
                        </div>
                      </div>
                    </TableCell>

                    {showAllUsers && (
                      <TableCell>
                        <div className="flex min-w-0 flex-col gap-0.5">
                          <span className="truncate text-sm font-medium">
                            {device.user_display_name || device.user_email}
                          </span>
                          {device.user_email &&
                            device.user_email !== device.user_display_name && (
                              <span className="truncate text-xs text-muted-foreground">
                                {device.user_email}
                              </span>
                            )}
                        </div>
                      </TableCell>
                    )}

                    <TableCell>
                      {device.allowed_profiles &&
                      device.allowed_profiles.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {device.allowed_profiles.map((prof) => (
                            <Badge
                              key={prof}
                              variant="outline"
                              className="font-mono text-xs"
                            >
                              {prof}
                            </Badge>
                          ))}
                        </div>
                      ) : (
                        <Badge variant="secondary" className="gap-1">
                          <Shield className="size-3" />
                          {t("devices.profilesAll")}
                        </Badge>
                      )}
                    </TableCell>

                    <TableCell>
                      <div className="flex flex-col gap-0.5">
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span className="w-fit text-sm">
                              {formatRelativeTime(device.last_seen_at, locale)}
                            </span>
                          </TooltipTrigger>
                          <TooltipContent>
                            {formatDateTime(device.last_seen_at, locale)}
                          </TooltipContent>
                        </Tooltip>
                        {device.last_ip && (
                          <span className="font-mono text-xs text-muted-foreground">
                            {device.last_ip}
                          </span>
                        )}
                      </div>
                    </TableCell>

                    <TableCell>
                      {isRevoked ? (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <Badge variant="secondary">
                              {t("devices.statusRevoked")}
                            </Badge>
                          </TooltipTrigger>
                          <TooltipContent>
                            {formatDateTime(device.revoked_at!, locale)}
                          </TooltipContent>
                        </Tooltip>
                      ) : (
                        <Badge variant="outline" className="gap-1.5">
                          <span className="size-1.5 rounded-full bg-emerald-500" />
                          {t("devices.statusActive")}
                        </Badge>
                      )}
                    </TableCell>

                    <TableCell className="text-right">
                      {!isRevoked && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:text-destructive"
                          onClick={() => setRevokeTarget(device)}
                        >
                          <LogOut className="size-3.5" data-icon="inline-start" />
                          {t("devices.revoke")}
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}

      <AlertDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => {
          if (!open && !revokeMutation.isPending) setRevokeTarget(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("devices.revokeTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("devices.revokeDesc", {
                name: revokeTarget?.device_name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revokeMutation.isPending}>
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={revokeMutation.isPending}
              onClick={(e) => {
                e.preventDefault()
                void handleConfirmRevoke()
              }}
            >
              {revokeMutation.isPending && <Spinner />}
              {revokeMutation.isPending
                ? t("devices.revoking")
                : t("devices.revokeConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

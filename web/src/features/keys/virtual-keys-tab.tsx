import {
  Check,
  CircleAlert,
  Copy,
  KeyRound,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react"
import { useEffect, useMemo, useState, type FormEvent } from "react"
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
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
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
import {
  Field,
  FieldGroup,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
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
  useCreateVirtualKeyMutation,
  useRevokeVirtualKeyMutation,
  useVirtualKeysQuery,
} from "@/hooks/use-console-queries"
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard"
import {
  getErrorMessage,
  type CreateVirtualKeyResponse,
  type VirtualKeySummary,
} from "@/lib/api"
import { formatDateTime, formatRelativeTime } from "@/lib/format"
import { useI18n, type MessageKey } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import { isCustomImageIcon, ProviderGlyph } from "@/lib/provider-glyphs"
import { cn } from "@/lib/utils"

const TTL_PRESETS: { labelKey: MessageKey; seconds: string }[] = [
  { labelKey: "vkeys.ttl1h", seconds: "3600" },
  { labelKey: "vkeys.ttl24h", seconds: "86400" },
  { labelKey: "vkeys.ttl7d", seconds: "604800" },
  { labelKey: "vkeys.ttl30d", seconds: "2592000" },
]

export function VirtualKeysTab() {
  const { activeProfile, activeProfileMeta, canIssueKeys } = useActiveProfile()
  const { locale, t } = useI18n()
  const { copiedKey, copy } = useCopyToClipboard()
  const vkeysQuery = useVirtualKeysQuery(activeProfile, Boolean(activeProfile))
  const createKey = useCreateVirtualKeyMutation()
  const revokeKey = useRevokeVirtualKeyMutation()

  const platforms = activeProfileMeta?.platforms ?? []
  const platformById = useMemo(
    () => new Map(platforms.map((p) => [p.id, p])),
    [platforms]
  )
  const [createOpen, setCreateOpen] = useState(false)
  const [platformId, setPlatformId] = useState(platforms[0]?.id ?? "")
  const [ttlSecs, setTtlSecs] = useState("86400")
  const [issued, setIssued] = useState<CreateVirtualKeyResponse | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<VirtualKeySummary | null>(
    null
  )
  const [error, setError] = useState("")

  useEffect(() => {
    setPlatformId(platforms[0]?.id ?? "")
    setError("")
  }, [activeProfile, platforms])

  if (!activeProfile) {
    return (
      <Empty className="border py-14">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <KeyRound />
          </EmptyMedia>
          <EmptyTitle>{t("vkeys.cannotIssueTitle")}</EmptyTitle>
          <EmptyDescription>{t("vkeys.selectProfile")}</EmptyDescription>
        </EmptyHeader>
      </Empty>
    )
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!platformId) return
    setError("")
    try {
      const res = await createKey.mutateAsync({
        profile: activeProfile,
        platform: platformId,
        ttl_secs: Number(ttlSecs),
      })
      setIssued(res)
      toast.success(
        t("vkeys.toastGenerated", {
          profile: activeProfile,
          platform: res.platform,
        })
      )
    } catch (err) {
      const msg = getErrorMessage(err)
      setError(msg)
      toast.error(msg)
    }
  }

  async function handleConfirmRevoke() {
    if (!revokeTarget) return
    const target = revokeTarget
    try {
      await revokeKey.mutateAsync(target.id)
      toast.success(
        t("vkeys.toastRevoked", { platform: target.platform_id })
      )
      setRevokeTarget(null)
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const vkeys = vkeysQuery.data ?? []
  const nowSec = Math.floor(Date.now() / 1000)
  const canCreate = canIssueKeys && platforms.length > 0
  const restrictionDesc = !canIssueKeys
    ? t("vkeys.cannotIssueDesc", { profile: activeProfile })
    : platforms.length === 0
      ? t("vkeys.noPlatformsDesc", { profile: activeProfile })
      : null

  const envSnippet = issued
    ? `export ${issued.platform
        .replace(/[^a-zA-Z0-9]+/g, "_")
        .replace(/^_+|_+$/g, "")
        .toUpperCase()}_TOKEN="${issued.virtual_key}"`
    : ""

  function openCreateDialog() {
    setError("")
    setIssued(null)
    setCreateOpen(true)
  }

  return (
    <div className="flex flex-col gap-4">
      {vkeysQuery.isError && (
        <Alert variant="destructive" role="alert">
          <CircleAlert />
          <AlertDescription>
            {getErrorMessage(vkeysQuery.error)}
          </AlertDescription>
        </Alert>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          {restrictionDesc && (
            <p className="text-xs text-muted-foreground">{restrictionDesc}</p>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="icon-sm"
                aria-label={t("common.refresh")}
                onClick={() => void vkeysQuery.refetch()}
                disabled={vkeysQuery.isFetching}
              >
                <RefreshCw
                  className={cn(vkeysQuery.isFetching && "animate-spin")}
                />
              </Button>
            </TooltipTrigger>
            <TooltipContent>{t("common.refresh")}</TooltipContent>
          </Tooltip>
          {canCreate && (
            <Button type="button" size="sm" onClick={openCreateDialog}>
              <Plus data-icon="inline-start" />
              {t("vkeys.newButton")}
            </Button>
          )}
        </div>
      </div>

      {vkeysQuery.isLoading ? (
        <div className="overflow-hidden rounded-lg border" role="status">
          <span className="sr-only">{t("common.loading")}</span>
          <Table>
            <TableHeader className="bg-muted/40">
              <TableRow className="hover:bg-transparent">
                <TableHead>{t("vkeys.colPlatform")}</TableHead>
                <TableHead>{t("vkeys.colStatus")}</TableHead>
                <TableHead className="text-right">
                  {t("vkeys.colCreated")}
                </TableHead>
                <TableHead className="text-right">
                  {t("vkeys.colExpires")}
                </TableHead>
                <TableHead className="w-12" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {Array.from({ length: 3 }).map((_, idx) => (
                <TableRow key={idx} className="hover:bg-transparent">
                  <TableCell>
                    <Skeleton className="h-5 w-36" />
                  </TableCell>
                  <TableCell>
                    <Skeleton className="h-5 w-14" />
                  </TableCell>
                  <TableCell>
                    <Skeleton className="ml-auto h-4 w-16" />
                  </TableCell>
                  <TableCell>
                    <Skeleton className="ml-auto h-4 w-16" />
                  </TableCell>
                  <TableCell>
                    <Skeleton className="ml-auto h-6 w-6" />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      ) : vkeysQuery.isError && vkeys.length === 0 ? null : vkeys.length ===
        0 ? (
        <Empty className="border py-14">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <KeyRound />
            </EmptyMedia>
            <EmptyDescription>{t("vkeys.listEmpty")}</EmptyDescription>
          </EmptyHeader>
          {canCreate && (
            <EmptyContent>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={openCreateDialog}
              >
                <Plus data-icon="inline-start" />
                {t("vkeys.newButton")}
              </Button>
            </EmptyContent>
          )}
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader className="bg-muted/40">
              <TableRow className="hover:bg-transparent">
                <TableHead>{t("vkeys.colPlatform")}</TableHead>
                <TableHead>{t("vkeys.colStatus")}</TableHead>
                <TableHead className="text-right">
                  {t("vkeys.colCreated")}
                </TableHead>
                <TableHead className="text-right">
                  {t("vkeys.colExpires")}
                </TableHead>
                <TableHead className="w-12 text-right">
                  <span className="sr-only">{t("vkeys.colActions")}</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {vkeys.map((vk) => {
                const meta = platformById.get(vk.platform_id)
                const isExpired =
                  vk.expires_at !== null && vk.expires_at <= nowSec
                const displayName = meta
                  ? meta.id === meta.provider_id
                    ? meta.provider_name
                    : meta.id
                  : vk.platform_id
                const shortId =
                  vk.id.length > 12 ? `${vk.id.slice(0, 12)}…` : vk.id
                return (
                  <TableRow key={vk.id}>
                    <TableCell>
                      <div className="flex items-center gap-2.5">
                        <Avatar size="sm">
                          {meta && isCustomImageIcon(meta.provider_icon) && (
                            <AvatarImage
                              src={meta.provider_icon}
                              alt={meta.provider_name}
                            />
                          )}
                          <AvatarFallback>
                            <ProviderGlyph
                              icon={meta?.provider_icon}
                              providerId={meta?.provider_id ?? vk.platform_id}
                              className="size-3.5"
                            />
                          </AvatarFallback>
                        </Avatar>
                        <div className="flex min-w-0 flex-col gap-0.5">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate font-medium">
                              {displayName}
                            </span>
                            {displayName.toLowerCase() !==
                              vk.platform_id.toLowerCase() && (
                              <Badge variant="outline" className="font-mono">
                                {vk.platform_id}
                              </Badge>
                            )}
                          </div>
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <code className="w-fit cursor-default font-mono text-xs text-muted-foreground">
                                {shortId}
                              </code>
                            </TooltipTrigger>
                            <TooltipContent className="font-mono">
                              {vk.id}
                            </TooltipContent>
                          </Tooltip>
                        </div>
                      </div>
                    </TableCell>

                    <TableCell>
                      {isExpired ? (
                        <Badge variant="outline">
                          {t("keys.statusExpired")}
                        </Badge>
                      ) : (
                        <Badge variant="secondary">
                          {t("keys.statusActive")}
                        </Badge>
                      )}
                    </TableCell>

                    <TableCell className="text-right text-xs text-muted-foreground tabular-nums">
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <span className="cursor-default whitespace-nowrap">
                            {formatRelativeTime(vk.created_at, locale)}
                          </span>
                        </TooltipTrigger>
                        <TooltipContent className="tabular-nums">
                          {formatDateTime(vk.created_at, locale)}
                        </TooltipContent>
                      </Tooltip>
                    </TableCell>

                    <TableCell className="text-right text-xs tabular-nums">
                      {vk.expires_at === null ? (
                        <span className="text-muted-foreground">
                          {t("vkeys.neverExpires")}
                        </span>
                      ) : (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span
                              className={cn(
                                "cursor-default whitespace-nowrap",
                                isExpired
                                  ? "text-muted-foreground"
                                  : "text-foreground"
                              )}
                            >
                              {formatRelativeTime(vk.expires_at, locale)}
                            </span>
                          </TooltipTrigger>
                          <TooltipContent className="tabular-nums">
                            {formatDateTime(vk.expires_at, locale)}
                          </TooltipContent>
                        </Tooltip>
                      )}
                    </TableCell>

                    <TableCell className="text-right">
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={t("vkeys.colActions")}
                          >
                            <MoreHorizontal />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuGroup>
                            <DropdownMenuItem
                              onSelect={() =>
                                void copy(vk.id, {
                                  key: `id-${vk.id}`,
                                  toast: true,
                                })
                              }
                            >
                              <Copy />
                              {t("common.copyId")}
                            </DropdownMenuItem>
                          </DropdownMenuGroup>
                          <DropdownMenuSeparator />
                          <DropdownMenuGroup>
                            <DropdownMenuItem
                              variant="destructive"
                              onSelect={() => setRevokeTarget(vk)}
                            >
                              <Trash2 />
                              {t("vkeys.revoke")}
                            </DropdownMenuItem>
                          </DropdownMenuGroup>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}

      <Dialog
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open)
          if (!open) setError("")
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {issued ? (
            <>
              <DialogHeader>
                <DialogTitle>{t("vkeys.dialogTitle")}</DialogTitle>
                <DialogDescription>
                  {t("vkeys.dialogDescBefore")}{" "}
                  <code className="font-mono">cx exec</code>{" "}
                  {t("vkeys.dialogDescAfter")}
                </DialogDescription>
              </DialogHeader>

              <FieldGroup className="gap-4">
                <Field>
                  <FieldLabel htmlFor="issued-vk-value">
                    {t("vkeys.keyLabel")}
                  </FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="issued-vk-value"
                      readOnly
                      value={issued.virtual_key}
                      onFocus={(e) => e.target.select()}
                      className="font-mono text-xs"
                    />
                    <InputGroupAddon align="inline-end">
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <InputGroupButton
                            type="button"
                            size="icon-xs"
                            aria-label={t("common.copy")}
                            onClick={() =>
                              void copy(issued.virtual_key, {
                                key: "vk-value",
                                toast: true,
                              })
                            }
                          >
                            {copiedKey === "vk-value" ? <Check /> : <Copy />}
                          </InputGroupButton>
                        </TooltipTrigger>
                        <TooltipContent>
                          {copiedKey === "vk-value"
                            ? t("common.copied")
                            : t("common.copy")}
                        </TooltipContent>
                      </Tooltip>
                    </InputGroupAddon>
                  </InputGroup>
                </Field>

                <Field>
                  <FieldLabel htmlFor="issued-vk-env">
                    {t("vkeys.envSnippetLabel")}
                  </FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="issued-vk-env"
                      readOnly
                      value={envSnippet}
                      onFocus={(e) => e.target.select()}
                      className="font-mono text-xs"
                    />
                    <InputGroupAddon align="inline-end">
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <InputGroupButton
                            type="button"
                            size="icon-xs"
                            aria-label={t("vkeys.copyEnv")}
                            onClick={() =>
                              void copy(envSnippet, {
                                key: "vk-env",
                                toast: true,
                              })
                            }
                          >
                            {copiedKey === "vk-env" ? <Check /> : <Copy />}
                          </InputGroupButton>
                        </TooltipTrigger>
                        <TooltipContent>
                          {copiedKey === "vk-env"
                            ? t("common.copied")
                            : t("vkeys.copyEnv")}
                        </TooltipContent>
                      </Tooltip>
                    </InputGroupAddon>
                  </InputGroup>
                </Field>
              </FieldGroup>

              <DialogFooter>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => setCreateOpen(false)}
                >
                  {t("common.done")}
                </Button>
              </DialogFooter>
            </>
          ) : (
            <>
              <DialogHeader>
                <DialogTitle>{t("vkeys.title")}</DialogTitle>
                <DialogDescription className="sr-only">
                  {t("vkeys.descBefore")}{" "}
                  <code className="font-mono">cx exec</code>{" "}
                  {t("vkeys.descMid")}{" "}
                  <code className="font-mono">.env</code> {t("vkeys.descAfter")}
                </DialogDescription>
              </DialogHeader>

              <form onSubmit={handleSubmit} className="flex flex-col gap-5">
                <FieldGroup className="gap-4">
                  <Field>
                    <FieldLabel htmlFor="vk-platform">
                      {t("vkeys.targetPlatform")}
                    </FieldLabel>
                    <Select
                      value={platformId}
                      onValueChange={setPlatformId}
                      disabled={createKey.isPending}
                    >
                      <SelectTrigger
                        id="vk-platform"
                        className="w-full font-mono text-xs"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {platforms.map((p) => (
                            <SelectItem key={p.id} value={p.id}>
                              <span className="flex items-center gap-2">
                                {isCustomImageIcon(p.provider_icon) ? (
                                  <Avatar size="sm" className="size-4">
                                    <AvatarImage
                                      src={p.provider_icon}
                                      alt={p.provider_name}
                                    />
                                    <AvatarFallback>
                                      <ProviderGlyph
                                        providerId={p.provider_id}
                                        className="size-3"
                                      />
                                    </AvatarFallback>
                                  </Avatar>
                                ) : (
                                  <ProviderGlyph
                                    icon={p.provider_icon}
                                    providerId={p.provider_id}
                                    className="size-3.5 shrink-0"
                                  />
                                )}
                                <span>
                                  {p.id === p.provider_id
                                    ? p.provider_name
                                    : p.id}
                                </span>
                              </span>
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>

                  <Field>
                    <FieldTitle id="vk-ttl-label">{t("vkeys.ttl")}</FieldTitle>
                    <ToggleGroup
                      type="single"
                      variant="outline"
                      size="sm"
                      spacing={0}
                      aria-labelledby="vk-ttl-label"
                      value={ttlSecs}
                      onValueChange={(v) => v && setTtlSecs(v)}
                      disabled={createKey.isPending}
                      className="w-full sm:w-fit"
                    >
                      {TTL_PRESETS.map((preset) => (
                        <ToggleGroupItem
                          key={preset.seconds}
                          value={preset.seconds}
                          className="flex-1 sm:flex-none sm:px-3"
                        >
                          {t(preset.labelKey)}
                        </ToggleGroupItem>
                      ))}
                    </ToggleGroup>
                  </Field>

                  {error && (
                    <Alert variant="destructive" role="alert">
                      <CircleAlert />
                      <AlertDescription>{error}</AlertDescription>
                    </Alert>
                  )}
                </FieldGroup>

                <DialogFooter>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setCreateOpen(false)}
                    disabled={createKey.isPending}
                  >
                    {t("common.cancel")}
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={createKey.isPending}
                  >
                    {createKey.isPending ? (
                      <Spinner data-icon="inline-start" />
                    ) : (
                      <KeyRound data-icon="inline-start" />
                    )}
                    {createKey.isPending
                      ? t("vkeys.generating")
                      : t("vkeys.generate")}
                  </Button>
                </DialogFooter>
              </form>
            </>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => {
          if (!open && !revokeKey.isPending) setRevokeTarget(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("vkeys.revokeConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("vkeys.revokeConfirmDesc", {
                profile: revokeTarget?.profile_name ?? activeProfile,
                platform: revokeTarget?.platform_id ?? "",
                id: revokeTarget?.id ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revokeKey.isPending}>
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={revokeKey.isPending}
              onClick={(e) => {
                e.preventDefault()
                void handleConfirmRevoke()
              }}
            >
              {revokeKey.isPending && <Spinner data-icon="inline-start" />}
              {revokeKey.isPending
                ? t("vkeys.revoking")
                : t("vkeys.confirmRevoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

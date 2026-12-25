import {
  ArrowDown,
  ArrowUp,
  Blocks,
  Check,
  ChevronRight,
  ChevronsUpDown,
  CircleAlert,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  MoreHorizontal,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Save,
  Shield,
  SlidersHorizontal,
  Trash2,
} from "lucide-react"
import { useQueryClient } from "@tanstack/react-query"
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react"
import { toast } from "sonner"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion"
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
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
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
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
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
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import { ScrollArea } from "@/components/ui/scroll-area"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { CustomProviderDialog } from "@/features/platforms/custom-provider-dialog"
import { PlatformSimulator } from "@/features/platforms/platform-simulator"
import { RuleEditorDialog } from "@/features/policies/rule-editor-dialog"
import {
  useProfileDetailQuery,
  useUpdateProfileMutation,
  useUpsertSecretMutation,
} from "@/hooks/use-console-queries"
import {
  getErrorMessage,
  type Oauth2DeviceStartResponse,
  type PlatformDetail,
  type PlatformSpec,
  type PolicyRule,
  type ProfileDetail,
  type ProviderCatalogEntry,
  type SecretBinding,
  type SecretMeta,
  type SecretScope,
} from "@/lib/api"
import { useAuth } from "@/lib/auth"
import {
  formatDateTime,
  formatRelativeTime,
  getDecisionBadgeProps,
} from "@/lib/format"
import { useI18n, type Locale } from "@/lib/i18n"
import type { PolicySimulationResult } from "@/lib/policy-matcher"
import { useActiveProfile } from "@/lib/profile-context"
import { isCustomImageIcon, ProviderGlyph } from "@/lib/provider-glyphs"
import {
  useUnsavedChanges,
  useUnsavedChangesGuard,
} from "@/lib/unsaved-changes"
import { cn } from "@/lib/utils"

const IDENTIFIER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/

function displayProviderName(
  providerId: string,
  providerName: string,
  locale: Locale
): string {
  if (providerId === "generic-http" && locale === "en") {
    return "Custom HTTP"
  }
  return providerName
}

function suggestEnvVar(id: string): string {
  const clean = id
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase()
  return clean ? `${clean}_TOKEN` : "API_TOKEN"
}

function getDefaultPreset(provider: ProviderCatalogEntry): string {
  const presetNames = Object.keys(provider.presets)
  if (provider.presets.readonly) return "readonly"
  if (provider.presets.full) return "full"
  return presetNames[0] ?? "none"
}

function getInitialParams(
  provider: ProviderCatalogEntry
): Record<string, string> {
  const initial: Record<string, string> = {}
  for (const p of provider.params) {
    if (p.default) initial[p.name] = p.default
  }
  return initial
}

export interface InitialSimParams {
  method?: string
  host?: string
  path?: string
  mcpMethod?: string
  mcpTool?: string
  openAllowRule?: boolean
}

interface PlatformsPageProps {
  initialPlatform?: string
  initialTab?: "rules" | "secrets" | "params"
  openAdd?: boolean
  initialSim?: InitialSimParams
  onPlatformChange?: (platformId: string | undefined) => void
}

function ProviderAvatar({
  icon,
  providerId,
  name,
  size = "default",
}: {
  icon?: string | null
  providerId: string
  name: string
  size?: "sm" | "default" | "lg"
}) {
  return (
    <Avatar size={size}>
      {isCustomImageIcon(icon) && <AvatarImage src={icon} alt={name} />}
      <AvatarFallback className="text-foreground">
        <ProviderGlyph
          icon={icon}
          providerId={providerId}
          className={cn(
            size === "sm" && "size-3.5",
            size === "default" && "size-4",
            size === "lg" && "size-5"
          )}
        />
      </AvatarFallback>
    </Avatar>
  )
}

export function RuleDecisionBadge({ decision }: { decision: string }) {
  const { t } = useI18n()
  const { variant, labelKey } = getDecisionBadgeProps(decision)
  return <Badge variant={variant}>{labelKey ? t(labelKey) : decision}</Badge>
}

export function MethodBadges({ methods }: { methods: string[] }) {
  const normalized = methods.filter((m) => m.trim() !== "")
  if (normalized.length === 0 || normalized.includes("*")) {
    return <span className="font-mono text-xs text-muted-foreground">*</span>
  }
  return (
    <span className="font-mono text-xs">
      {normalized.map((method, idx) => {
        const upper = method.toUpperCase()
        return (
          <span key={method}>
            {idx > 0 && <span className="text-muted-foreground">, </span>}
            <span
              className={cn(
                upper === "DELETE" ? "text-destructive" : "text-foreground"
              )}
            >
              {upper}
            </span>
          </span>
        )
      })}
    </span>
  )
}

export function McpRuleBadges({ rule }: { rule: PolicyRule }) {
  const hasMethods = Boolean(rule.mcp_methods && rule.mcp_methods.length > 0)
  const hasTools = Boolean(rule.mcp_tools && rule.mcp_tools.length > 0)
  const hasAws = Boolean(rule.aws_actions && rule.aws_actions.length > 0)
  if (!hasMethods && !hasTools && !hasAws) {
    return <span className="font-mono text-xs text-muted-foreground">—</span>
  }
  return (
    <div className="flex flex-col gap-0.5 font-mono text-xs text-muted-foreground">
      {hasMethods && (
        <span className="truncate">mcp: {rule.mcp_methods!.join(", ")}</span>
      )}
      {hasTools && (
        <span className="truncate">tools: {rule.mcp_tools!.join(", ")}</span>
      )}
      {hasAws && (
        <span className="truncate">aws: {rule.aws_actions!.join(", ")}</span>
      )}
    </div>
  )
}

export function PresetRulesTable({
  rules,
  matchedIndex,
  matchedDecision,
}: {
  rules: PolicyRule[]
  matchedIndex?: number | null
  matchedDecision?: "allow" | "deny"
}) {
  const { t } = useI18n()
  return (
    <div className="overflow-hidden rounded-lg border">
      <Table>
        <TableHeader className="bg-muted/40 [&_th]:first:pl-4 [&_th]:last:pr-4">
          <TableRow className="hover:bg-transparent">
            <TableHead className="w-28">{t("platforms.colAction")}</TableHead>
            <TableHead className="w-36">{t("platforms.colMethod")}</TableHead>
            <TableHead>{t("platforms.colHost")}</TableHead>
            <TableHead>{t("platforms.colPath")}</TableHead>
            <TableHead>{t("platforms.colMcp")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody className="[&_td]:first:pl-4 [&_td]:last:pr-4">
          {rules.map((rule, idx) => {
            const isMatched = matchedIndex === idx
            return (
              <TableRow
                key={idx}
                className={cn(
                  isMatched &&
                    (matchedDecision === "deny"
                      ? "bg-destructive/10 hover:bg-destructive/15"
                      : "bg-accent hover:bg-accent")
                )}
              >
                <TableCell>
                  <div className="flex items-center gap-1.5">
                    <RuleDecisionBadge decision={rule.effect} />
                    {isMatched && (
                      <Badge variant="outline">
                        {t("platforms.matchedRule")}
                      </Badge>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <MethodBadges methods={rule.methods} />
                </TableCell>
                <TableCell className="font-mono text-xs">
                  {rule.hosts.join(", ") || "*"}
                </TableCell>
                <TableCell className="font-mono text-xs text-muted-foreground">
                  {rule.paths.join(", ") || "/**"}
                </TableCell>
                <TableCell>
                  <McpRuleBadges rule={rule} />
                </TableCell>
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
    </div>
  )
}

function SecretNameInput({
  id,
  value,
  onChange,
  placeholder,
  scope,
  sharedSecrets,
  disabled = false,
}: {
  id: string
  value: string
  onChange: (value: string) => void
  placeholder: string
  scope: SecretScope
  sharedSecrets: SecretMeta[]
  disabled?: boolean
}) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const canPick = scope === "shared" && sharedSecrets.length > 0

  return (
    <InputGroup data-disabled={disabled || undefined}>
      <InputGroupInput
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        disabled={disabled}
        autoComplete="off"
        className="font-mono text-xs"
      />
      {canPick && (
        <InputGroupAddon align="inline-end">
          <Popover modal open={open} onOpenChange={setOpen}>
            <Tooltip>
              <TooltipTrigger asChild>
                <PopoverTrigger asChild>
                  <InputGroupButton
                    type="button"
                    size="icon-xs"
                    disabled={disabled}
                    aria-label={t("platforms.pickSharedSecret")}
                  >
                    <ChevronsUpDown />
                  </InputGroupButton>
                </PopoverTrigger>
              </TooltipTrigger>
              <TooltipContent>{t("platforms.pickSharedSecret")}</TooltipContent>
            </Tooltip>
            <PopoverContent align="end" className="w-72 p-0">
              <Command>
                <CommandInput placeholder={t("platforms.searchSecrets")} />
                <CommandList>
                  <CommandEmpty>
                    {t("platforms.noMatchingSecrets")}
                  </CommandEmpty>
                  <CommandGroup>
                    {sharedSecrets.map((secret) => (
                      <CommandItem
                        key={secret.name}
                        value={secret.name}
                        data-checked={value === secret.name || undefined}
                        onSelect={() => {
                          onChange(secret.name)
                          setOpen(false)
                        }}
                      >
                        <KeyRound className="text-muted-foreground" />
                        <span className="min-w-0 flex-1 truncate font-mono text-xs">
                          {secret.name}
                        </span>
                      </CommandItem>
                    ))}
                  </CommandGroup>
                </CommandList>
              </Command>
            </PopoverContent>
          </Popover>
        </InputGroupAddon>
      )}
    </InputGroup>
  )
}

export interface SecretValueTarget {
  slot: string
  field: string
  secretName: string
  scope: SecretScope
  configured: boolean
}

export function Oauth2ConnectPanel({
  profileName,
  platformId,
  connect,
}: {
  profileName: string
  platformId: string
  connect: NonNullable<PlatformDetail["oauth2_connect"]>
}) {
  const { t } = useI18n()
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  const [scopesText, setScopesText] = useState(() =>
    connect.default_scopes.join("\n")
  )
  const [submitting, setSubmitting] = useState(false)
  const [deviceSession, setDeviceSession] =
    useState<Oauth2DeviceStartResponse | null>(null)
  const pollTimerRef = useRef<number | null>(null)

  const clearPollTimer = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }

  useEffect(() => {
    setScopesText(connect.default_scopes.join("\n"))
    clearPollTimer()
    setDeviceSession(null)
    setSubmitting(false)
  }, [platformId, connect.default_scopes])

  useEffect(() => clearPollTimer, [])

  const parseScopes = () =>
    scopesText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)

  const handleCopyCallback = async () => {
    if (!connect.callback_url) return
    try {
      await navigator.clipboard.writeText(connect.callback_url)
      toast.success(t("platforms.oauth2CallbackCopied"))
    } catch {
      toast.error(connect.callback_url)
    }
  }

  const handleCopyUserCode = async () => {
    if (!deviceSession) return
    try {
      await navigator.clipboard.writeText(deviceSession.user_code)
      toast.success(t("platforms.oauth2DeviceCodeCopied"))
    } catch {
      toast.error(deviceSession.user_code)
    }
  }

  const handleCancelDevice = () => {
    clearPollTimer()
    setDeviceSession(null)
    setSubmitting(false)
  }

  const scheduleDevicePoll = (txId: string, intervalSecs: number) => {
    clearPollTimer()
    pollTimerRef.current = window.setTimeout(async () => {
      if (!api) return
      try {
        const res = await api.pollPlatformOauth2Device(
          profileName,
          platformId,
          txId
        )
        if (res.status === "pending") {
          scheduleDevicePoll(txId, intervalSecs)
          return
        }
        if (res.status === "slow_down") {
          scheduleDevicePoll(txId, Math.min(intervalSecs + 5, 30))
          return
        }
        clearPollTimer()
        setDeviceSession(null)
        setSubmitting(false)
        if (res.status === "connected") {
          toast.success(
            t("platforms.oauth2ConnectedToast", { platform: platformId })
          )
          await refreshContext()
          await queryClient.invalidateQueries({
            queryKey: ["console", "profile"],
          })
        } else if (res.status === "expired") {
          toast.error(t("platforms.oauth2DeviceExpired"))
        } else if (res.status === "denied") {
          toast.error(
            t("platforms.oauth2DeviceDenied", {
              detail: res.error || "access_denied",
            })
          )
        }
      } catch (error) {
        clearPollTimer()
        setDeviceSession(null)
        setSubmitting(false)
        toast.error(getErrorMessage(error))
      }
    }, Math.max(intervalSecs, 2) * 1000)
  }

  const handleConnect = async () => {
    if (!api) return
    const scopes = parseScopes()
    setSubmitting(true)
    try {
      if (connect.flow === "device_code") {
        const res = await api.startPlatformOauth2Device(
          profileName,
          platformId,
          scopes
        )
        setDeviceSession(res)
        scheduleDevicePoll(res.tx_id, res.interval || 5)
      } else {
        const res = await api.startPlatformOauth2(
          profileName,
          platformId,
          scopes
        )
        window.location.assign(res.authorize_url)
      }
    } catch (error) {
      toast.error(getErrorMessage(error))
      setSubmitting(false)
    }
  }

  const isDeviceFlow = connect.flow === "device_code"

  return (
    <div className="rounded-lg border bg-card p-4 flex flex-col gap-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-medium">
          <KeyRound className="size-4 text-muted-foreground" />
          <span>{t("platforms.oauth2Title")}</span>
        </div>
      </div>

      {!isDeviceFlow && connect.callback_url && (
        <div className="flex flex-col gap-1.5">
          <span className="text-xs text-muted-foreground">
            {t("platforms.oauth2CallbackLabel")}
          </span>
          <div className="flex items-center gap-2">
            <code className="flex-1 rounded-md border bg-muted/50 px-2.5 py-1.5 font-mono text-xs break-all">
              {connect.callback_url}
            </code>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleCopyCallback}
            >
              <Copy className="size-3.5" />
            </Button>
          </div>
        </div>
      )}

      <div className="flex flex-col gap-1.5">
        <span className="text-xs text-muted-foreground">
          {t("platforms.oauth2ScopesLabel")}
        </span>
        <textarea
          rows={isDeviceFlow ? 2 : 3}
          value={scopesText}
          disabled={Boolean(deviceSession)}
          onChange={(e) => setScopesText(e.target.value)}
          className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-60"
        />
      </div>

      {!connect.client_credentials_ready && (
        <p className="text-xs text-muted-foreground">
          {t("platforms.oauth2NeedClientCreds")}
        </p>
      )}

      {deviceSession ? (
        <div className="rounded-md border bg-muted/40 p-3 flex flex-col gap-2.5">
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">
              {t("platforms.oauth2DeviceCodeLabel")}
            </span>
            <div className="flex items-center gap-2">
              <code className="flex-1 rounded-md border bg-background px-3 py-1.5 font-mono text-sm font-semibold tracking-wider">
                {deviceSession.user_code}
              </code>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleCopyUserCode}
              >
                <Copy className="size-3.5" />
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <RefreshCw className="size-3.5 animate-spin" />
              <span>{t("platforms.oauth2DeviceWaiting")}</span>
            </div>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleCancelDevice}
              >
                {t("platforms.oauth2DeviceCancel")}
              </Button>
              <Button asChild size="sm">
                <a
                  href={
                    deviceSession.verification_uri_complete ||
                    deviceSession.verification_uri
                  }
                  target="_blank"
                  rel="noreferrer"
                >
                  <ExternalLink className="size-3.5" />
                  {t("platforms.oauth2DeviceOpenLink")}
                </a>
              </Button>
            </div>
          </div>
        </div>
      ) : (
        <div className="flex justify-end">
          <Button
            type="button"
            size="sm"
            disabled={!connect.can_connect || submitting}
            onClick={handleConnect}
          >
            <ExternalLink className="size-3.5" />
            {submitting
              ? t("platforms.oauth2Connecting")
              : isDeviceFlow
                ? t("platforms.oauth2DeviceStartButton")
                : t("platforms.oauth2ConnectButton")}
          </Button>
        </div>
      )}
    </div>
  )
}

export function SecretValueDialog({
  target,
  encryptionReady,
  onOpenChange,
}: {
  target: SecretValueTarget | null
  encryptionReady: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useI18n()
  const upsertSecret = useUpsertSecretMutation()
  const [value, setValue] = useState("")
  const [revealed, setRevealed] = useState(false)
  const [error, setError] = useState("")

  useEffect(() => {
    if (target) {
      setValue("")
      setRevealed(false)
      setError("")
    }
  }, [target])

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!target || !encryptionReady || upsertSecret.isPending) return
    if (!value.trim()) {
      setError(t("platforms.errEmptySecret", { field: target.field }))
      return
    }
    setError("")
    try {
      await upsertSecret.mutateAsync({
        name: target.secretName,
        scope: target.scope,
        fields: { [target.field]: value },
      })
      toast.success(t("platforms.toastSecretSaved", { name: target.secretName }))
      setValue("")
      setRevealed(false)
      onOpenChange(false)
    } catch (err) {
      const msg = getErrorMessage(err)
      setError(msg)
      toast.error(msg)
    }
  }

  return (
    <Dialog open={Boolean(target)} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        {target && (
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle className="flex flex-wrap items-center gap-2">
                <span>
                  {target.configured
                    ? t("platforms.rotateSecret")
                    : t("platforms.setSecret")}
                </span>
                <Badge variant="secondary" className="font-mono">
                  {target.slot}
                </Badge>
              </DialogTitle>
              <DialogDescription className="sr-only">
                {t("platforms.secretDialogDesc")}
              </DialogDescription>
            </DialogHeader>

            <FieldGroup className="gap-4">
              <Field>
                <FieldTitle className="text-xs text-muted-foreground">
                  {t("platforms.bindingName")}
                </FieldTitle>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="secondary">
                    {target.scope === "shared"
                      ? t("platforms.secretSharedTag")
                      : t("platforms.secretPersonalTag")}
                  </Badge>
                  <code className="font-mono text-xs text-foreground">
                    {target.secretName}
                  </code>
                </div>
              </Field>

              <Field data-invalid={Boolean(error) || undefined}>
                <FieldLabel
                  htmlFor="dialog-secret-value"
                  className="font-mono text-xs"
                >
                  {target.field}
                </FieldLabel>
                <InputGroup>
                  <InputGroupInput
                    id="dialog-secret-value"
                    type={revealed ? "text" : "password"}
                    value={value}
                    onChange={(e) => {
                      setValue(e.target.value)
                      if (error) setError("")
                    }}
                    placeholder={
                      target.configured
                        ? t("platforms.secretPlaceholderOverwrite", {
                            field: target.field,
                          })
                        : t("platforms.secretPlaceholderNew", {
                            field: target.field,
                          })
                    }
                    disabled={!encryptionReady || upsertSecret.isPending}
                    aria-invalid={Boolean(error) || undefined}
                    autoComplete="off"
                    autoFocus
                    className="font-mono text-xs"
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupButton
                      type="button"
                      size="icon-xs"
                      disabled={!encryptionReady || upsertSecret.isPending}
                      aria-label={revealed ? t("common.hide") : t("common.show")}
                      onClick={() => setRevealed((r) => !r)}
                    >
                      {revealed ? <EyeOff /> : <Eye />}
                    </InputGroupButton>
                  </InputGroupAddon>
                </InputGroup>
                {error && <FieldError>{error}</FieldError>}
              </Field>
            </FieldGroup>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => onOpenChange(false)}
                disabled={upsertSecret.isPending}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                disabled={
                  !encryptionReady || upsertSecret.isPending || !value.trim()
                }
              >
                {upsertSecret.isPending ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <Save data-icon="inline-start" />
                )}
                {upsertSecret.isPending
                  ? t("common.saving")
                  : t("platforms.saveSecret")}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

interface BindingTarget {
  slot: string
  scope: SecretScope
  name: string
}

function EditBindingDialog({
  target,
  profileName,
  platformId,
  sharedSecrets,
  saving,
  onOpenChange,
  onSaveBinding,
}: {
  target: BindingTarget | null
  profileName: string
  platformId: string
  sharedSecrets: SecretMeta[]
  saving: boolean
  onOpenChange: (open: boolean) => void
  onSaveBinding: (
    slot: string,
    scope: SecretScope,
    name: string
  ) => Promise<void>
}) {
  const { t } = useI18n()
  const [scope, setScope] = useState<SecretScope>("shared")
  const [name, setName] = useState("")
  const [error, setError] = useState("")

  useEffect(() => {
    if (target) {
      setScope(target.scope)
      setName(target.name)
      setError("")
    }
  }, [target])

  function handleScopeChange(nextScope: SecretScope) {
    setScope(nextScope)
    setName(nextScope === "shared" ? `${profileName}/${platformId}` : platformId)
    setError("")
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!target || saving) return
    const trimmed = name.trim()
    if (!trimmed) {
      setError(t("platforms.errRequiredParam", { name: t("platforms.bindingName") }))
      return
    }
    setError("")
    try {
      await onSaveBinding(target.slot, scope, trimmed)
      onOpenChange(false)
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  return (
    <Dialog open={Boolean(target)} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        {target && (
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle className="flex flex-wrap items-center gap-2">
                <span>{t("platforms.editBinding")}</span>
                <Badge variant="secondary" className="font-mono">
                  {target.slot}
                </Badge>
              </DialogTitle>
              <DialogDescription className="sr-only">
                {t("platforms.editBindingDesc")}
              </DialogDescription>
            </DialogHeader>

            <FieldGroup className="gap-4">
              <Field>
                <FieldLabel htmlFor="dialog-binding-scope">
                  {t("platforms.secretScope")}
                </FieldLabel>
                <Select
                  value={scope}
                  onValueChange={(v) => handleScopeChange(v as SecretScope)}
                  disabled={saving}
                >
                  <SelectTrigger id="dialog-binding-scope" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="shared">
                        {t("platforms.secretSharedAdmin")}
                      </SelectItem>
                      <SelectItem value="personal">
                        {t("platforms.secretPersonal")}
                      </SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>

              <Field data-invalid={Boolean(error) || undefined}>
                <FieldLabel htmlFor="dialog-binding-name">
                  {t("platforms.bindingName")}
                </FieldLabel>
                <SecretNameInput
                  id="dialog-binding-name"
                  value={name}
                  onChange={(v) => {
                    setName(v)
                    if (error) setError("")
                  }}
                  placeholder={
                    scope === "shared"
                      ? `${profileName}/${platformId}`
                      : platformId
                  }
                  scope={scope}
                  sharedSecrets={sharedSecrets}
                  disabled={saving}
                />
                {error && <FieldError>{error}</FieldError>}
              </Field>
            </FieldGroup>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => onOpenChange(false)}
                disabled={saving}
              >
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={saving || !name.trim()}>
                {saving ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <Save data-icon="inline-start" />
                )}
                {saving ? t("common.saving") : t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

function AddPlatformDialog({
  open,
  onOpenChange,
  profileName,
  unmountedNamedProviders,
  genericProvider,
  existingPlatformIds,
  sharedSecrets,
  initialProviderId,
  isAdmin,
  submitting,
  onAddPlatform,
  onOpenCustomProviders,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  profileName: string
  unmountedNamedProviders: ProviderCatalogEntry[]
  genericProvider: ProviderCatalogEntry | null
  existingPlatformIds: string[]
  sharedSecrets: SecretMeta[]
  initialProviderId?: string
  isAdmin: boolean
  submitting: boolean
  onAddPlatform: (spec: PlatformSpec) => Promise<void>
  onOpenCustomProviders?: () => void
}) {
  const { locale, t } = useI18n()
  const hasCatalog = unmountedNamedProviders.length > 0
  const hasCustomHttp = Boolean(genericProvider)

  const [mode, setMode] = useState<"catalog" | "custom">(() =>
    hasCatalog ? "catalog" : "custom"
  )
  const [selectedCatalogId, setSelectedCatalogId] = useState<string>(
    () => unmountedNamedProviders[0]?.id ?? ""
  )
  const [customId, setCustomId] = useState("")
  const [params, setParams] = useState<Record<string, string>>({})
  const [preset, setPreset] = useState("none")
  const [secretScope, setSecretScope] = useState<SecretScope>("shared")
  const [secretName, setSecretName] = useState("")
  const [error, setError] = useState("")

  function getDefaultCustomId(provider: ProviderCatalogEntry | null): string {
    if (!provider || !provider.allow_multiple) return ""
    if (provider.id === "generic-http") return ""
    return existingPlatformIds.includes(provider.id) ? "" : provider.id
  }

  function initializeForProvider(
    provider: ProviderCatalogEntry | null,
    nextCustomId = ""
  ) {
    setError("")
    if (!provider) {
      setParams({})
      setPreset("none")
      setSecretScope("shared")
      setSecretName("")
      return
    }
    const nextParams = getInitialParams(provider)
    if (
      provider.allow_multiple &&
      nextCustomId &&
      provider.params.some((p) => p.name === "env_var")
    ) {
      nextParams.env_var = suggestEnvVar(nextCustomId)
    }
    setParams(nextParams)
    setPreset(getDefaultPreset(provider))
    setSecretScope("shared")
    setSecretName(
      provider.allow_multiple
        ? nextCustomId
          ? `${profileName}/${nextCustomId}`
          : ""
        : `${profileName}/${provider.id}`
    )
  }

  useEffect(() => {
    if (!open) return
    if (hasCatalog) {
      const preferred =
        initialProviderId &&
        unmountedNamedProviders.some((p) => p.id === initialProviderId)
          ? initialProviderId
          : unmountedNamedProviders[0].id
      setMode("catalog")
      setSelectedCatalogId(preferred)
      const prov =
        unmountedNamedProviders.find((p) => p.id === preferred) ?? null
      const defaultId = getDefaultCustomId(prov)
      setCustomId(defaultId)
      initializeForProvider(prov, defaultId)
    } else if (genericProvider) {
      setMode("custom")
      setSelectedCatalogId("")
      setCustomId("")
      initializeForProvider(genericProvider, "")
    } else {
      setCustomId("")
      initializeForProvider(null)
    }
  }, [open, initialProviderId, hasCatalog, profileName])

  const effectiveMode: "catalog" | "custom" =
    hasCatalog && hasCustomHttp
      ? mode
      : hasCatalog
        ? "catalog"
        : "custom"

  const activeProvider = useMemo(() => {
    if (effectiveMode === "custom") return genericProvider
    return (
      unmountedNamedProviders.find((p) => p.id === selectedCatalogId) ??
      unmountedNamedProviders[0] ??
      null
    )
  }, [effectiveMode, genericProvider, unmountedNamedProviders, selectedCatalogId])

  const isCustomHttp = Boolean(activeProvider?.allow_multiple)
  const isGenericHttp = activeProvider?.id === "generic-http"
  const localizedName = activeProvider
    ? displayProviderName(activeProvider.id, activeProvider.name, locale)
    : ""
  const presetNames = activeProvider ? Object.keys(activeProvider.presets) : []
  const presetRules =
    activeProvider && preset !== "none"
      ? (activeProvider.presets[preset] ?? [])
      : []

  function handleModeChange(nextMode: "catalog" | "custom") {
    setMode(nextMode)
    if (nextMode === "custom") {
      setCustomId("")
      initializeForProvider(genericProvider, "")
    } else {
      const nextProv =
        unmountedNamedProviders.find((p) => p.id === selectedCatalogId) ??
        unmountedNamedProviders[0] ??
        null
      if (nextProv) setSelectedCatalogId(nextProv.id)
      const defaultId = getDefaultCustomId(nextProv)
      setCustomId(defaultId)
      initializeForProvider(nextProv, defaultId)
    }
  }

  function handleSelectCatalogProvider(provider: ProviderCatalogEntry) {
    setSelectedCatalogId(provider.id)
    const defaultId = getDefaultCustomId(provider)
    setCustomId(defaultId)
    initializeForProvider(provider, defaultId)
  }

  function handleCustomIdChange(val: string) {
    const clean = val.toLowerCase()
    setCustomId(clean)
    if (isCustomHttp) {
      if (activeProvider?.params.some((p) => p.name === "env_var")) {
        setParams((prev) => ({ ...prev, env_var: suggestEnvVar(clean) }))
      }
      setSecretName(
        secretScope === "shared"
          ? clean
            ? `${profileName}/${clean}`
            : ""
          : clean
      )
    }
  }

  function handleScopeChange(nextScope: SecretScope) {
    setSecretScope(nextScope)
    if (!activeProvider) return
    const effectiveId = isCustomHttp ? customId.trim() : activeProvider.id
    if (!effectiveId) {
      setSecretName("")
      return
    }
    setSecretName(
      nextScope === "shared" ? `${profileName}/${effectiveId}` : effectiveId
    )
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!activeProvider || submitting) return

    const id = isCustomHttp
      ? customId.trim().toLowerCase()
      : activeProvider.id
    if (!IDENTIFIER_RE.test(id)) {
      setError(t("platforms.errId"))
      return
    }
    if (existingPlatformIds.includes(id)) {
      setError(t("platforms.errDuplicate", { id }))
      return
    }

    const cleanedParams: Record<string, string> = {}
    for (const paramDef of activeProvider.params) {
      const val = (params[paramDef.name] ?? "").trim()
      if (paramDef.required && !val) {
        setError(t("platforms.errRequiredParam", { name: paramDef.name }))
        return
      }
      if (val && (paramDef.required || val !== (paramDef.default ?? ""))) {
        cleanedParams[paramDef.name] = val
      }
    }

    const webIdentityParam = activeProvider.web_identity_param
    const keylessActive = Boolean(
      webIdentityParam && (cleanedParams[webIdentityParam] ?? "").trim()
    )
    const secrets: PlatformSpec["secrets"] = {}
    if (activeProvider.secret_fields.length > 0 && !keylessActive) {
      const targetName =
        secretName.trim() ||
        (secretScope === "shared" ? `${profileName}/${id}` : id)
      for (const field of activeProvider.secret_fields) {
        secrets[field] = {
          source: "db",
          scope: secretScope,
          name: targetName,
        }
      }
    }

    setError("")
    try {
      await onAddPlatform({
        id,
        provider_id: activeProvider.id,
        params: cleanedParams,
        secrets,
        preset: preset === "none" ? null : preset,
        rules: [],
        routing: {},
        allow_insecure_http: false,
      })
      onOpenChange(false)
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90dvh] flex-col overflow-hidden sm:max-w-xl">
        <DialogHeader className="shrink-0">
          <DialogTitle>{t("platforms.addPlatform")}</DialogTitle>
          <DialogDescription className="sr-only">
            {t("platforms.addPlatformDesc")}
          </DialogDescription>
        </DialogHeader>

        {!hasCatalog && !hasCustomHttp ? (
          <Empty className="border py-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Blocks />
              </EmptyMedia>
              <EmptyDescription>{t("platforms.catalogEmpty")}</EmptyDescription>
            </EmptyHeader>
            {isAdmin && onOpenCustomProviders && (
              <EmptyContent>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={onOpenCustomProviders}
                >
                  <Plus data-icon="inline-start" />
                  {t("platforms.manageCustomTemplates")}
                </Button>
              </EmptyContent>
            )}
          </Empty>
        ) : (
          <form
            onSubmit={handleSubmit}
            className="flex min-h-0 flex-1 flex-col gap-4"
          >
            <ScrollArea className="-mx-4 [&>[data-slot=scroll-area-viewport]]:max-h-[calc(90dvh-11rem)]">
              <div className="flex flex-col gap-5 px-4 py-1">
                {hasCatalog && hasCustomHttp && (
                  <Tabs
                    value={effectiveMode}
                    onValueChange={(v) =>
                      handleModeChange(v as "catalog" | "custom")
                    }
                  >
                    <TabsList className="w-full">
                      <TabsTrigger value="catalog">
                        {t("platforms.catalogTab")}
                      </TabsTrigger>
                      <TabsTrigger value="custom">
                        {t("platforms.customHttpTab")}
                      </TabsTrigger>
                    </TabsList>
                  </Tabs>
                )}

                {effectiveMode === "catalog" && (
                  <div className="flex flex-col gap-2">
                    <ItemGroup className="grid gap-2 sm:grid-cols-2">
                      {unmountedNamedProviders.map((prov) => {
                        const provName = displayProviderName(
                          prov.id,
                          prov.name,
                          locale
                        )
                        const selected = activeProvider?.id === prov.id
                        return (
                          <Item
                            key={prov.id}
                            variant={selected ? "muted" : "outline"}
                            size="sm"
                            asChild
                            className={cn(
                              "cursor-pointer flex-nowrap text-left hover:bg-muted/60",
                              selected && "border-primary/50"
                            )}
                          >
                            <button
                              type="button"
                              onClick={() => handleSelectCatalogProvider(prov)}
                            >
                              <ItemMedia>
                                <ProviderAvatar
                                  icon={prov.icon}
                                  providerId={prov.id}
                                  name={provName}
                                  size="sm"
                                />
                              </ItemMedia>
                              <ItemContent className="min-w-0">
                                <ItemTitle className="w-full min-w-0 flex-wrap gap-1.5">
                                  <span className="truncate">{provName}</span>
                                  {prov.source === "custom" && (
                                    <Badge variant="secondary" className="shrink-0">
                                      {t("platforms.customBadge")}
                                    </Badge>
                                  )}
                                </ItemTitle>
                                <ItemDescription className="line-clamp-1 text-xs">
                                  {prov.description}
                                </ItemDescription>
                              </ItemContent>
                              {selected && (
                                <ItemActions className="shrink-0">
                                  <Check className="size-4 text-primary" />
                                </ItemActions>
                              )}
                            </button>
                          </Item>
                        )
                      })}
                    </ItemGroup>

                    {isAdmin && onOpenCustomProviders && (
                      <div className="flex items-center justify-end">
                        <Button
                          type="button"
                          variant="link"
                          size="sm"
                          className="h-auto px-0 text-xs text-muted-foreground hover:text-foreground"
                          onClick={onOpenCustomProviders}
                        >
                          <Plus data-icon="inline-start" />
                          {t("platforms.createMissingTemplate")}
                        </Button>
                      </div>
                    )}
                  </div>
                )}

                {activeProvider && (
                  <>
                    {effectiveMode === "catalog" && <Separator />}

                    <FieldGroup className="gap-4">
                      {activeProvider.default_inject_hosts.length > 0 &&
                        !isGenericHttp &&
                        activeProvider.params.length === 0 && (
                          <Field>
                            <FieldTitle>{t("platforms.defaultHosts")}</FieldTitle>
                            <div className="flex flex-wrap gap-1.5">
                              {activeProvider.default_inject_hosts.map(
                                (host) => (
                                  <Badge
                                    key={host}
                                    variant="secondary"
                                    className="font-mono"
                                  >
                                    {host}
                                  </Badge>
                                )
                              )}
                            </div>
                          </Field>
                        )}

                      {isCustomHttp && (
                        <Field>
                          <FieldLabel htmlFor="add-custom-id">
                            {t("platforms.customIdLabel")}
                          </FieldLabel>
                          <Input
                            id="add-custom-id"
                            placeholder={
                              isGenericHttp
                                ? t("platforms.customIdPlaceholder")
                                : t("platforms.customIdInstancePlaceholder", {
                                    id: activeProvider.id,
                                  })
                            }
                            value={customId}
                            onChange={(e) =>
                              handleCustomIdChange(e.target.value)
                            }
                            className="font-mono text-xs"
                            autoFocus
                          />
                        </Field>
                      )}

                      {activeProvider.params.length > 0 && (
                        <FieldGroup className="gap-4">
                          {activeProvider.params.map((p) => (
                            <Field key={p.name}>
                              <FieldLabel htmlFor={`add-param-${p.name}`}>
                                <span className={cn(!p.label && "font-mono text-xs")}>
                                  {p.label ?? p.name}
                                </span>
                                {p.required && (
                                  <span className="text-destructive">*</span>
                                )}
                              </FieldLabel>
                              <Input
                                id={`add-param-${p.name}`}
                                value={params[p.name] ?? ""}
                                placeholder={p.default ?? t("common.required")}
                                onChange={(e) =>
                                  setParams((prev) => ({
                                    ...prev,
                                    [p.name]: e.target.value,
                                  }))
                                }
                                className="font-mono text-xs"
                              />
                              {p.description && (
                                <FieldDescription className="text-xs">
                                  {p.description}
                                </FieldDescription>
                              )}
                            </Field>
                          ))}
                        </FieldGroup>
                      )}

                      <Field>
                        <FieldLabel htmlFor="add-platform-preset">
                          {t("platforms.preset")}
                        </FieldLabel>
                        <Select value={preset} onValueChange={setPreset}>
                          <SelectTrigger
                            id="add-platform-preset"
                            className="w-full font-mono text-xs sm:w-56"
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectGroup>
                              {presetNames.map((name) => (
                                <SelectItem
                                  key={name}
                                  value={name}
                                  className="font-mono text-xs"
                                >
                                  {name}
                                </SelectItem>
                              ))}
                              <SelectItem value="none">
                                {t("platforms.presetNone")}
                              </SelectItem>
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                      </Field>

                      {presetRules.length > 0 && (
                        <Accordion type="single" collapsible>
                          <AccordionItem value="preset-preview">
                            <AccordionTrigger className="py-2 text-xs">
                              {t("platforms.presetRules", {
                                count: presetRules.length,
                              })}
                            </AccordionTrigger>
                            <AccordionContent>
                              <PresetRulesTable rules={presetRules} />
                            </AccordionContent>
                          </AccordionItem>
                        </Accordion>
                      )}

                      {activeProvider.web_identity_param &&
                        (params[activeProvider.web_identity_param] ?? "").trim() && (
                          <Alert>
                            <Shield />
                            <AlertDescription>
                              {t("platforms.keylessWebIdentityNotice")}
                            </AlertDescription>
                          </Alert>
                        )}

                      {activeProvider.secret_fields.length > 0 &&
                        !(
                          activeProvider.web_identity_param &&
                          (params[activeProvider.web_identity_param] ?? "").trim()
                        ) && (
                        <div className="grid gap-4 sm:grid-cols-2">
                          <Field>
                            <FieldLabel htmlFor="add-secret-scope">
                              {t("platforms.secretMode")}
                            </FieldLabel>
                            <Select
                              value={secretScope}
                              onValueChange={(v) =>
                                handleScopeChange(v as SecretScope)
                              }
                            >
                              <SelectTrigger
                                id="add-secret-scope"
                                className="w-full"
                              >
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectGroup>
                                  <SelectItem value="shared">
                                    {t("platforms.secretShared")}
                                  </SelectItem>
                                  <SelectItem value="personal">
                                    {t("platforms.secretPersonal")}
                                  </SelectItem>
                                </SelectGroup>
                              </SelectContent>
                            </Select>
                          </Field>

                          <Field>
                            <FieldLabel htmlFor="add-secret-name">
                              {t("platforms.secretName")}
                            </FieldLabel>
                            <SecretNameInput
                              id="add-secret-name"
                              value={secretName}
                              onChange={setSecretName}
                              placeholder={
                                secretScope === "shared"
                                  ? `${profileName}/${isCustomHttp ? customId || "api" : activeProvider.id}`
                                  : isCustomHttp
                                    ? customId || "api"
                                    : activeProvider.id
                              }
                              scope={secretScope}
                              sharedSecrets={sharedSecrets}
                              disabled={submitting}
                            />
                          </Field>
                        </div>
                      )}

                      {error && <FieldError>{error}</FieldError>}
                    </FieldGroup>
                  </>
                )}
              </div>
            </ScrollArea>

            <DialogFooter className="shrink-0">
              <Button
                type="button"
                variant="outline"
                onClick={() => onOpenChange(false)}
                disabled={submitting}
              >
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={submitting || !activeProvider}>
                {submitting ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <Plus data-icon="inline-start" />
                )}
                {submitting
                  ? t("common.saving")
                  : isGenericHttp
                    ? t("platforms.addCustomTo", { profile: profileName })
                    : t("platforms.enableNamed", { name: localizedName })}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

function MountedPlatformWorkspace({
  profile,
  platform,
  providerMeta,
  isAdmin,
  encryptionReady,
  sharedSecrets,
  savingProfile,
  initialTab,
  initialSim,
  onSavePlatformSpec,
  onRemovePlatform,
}: {
  profile: ProfileDetail
  platform: PlatformDetail
  providerMeta: ProviderCatalogEntry | null
  isAdmin: boolean
  encryptionReady: boolean
  sharedSecrets: SecretMeta[]
  savingProfile: boolean
  initialTab?: "rules" | "secrets" | "params"
  initialSim?: InitialSimParams
  onSavePlatformSpec: (
    nextSpec: PlatformSpec,
    toastMsg?: string
  ) => Promise<void>
  onRemovePlatform: () => void
}) {
  const { locale, t } = useI18n()
  const [tab, setTab] = useState<"rules" | "secrets" | "params">(
    initialTab ?? "rules"
  )

  useEffect(() => {
    if (initialTab) setTab(initialTab)
  }, [initialTab])

  const [draftPreset, setDraftPreset] = useState<string | null>(
    platform.spec.preset
  )
  const [draftRules, setDraftRules] = useState<PolicyRule[]>(
    platform.spec.rules
  )
  const [draftParams, setDraftParams] = useState<Record<string, string>>(
    platform.spec.params
  )
  const candidateInjectHosts = useMemo(() => {
    const base =
      platform.available_inject_hosts &&
      platform.available_inject_hosts.length > 0
        ? platform.available_inject_hosts
        : platform.inject_hosts
    const extras = (platform.spec.routing.inject_hosts ?? []).filter(
      (h) => !base.includes(h)
    )
    return [...base, ...extras]
  }, [platform])

  const [selectedInjectHosts, setSelectedInjectHosts] = useState<string[]>(() =>
    platform.spec.routing.inject_hosts ?? candidateInjectHosts
  )

  const [showSimulator, setShowSimulator] = useState(Boolean(initialSim))
  const [presetRulesOpen, setPresetRulesOpen] = useState(false)
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false)
  const [editingRuleIndex, setEditingRuleIndex] = useState<number | null>(null)
  const [prefillRule, setPrefillRule] = useState<PolicyRule | undefined>(
    undefined
  )
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(
    null
  )
  const [secretValueTarget, setSecretValueTarget] =
    useState<SecretValueTarget | null>(null)
  const [bindingTarget, setBindingTarget] = useState<BindingTarget | null>(null)

  const normalizedInjectHosts = useMemo(() => {
    const allSelected =
      candidateInjectHosts.length > 0 &&
      candidateInjectHosts.every((h) => selectedInjectHosts.includes(h)) &&
      selectedInjectHosts.length === candidateInjectHosts.length
    if (allSelected) return null
    return candidateInjectHosts.filter((h) => selectedInjectHosts.includes(h))
  }, [candidateInjectHosts, selectedInjectHosts])

  const serverEditableKey = useMemo(
    () =>
      JSON.stringify({
        preset: platform.spec.preset,
        rules: platform.spec.rules,
        params: platform.spec.params,
        inject_hosts: platform.spec.routing.inject_hosts ?? null,
      }),
    [platform.spec]
  )

  const prevServerEditableKeyRef = useRef(serverEditableKey)
  useEffect(() => {
    if (prevServerEditableKeyRef.current !== serverEditableKey) {
      prevServerEditableKeyRef.current = serverEditableKey
      setDraftPreset(platform.spec.preset)
      setDraftRules(platform.spec.rules)
      setDraftParams(platform.spec.params)
      setSelectedInjectHosts(
        platform.spec.routing.inject_hosts ?? candidateInjectHosts
      )
    }
  }, [serverEditableKey, platform.spec, candidateInjectHosts])

  useEffect(() => {
    if (initialSim) setShowSimulator(true)
  }, [initialSim])

  useEffect(() => {
    if (!showSimulator) setSimResult(null)
  }, [showSimulator])

  useEffect(() => {
    if (initialSim?.openAllowRule && isAdmin) {
      setTab("rules")
      setEditingRuleIndex(null)
      setPrefillRule({
        effect: "allow",
        methods: initialSim.method ? [initialSim.method.toUpperCase()] : [],
        hosts: initialSim.host ? [initialSim.host] : [],
        paths: initialSim.path ? [initialSim.path.split("?")[0] || "/"] : [],
        ...(initialSim.mcpMethod
          ? { mcp_methods: [initialSim.mcpMethod] }
          : {}),
        ...(initialSim.mcpTool ? { mcp_tools: [initialSim.mcpTool] } : {}),
      })
      setRuleDialogOpen(true)
    } else if (initialSim) {
      setTab("rules")
    }
  }, [initialSim, isAdmin])

  const isDirty = useMemo(() => {
    const draftKey = JSON.stringify({
      preset: draftPreset,
      rules: draftRules,
      params: draftParams,
      inject_hosts: normalizedInjectHosts,
    })
    return draftKey !== serverEditableKey
  }, [
    draftPreset,
    draftRules,
    draftParams,
    normalizedInjectHosts,
    serverEditableKey,
  ])

  function toggleInjectHost(host: string, checked: boolean) {
    setSelectedInjectHosts((prev) => {
      if (checked) {
        return prev.includes(host) ? prev : [...prev, host]
      }
      if (prev.length <= 1) return prev
      return prev.filter((h) => h !== host)
    })
  }

  function handleDiscard() {
    setDraftPreset(platform.spec.preset)
    setDraftRules(platform.spec.rules)
    setDraftParams(platform.spec.params)
    setSelectedInjectHosts(
      platform.spec.routing.inject_hosts ?? candidateInjectHosts
    )
  }

  useUnsavedChangesGuard("platform-workspace", isAdmin && isDirty, handleDiscard)

  async function handleSaveAll() {
    await onSavePlatformSpec({
      ...platform.spec,
      preset: draftPreset,
      rules: draftRules,
      params: draftParams,
      routing: {
        ...platform.spec.routing,
        inject_hosts: normalizedInjectHosts,
      },
    })
  }

  async function handleSaveSecretBinding(
    slot: string,
    scope: SecretScope,
    name: string
  ) {
    await onSavePlatformSpec(
      {
        ...platform.spec,
        secrets: {
          ...platform.spec.secrets,
          [slot]: {
            source: "db",
            scope,
            name: name.trim(),
          },
        },
      },
      t("platforms.toastBindingSaved")
    )
  }

  useEffect(() => {
    if (!isAdmin || !isDirty) return
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault()
        if (!savingProfile) {
          void handleSaveAll()
        }
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => {
      window.removeEventListener("keydown", onKeyDown)
    }
  }, [
    isAdmin,
    isDirty,
    savingProfile,
    draftPreset,
    draftRules,
    draftParams,
    normalizedInjectHosts,
    platform.spec,
  ])

  const presetNames = providerMeta ? Object.keys(providerMeta.presets) : []
  const previewPresetRules = useMemo(() => {
    if (!draftPreset) return []
    if (draftPreset === platform.spec.preset) return platform.preset_rules
    return providerMeta?.presets[draftPreset] ?? []
  }, [draftPreset, platform.spec.preset, platform.preset_rules, providerMeta])

  const localizedProviderName = displayProviderName(
    platform.spec.provider_id,
    platform.provider_name,
    locale
  )
  const isNamed = platform.spec.id === platform.spec.provider_id
  const primaryTitle = isNamed ? localizedProviderName : platform.spec.id
  const secondaryCode = isNamed
    ? platform.spec.id
    : `${localizedProviderName} · ${platform.spec.provider_id}`


  function handleRuleSubmit(rule: PolicyRule) {
    setDraftRules((prev) => {
      const nextRules = [...prev]
      if (editingRuleIndex !== null) {
        nextRules[editingRuleIndex] = rule
      } else {
        nextRules.push(rule)
      }
      return nextRules
    })
  }

  function moveRule(index: number, delta: -1 | 1) {
    setDraftRules((prev) => {
      const target = index + delta
      if (target < 0 || target >= prev.length) return prev
      const next = [...prev]
      const [item] = next.splice(index, 1)
      next.splice(target, 0, item)
      return next
    })
  }

  function duplicateRule(index: number) {
    setDraftRules((prev) => {
      const copy = structuredClone(prev[index])
      const next = [...prev]
      next.splice(index + 1, 0, copy)
      return next
    })
  }

  function deleteRule(index: number) {
    setDraftRules((prev) => prev.filter((_, i) => i !== index))
  }

  function handleCreateAllowRuleFromSim(rule: PolicyRule) {
    setEditingRuleIndex(null)
    setPrefillRule(rule)
    setRuleDialogOpen(true)
  }

  const headerSubtitle = isNamed
    ? (providerMeta?.description || null)
    : (platform.inject_hosts[0] ?? null)

  return (
    <div className="flex min-w-0 flex-col gap-5">
      <div className="flex items-center justify-between gap-3 border-b pb-4">
        <Item className="min-w-0 flex-nowrap p-0">
          <ItemMedia>
            <ProviderAvatar
              icon={platform.provider_icon}
              providerId={platform.spec.provider_id}
              name={localizedProviderName}
              size="lg"
            />
          </ItemMedia>
          <ItemContent className="min-w-0">
            <ItemTitle className="line-clamp-none w-full flex-wrap font-heading text-base font-medium">
              <span className={cn("truncate", !isNamed && "font-mono")}>
                {primaryTitle}
              </span>
              {!isNamed && (
                <Badge variant="secondary" className="font-mono">
                  {secondaryCode}
                </Badge>
              )}
            </ItemTitle>
            {headerSubtitle && (
              <ItemDescription
                className={cn("line-clamp-1 text-xs", !isNamed && "font-mono")}
              >
                {headerSubtitle}
              </ItemDescription>
            )}
          </ItemContent>
        </Item>
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as "rules" | "secrets" | "params")}
        className="gap-5"
      >
          <TabsList>
            <TabsTrigger value="rules">{t("platforms.tabRulesPlain")}</TabsTrigger>
            <TabsTrigger value="secrets">{t("platforms.tabSecrets")}</TabsTrigger>
            <TabsTrigger value="params">{t("platforms.tabParams")}</TabsTrigger>
          </TabsList>

          {/* TAB 1: ACCESS RULES */}
          <TabsContent value="rules" className="flex flex-col gap-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <Field orientation="horizontal" className="w-auto gap-3">
                <FieldLabel htmlFor="platform-preset" className="shrink-0">
                  {t("platforms.preset")}
                </FieldLabel>
                {isAdmin ? (
                  <Select
                    value={draftPreset ?? "none"}
                    onValueChange={(v) =>
                      setDraftPreset(v === "none" ? null : v)
                    }
                  >
                    <SelectTrigger
                      id="platform-preset"
                      size="sm"
                      className="w-40 font-mono text-xs"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {presetNames.map((p) => (
                          <SelectItem
                            key={p}
                            value={p}
                            className="font-mono text-xs"
                          >
                            {p}
                          </SelectItem>
                        ))}
                        <SelectItem value="none">
                          {t("platforms.presetNone")}
                        </SelectItem>
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                ) : (
                  <span className="font-mono text-xs text-muted-foreground">
                    {draftPreset ?? t("overview.noPreset")}
                  </span>
                )}
                {previewPresetRules.length > 0 && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="text-muted-foreground"
                    onClick={() => setPresetRulesOpen(true)}
                  >
                    {t("platforms.viewPresetRules")}
                  </Button>
                )}
              </Field>

              <ButtonGroup>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setShowSimulator(true)}
                >
                  <Play data-icon="inline-start" />
                  {t("platforms.simulatorToggle")}
                </Button>
                {isAdmin && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setEditingRuleIndex(null)
                      setPrefillRule(undefined)
                      setRuleDialogOpen(true)
                    }}
                  >
                    <Plus data-icon="inline-start" />
                    {t("platforms.addRule")}
                  </Button>
                )}
              </ButtonGroup>
            </div>

            {draftRules.length === 0 ? (
              <Empty className="border py-10">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <Shield />
                  </EmptyMedia>
                  <EmptyDescription>
                    {t("platforms.noCustomRules")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="overflow-hidden rounded-lg border">
                <Table>
                  <TableHeader className="bg-muted/40 [&_th]:first:pl-4 [&_th]:last:pr-4">
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="w-11">#</TableHead>
                      <TableHead className="w-24">
                        {t("platforms.colAction")}
                      </TableHead>
                      <TableHead className="w-28">
                        {t("platforms.colMethod")}
                      </TableHead>
                      <TableHead>{t("platforms.colHost")}</TableHead>
                      <TableHead>{t("platforms.colPath")}</TableHead>
                      <TableHead>{t("platforms.colMcp")}</TableHead>
                      {isAdmin && (
                        <TableHead className="w-28 text-right">
                          {t("platforms.colActions")}
                        </TableHead>
                      )}
                    </TableRow>
                  </TableHeader>
                  <TableBody className="[&_td]:first:pl-4 [&_td]:last:pr-4">
                    {draftRules.map((rule, idx) => {
                      const isMatched =
                        simResult?.source === "custom" &&
                        simResult.matchedIndex === idx
                      return (
                        <TableRow
                          key={idx}
                          className={cn(
                            isMatched &&
                              (simResult?.decision === "deny"
                                ? "bg-destructive/10 hover:bg-destructive/15"
                                : "bg-accent hover:bg-accent")
                          )}
                        >
                          <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">
                            {idx + 1}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1.5">
                              <RuleDecisionBadge decision={rule.effect} />
                              {isMatched && (
                                <Badge variant="outline">
                                  {t("platforms.matchedRule")}
                                </Badge>
                              )}
                            </div>
                          </TableCell>
                          <TableCell>
                            <MethodBadges methods={rule.methods} />
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {rule.hosts.join(", ") || "*"}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {rule.paths.join(", ") || "/**"}
                          </TableCell>
                          <TableCell>
                            <McpRuleBadges rule={rule} />
                          </TableCell>
                          {isAdmin && (
                            <TableCell className="text-right">
                              <div className="flex items-center justify-end gap-1">
                                <ButtonGroup>
                                  <Tooltip>
                                    <TooltipTrigger asChild>
                                      <Button
                                        type="button"
                                        variant="outline"
                                        size="icon-xs"
                                        aria-label={t("platforms.moveUp")}
                                        disabled={idx === 0}
                                        onClick={() => moveRule(idx, -1)}
                                      >
                                        <ArrowUp />
                                      </Button>
                                    </TooltipTrigger>
                                    <TooltipContent>
                                      {t("platforms.moveUp")}
                                    </TooltipContent>
                                  </Tooltip>

                                  <Tooltip>
                                    <TooltipTrigger asChild>
                                      <Button
                                        type="button"
                                        variant="outline"
                                        size="icon-xs"
                                        aria-label={t("platforms.moveDown")}
                                        disabled={
                                          idx === draftRules.length - 1
                                        }
                                        onClick={() => moveRule(idx, 1)}
                                      >
                                        <ArrowDown />
                                      </Button>
                                    </TooltipTrigger>
                                    <TooltipContent>
                                      {t("platforms.moveDown")}
                                    </TooltipContent>
                                  </Tooltip>
                                </ButtonGroup>

                                <DropdownMenu>
                                  <DropdownMenuTrigger asChild>
                                    <Button
                                      type="button"
                                      variant="ghost"
                                      size="icon-xs"
                                      aria-label={t("platforms.actions")}
                                    >
                                      <MoreHorizontal />
                                    </Button>
                                  </DropdownMenuTrigger>
                                  <DropdownMenuContent align="end">
                                    <DropdownMenuItem
                                      onSelect={() => {
                                        setEditingRuleIndex(idx)
                                        setPrefillRule(undefined)
                                        setRuleDialogOpen(true)
                                      }}
                                    >
                                      <Pencil />
                                      {t("platforms.editRule")}
                                    </DropdownMenuItem>
                                    <DropdownMenuItem
                                      onSelect={() => duplicateRule(idx)}
                                    >
                                      <Copy />
                                      {t("platforms.duplicateRule")}
                                    </DropdownMenuItem>
                                    <DropdownMenuSeparator />
                                    <DropdownMenuItem
                                      variant="destructive"
                                      onSelect={() => deleteRule(idx)}
                                    >
                                      <Trash2 />
                                      {t("platforms.deleteRule")}
                                    </DropdownMenuItem>
                                  </DropdownMenuContent>
                                </DropdownMenu>
                              </div>
                            </TableCell>
                          )}
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
            )}
          </TabsContent>

          {/* TAB 2: UPSTREAM SECRETS */}
          <TabsContent value="secrets" className="flex flex-col gap-4">
            {!encryptionReady && (
              <Alert variant="destructive">
                <CircleAlert />
                <AlertDescription>
                  {t("platforms.masterKeyMissingBefore")}{" "}
                  <code className="font-mono">CX_MASTER_KEY</code>{" "}
                  {t("platforms.masterKeyMissingAfter")}
                </AlertDescription>
              </Alert>
            )}

            {platform.web_identity_role_arn && (
              <Alert>
                <Shield />
                <AlertDescription>
                  {t("platforms.keylessWebIdentityActive")}{" "}
                  <code className="font-mono break-all">
                    {platform.web_identity_role_arn}
                  </code>
                </AlertDescription>
              </Alert>
            )}

            {platform.oauth2_connect && (
              <Oauth2ConnectPanel
                profileName={profile.name}
                platformId={platform.spec.id}
                connect={platform.oauth2_connect}
              />
            )}

            {platform.secrets.length === 0 ||
            (platform.web_identity_role_arn &&
              platform.secrets.every((s) => !s.configured)) ? (
              <Empty className="border py-10">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <KeyRound />
                  </EmptyMedia>
                  <EmptyDescription>
                    {t("platforms.noSecretsNeeded")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <ItemGroup className="gap-3">
                {platform.secrets.map((slotStatus) => {
                  const savedBinding: SecretBinding | undefined =
                    platform.spec.secrets[slotStatus.slot]
                  const bindingScope: SecretScope =
                    savedBinding?.source === "db"
                      ? savedBinding.scope
                      : (slotStatus.scope ?? "shared")
                  const bindingName =
                    savedBinding?.source === "db"
                      ? savedBinding.name
                      : (slotStatus.name ??
                        (bindingScope === "shared"
                          ? `${profile.name}/${platform.spec.id}`
                          : platform.spec.id))

                  const effectiveDbName =
                    savedBinding?.source === "db"
                      ? savedBinding.name
                      : slotStatus.source === "db"
                        ? slotStatus.name
                        : null
                  const effectiveDbScope =
                    savedBinding?.source === "db"
                      ? savedBinding.scope
                      : slotStatus.source === "db"
                        ? slotStatus.scope
                        : null
                  const canEditSecretValue = Boolean(
                    slotStatus.can_edit && effectiveDbName && effectiveDbScope
                  )

                  const boundKey = effectiveDbName ?? slotStatus.name
                  const updatedAt =
                    slotStatus.configured && slotStatus.updated_at
                      ? slotStatus.updated_at
                      : null

                  return (
                    <Item key={slotStatus.slot} variant="outline">
                      <ItemMedia variant="icon">
                        <KeyRound className="text-muted-foreground" />
                      </ItemMedia>
                      <ItemContent className="min-w-0">
                        <ItemTitle className="line-clamp-none w-full flex-wrap">
                          <span className="font-mono">{slotStatus.slot}</span>
                          <Badge variant="secondary">
                            {bindingScope === "shared"
                              ? t("platforms.secretSharedTag")
                              : t("platforms.secretPersonalTag")}
                          </Badge>
                          <Badge
                            variant={
                              slotStatus.configured ? "secondary" : "outline"
                            }
                          >
                            {slotStatus.configured
                              ? t("platforms.secretConfiguredShort")
                              : t("platforms.secretNotEntered")}
                          </Badge>
                        </ItemTitle>

                        {(boundKey || updatedAt !== null) && (
                          <ItemDescription className="line-clamp-none flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs">
                            {boundKey && (
                              <code className="font-mono text-foreground/80">
                                {boundKey}
                              </code>
                            )}
                            {boundKey && updatedAt !== null && (
                              <span aria-hidden="true">·</span>
                            )}
                            {updatedAt !== null && (
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <span className="cursor-default tabular-nums">
                                    {formatRelativeTime(updatedAt, locale)}
                                  </span>
                                </TooltipTrigger>
                                <TooltipContent className="font-mono tabular-nums">
                                  {formatDateTime(updatedAt, locale)}
                                </TooltipContent>
                              </Tooltip>
                            )}
                          </ItemDescription>
                        )}
                      </ItemContent>

                      {(canEditSecretValue || isAdmin) && (
                        <ItemActions>
                          {canEditSecretValue &&
                            effectiveDbName &&
                            effectiveDbScope && (
                              <Button
                                type="button"
                                size="sm"
                                variant={
                                  slotStatus.configured
                                    ? "outline"
                                    : "default"
                                }
                                disabled={!encryptionReady}
                                onClick={() =>
                                  setSecretValueTarget({
                                    slot: slotStatus.slot,
                                    field: slotStatus.field,
                                    secretName: effectiveDbName,
                                    scope: effectiveDbScope,
                                    configured: slotStatus.configured,
                                  })
                                }
                              >
                                {slotStatus.configured
                                  ? t("platforms.rotateSecret")
                                  : t("platforms.setSecret")}
                              </Button>
                            )}
                          {isAdmin && (
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={savingProfile}
                              onClick={() =>
                                setBindingTarget({
                                  slot: slotStatus.slot,
                                  scope: bindingScope,
                                  name: bindingName,
                                })
                              }
                            >
                              {t("platforms.editBinding")}
                            </Button>
                          )}
                        </ItemActions>
                      )}
                    </Item>
                  )
                })}
              </ItemGroup>
            )}
          </TabsContent>

          {/* TAB 3: PARAMS & SETTINGS */}
          <TabsContent value="params" className="flex flex-col">
            {providerMeta && providerMeta.params.length > 0 && (
              <section className="grid grid-cols-1 gap-x-12 gap-y-4 py-6 first:pt-2 md:grid-cols-3">
                <div className="space-y-1">
                  <h3 className="text-sm font-medium">
                    {t("platforms.paramsTitle")}
                  </h3>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    {t("platforms.paramsDesc")}
                  </p>
                </div>
                <FieldGroup className="gap-5 md:col-span-2">
                  {providerMeta.params.map((p) => (
                    <Field key={p.name} data-disabled={!isAdmin || undefined}>
                      <FieldLabel htmlFor={`param-${p.name}`}>
                        <span className={cn(!p.label && "font-mono text-xs")}>
                          {p.label ?? p.name}
                        </span>
                        {p.required && (
                          <span className="text-destructive">*</span>
                        )}
                      </FieldLabel>
                      <Input
                        id={`param-${p.name}`}
                        value={draftParams[p.name] ?? p.default ?? ""}
                        disabled={!isAdmin}
                        onChange={(e) => {
                          const nextVal = e.target.value
                          setDraftParams((prev) => {
                            if (
                              !p.required &&
                              nextVal === (p.default ?? "") &&
                              !(p.name in platform.spec.params)
                            ) {
                              const { [p.name]: _, ...rest } = prev
                              return rest
                            }
                            return { ...prev, [p.name]: nextVal }
                          })
                        }}
                        className="font-mono text-xs"
                      />
                      {p.description && (
                        <FieldDescription className="text-xs">
                          {p.description}
                        </FieldDescription>
                      )}
                    </Field>
                  ))}
                </FieldGroup>
              </section>
            )}

            {candidateInjectHosts.length > 1 && (
              <>
                {providerMeta && providerMeta.params.length > 0 && <Separator />}
                <section className="grid grid-cols-1 gap-x-12 gap-y-4 py-6 first:pt-2 md:grid-cols-3">
                  <div className="space-y-1">
                    <h3 className="text-sm font-medium">
                      {t("platforms.injectHostsTitle")}
                    </h3>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {t("platforms.injectHostsDesc")}
                    </p>
                  </div>
                  <FieldGroup className="gap-3 md:col-span-2">
                    {candidateInjectHosts.map((host) => {
                      const checked = selectedInjectHosts.includes(host)
                      const isLastChecked =
                        checked && selectedInjectHosts.length <= 1
                      return (
                        <Field
                          key={host}
                          orientation="horizontal"
                          data-disabled={!isAdmin || isLastChecked || undefined}
                        >
                          <Checkbox
                            id={`inject-host-${host}`}
                            checked={checked}
                            disabled={!isAdmin || isLastChecked}
                            onCheckedChange={(next) =>
                              toggleInjectHost(host, Boolean(next))
                            }
                          />
                          <FieldLabel
                            htmlFor={`inject-host-${host}`}
                            className="cursor-pointer font-mono text-xs font-normal"
                          >
                            {host}
                          </FieldLabel>
                        </Field>
                      )
                    })}
                  </FieldGroup>
                </section>
              </>
            )}

            {platform.mcp_endpoints.length > 0 && (
              <>
                <Separator />
                <section className="grid grid-cols-1 gap-x-12 gap-y-4 py-6 first:pt-2 md:grid-cols-3">
                  <div className="space-y-1">
                    <h3 className="text-sm font-medium">
                      {t("platforms.mcpEndpointsTitle")}
                    </h3>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {t("platforms.mcpEndpointsDesc")}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-start gap-2 md:col-span-2">
                    {platform.mcp_endpoints.map((ep) => (
                      <Badge
                        key={ep}
                        variant="secondary"
                        className="font-mono"
                      >
                        {ep}
                      </Badge>
                    ))}
                  </div>
                </section>
              </>
            )}

            {platform.server_tunnel_hosts.length > 0 && (
              <>
                <Separator />
                <section className="grid grid-cols-1 gap-x-12 gap-y-4 py-6 first:pt-2 md:grid-cols-3">
                  <div className="space-y-1">
                    <h3 className="text-sm font-medium">
                      {t("platforms.l4TunnelHosts")}
                    </h3>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {t("platforms.passthroughHostsDesc")}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-start gap-2 md:col-span-2">
                    {platform.server_tunnel_hosts.map((host) => (
                      <Badge
                        key={host}
                        variant="secondary"
                        className="font-mono"
                      >
                        {host}
                      </Badge>
                    ))}
                  </div>
                </section>
              </>
            )}

            {isAdmin && (
              <>
                <Separator />
                <section className="grid grid-cols-1 gap-x-12 gap-y-4 py-6 first:pt-2 md:grid-cols-3 md:items-center">
                  <div className="space-y-1">
                    <h3 className="text-sm font-medium">
                      {t("platforms.removeTitle")}
                    </h3>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {t("platforms.removeDesc")}
                    </p>
                  </div>
                  <div className="flex items-center md:col-span-2 md:justify-end">
                    <Button
                      type="button"
                      variant="destructive"
                      size="sm"
                      onClick={onRemovePlatform}
                      disabled={savingProfile}
                    >
                      <Trash2 data-icon="inline-start" />
                      {t("platforms.removeButton")}
                    </Button>
                  </div>
                </section>
              </>
            )}
          </TabsContent>
        </Tabs>

      {isAdmin && isDirty && (
        <div className="flex items-center justify-end gap-2 border-t pt-4">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleDiscard}
            disabled={savingProfile}
          >
            {t("common.discard")}
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => void handleSaveAll()}
            disabled={savingProfile}
          >
            {savingProfile ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <Save data-icon="inline-start" />
            )}
            {savingProfile ? t("common.saving") : t("common.saveChanges")}
          </Button>
        </div>
      )}

      <Dialog open={presetRulesOpen} onOpenChange={setPresetRulesOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle className="font-mono text-sm">
              {draftPreset ?? t("platforms.preset")}
            </DialogTitle>
            <DialogDescription className="sr-only">
              {t("platforms.viewPresetRules")}
            </DialogDescription>
          </DialogHeader>
          <PresetRulesTable rules={previewPresetRules} />
        </DialogContent>
      </Dialog>

      <Dialog open={showSimulator} onOpenChange={setShowSimulator}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>{t("platforms.simulatorToggle")}</DialogTitle>
            <DialogDescription className="sr-only">
              {t("platforms.simulatorToggle")}
            </DialogDescription>
          </DialogHeader>
          <PlatformSimulator
            presetName={draftPreset}
            presetRules={previewPresetRules}
            customRules={draftRules}
            defaultHost={platform.inject_hosts[0] ?? ""}
            initialMethod={initialSim?.method}
            initialHost={initialSim?.host}
            initialPath={initialSim?.path}
            initialMcpMethod={initialSim?.mcpMethod}
            initialMcpTool={initialSim?.mcpTool}
            fromAudit={Boolean(initialSim)}
            onResultChange={setSimResult}
            onCreateAllowRule={
              isAdmin
                ? (rule) => {
                    setShowSimulator(false)
                    handleCreateAllowRuleFromSim(rule)
                  }
                : undefined
            }
          />
        </DialogContent>
      </Dialog>

      <RuleEditorDialog
        open={ruleDialogOpen}
        isEditing={editingRuleIndex !== null}
        rule={
          editingRuleIndex !== null
            ? draftRules[editingRuleIndex]
            : prefillRule
        }
        suggestedHosts={platform.inject_hosts}
        onOpenChange={(open) => {
          setRuleDialogOpen(open)
          if (!open) setPrefillRule(undefined)
        }}
        onSubmitRule={handleRuleSubmit}
      />

      <SecretValueDialog
        target={secretValueTarget}
        encryptionReady={encryptionReady}
        onOpenChange={(open) => !open && setSecretValueTarget(null)}
      />

      {isAdmin && (
        <EditBindingDialog
          target={bindingTarget}
          profileName={profile.name}
          platformId={platform.spec.id}
          sharedSecrets={sharedSecrets}
          saving={savingProfile}
          onOpenChange={(open) => !open && setBindingTarget(null)}
          onSaveBinding={handleSaveSecretBinding}
        />
      )}
    </div>
  )
}

export function PlatformsPage({
  initialPlatform,
  initialTab,
  openAdd,
  initialSim,
  onPlatformChange,
}: PlatformsPageProps) {
  const { session } = useAuth()
  const { activeProfile, providers, sharedSecrets, setCreateDialogOpen } =
    useActiveProfile()
  const { confirmIfDirty } = useUnsavedChanges()
  const { locale, t } = useI18n()
  const detailQuery = useProfileDetailQuery(activeProfile)
  const updateProfile = useUpdateProfileMutation(activeProfile)

  const namedProviders = useMemo(
    () =>
      providers.filter((p) => p.id !== "generic-http" && p.id !== "mcp-http"),
    [providers]
  )
  const genericProvider = useMemo(
    () => providers.find((p) => p.id === "generic-http") ?? null,
    [providers]
  )

  const detail = detailQuery.data
  const mountedPlatforms = detail?.platforms ?? []
  const mountedById = useMemo(
    () => new Map(mountedPlatforms.map((p) => [p.spec.id, p])),
    [mountedPlatforms]
  )
  const unmountedNamedProviders = useMemo(
    () =>
      namedProviders.filter(
        (p) =>
          p.allow_multiple ||
          !mountedPlatforms.some((m) => m.spec.provider_id === p.id)
      ),
    [namedProviders, mountedPlatforms]
  )

  const [selectedPlatformId, setSelectedPlatformId] = useState<string | null>(
    initialPlatform ?? null
  )
  const [addDialogOpen, setAddDialogOpen] = useState(false)
  const [addInitialProviderId, setAddInitialProviderId] = useState<
    string | undefined
  >(undefined)
  const [customProvidersOpen, setCustomProvidersOpen] = useState(false)
  const [customProvidersMode, setCustomProvidersMode] = useState<
    "list" | "create"
  >("list")
  const [returnToAddAfterCustom, setReturnToAddAfterCustom] = useState(false)
  const [removeTarget, setRemoveTarget] = useState<PlatformDetail | null>(null)
  const [autoSecretsFor, setAutoSecretsFor] = useState<string | null>(null)
  const handledUnmountedRef = useRef<string | null>(null)

  const isAdmin = Boolean(session?.context.admin)

  useEffect(() => {
    setSelectedPlatformId(initialPlatform ?? null)
    if (!initialPlatform) {
      handledUnmountedRef.current = null
    }
  }, [initialPlatform])

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const connected = params.get("oauth2_connected")
    const oauthErr = params.get("oauth2_error")
    if (!connected && !oauthErr) return
    params.delete("oauth2_connected")
    params.delete("oauth2_error")
    const qs = params.toString()
    const cleanUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash}`
    window.history.replaceState(null, "", cleanUrl)
    if (connected) {
      toast.success(
        t("platforms.oauth2ConnectedToast", { platform: connected })
      )
      setSelectedPlatformId(connected)
      setAutoSecretsFor(connected)
      void detailQuery.refetch()
    } else if (oauthErr) {
      toast.error(t("platforms.oauth2ErrorToast", { detail: oauthErr }))
    }
  }, [detailQuery, t])

  useEffect(() => {
    if (!detail || !isAdmin) return
    if (openAdd) {
      setAddInitialProviderId(undefined)
      setAddDialogOpen(true)
      return
    }
    if (
      initialPlatform &&
      !mountedById.has(initialPlatform) &&
      handledUnmountedRef.current !== initialPlatform &&
      unmountedNamedProviders.some((p) => p.id === initialPlatform)
    ) {
      handledUnmountedRef.current = initialPlatform
      setAddInitialProviderId(initialPlatform)
      setAddDialogOpen(true)
    }
  }, [openAdd, initialPlatform, detail, isAdmin, mountedById, unmountedNamedProviders])

  if (!session) return null

  const customProviderDialogEl = isAdmin ? (
    <CustomProviderDialog
      open={customProvidersOpen}
      initialMode={customProvidersMode}
      onOpenChange={(nextOpen) => {
        setCustomProvidersOpen(nextOpen)
        if (!nextOpen && returnToAddAfterCustom) {
          setReturnToAddAfterCustom(false)
          setAddDialogOpen(true)
        }
      }}
      onProviderCreated={(created) => {
        if (returnToAddAfterCustom) {
          setAddInitialProviderId(created.id)
          setReturnToAddAfterCustom(false)
          setAddDialogOpen(true)
        }
      }}
    />
  ) : null

  if (!activeProfile) {
    return (
      <div className="flex flex-col gap-6">
        <Item className="px-0 py-0">
          <ItemContent>
            <ItemTitle className="font-heading text-lg font-semibold">
              {t("nav.platforms")}
            </ItemTitle>
          </ItemContent>
          {isAdmin && (
            <ItemActions>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  setReturnToAddAfterCustom(false)
                  setCustomProvidersMode("list")
                  setCustomProvidersOpen(true)
                }}
              >
                <SlidersHorizontal data-icon="inline-start" />
                {t("platforms.customProviders")}
              </Button>
            </ItemActions>
          )}
        </Item>

        <Empty className="border py-14">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Blocks />
            </EmptyMedia>
            <EmptyTitle>{t("platforms.emptyTitle")}</EmptyTitle>
          </EmptyHeader>
          {isAdmin && (
            <EmptyContent>
              <Button size="sm" onClick={() => setCreateDialogOpen(true)}>
                <Plus data-icon="inline-start" />
                {t("sidebar.newProfile")}
              </Button>
            </EmptyContent>
          )}
        </Empty>
        {customProviderDialogEl}
      </div>
    )
  }

  const selectedMounted = selectedPlatformId
    ? (mountedById.get(selectedPlatformId) ?? null)
    : null
  const selectedProviderMeta = selectedMounted
    ? (providers.find((p) => p.id === selectedMounted.spec.provider_id) ?? null)
    : null
  const canAddPlatform =
    isAdmin && (unmountedNamedProviders.length > 0 || Boolean(genericProvider))

  function handleSelectPlatform(platformId: string) {
    confirmIfDirty(() => {
      setAutoSecretsFor(null)
      setSelectedPlatformId(platformId)
      onPlatformChange?.(platformId)
    })
  }

  function handleBackToList() {
    confirmIfDirty(() => {
      setAutoSecretsFor(null)
      setSelectedPlatformId(null)
      onPlatformChange?.(undefined)
    })
  }

  function handleAddDialogOpenChange(open: boolean) {
    setAddDialogOpen(open)
    if (!open) {
      setAddInitialProviderId(undefined)
      if (openAdd) {
        onPlatformChange?.(selectedMounted?.spec.id)
      }
    }
  }

  async function savePlatforms(nextPlatforms: PlatformSpec[], toastMsg: string) {
    if (!detail) return
    try {
      await updateProfile.mutateAsync({
        revision: detail.revision,
        description: detail.description,
        allowed_groups: detail.allowed_groups,
        allowed_users: detail.allowed_users,
        deny_hosts: detail.deny_hosts,
        fallback: detail.fallback,
        platforms: nextPlatforms,
      })
      toast.success(toastMsg)
    } catch (err) {
      toast.error(getErrorMessage(err))
      throw err
    }
  }

  async function handleAddOrEnablePlatform(newSpec: PlatformSpec) {
    if (!detail) return
    const next = [...detail.platforms.map((p) => p.spec), newSpec]
    const prov = providers.find((p) => p.id === newSpec.provider_id)
    const label =
      newSpec.id === newSpec.provider_id && prov
        ? displayProviderName(prov.id, prov.name, locale)
        : newSpec.id
    await savePlatforms(next, t("platforms.toastEnabled", { label }))
    if (Object.keys(newSpec.secrets).length > 0) {
      setAutoSecretsFor(newSpec.id)
    } else {
      setAutoSecretsFor(null)
    }
    setSelectedPlatformId(newSpec.id)
    onPlatformChange?.(newSpec.id)
  }

  async function handleSaveSinglePlatform(
    updatedSpec: PlatformSpec,
    toastMsg?: string
  ) {
    if (!detail) return
    const next = detail.platforms.map((p) =>
      p.spec.id === updatedSpec.id ? updatedSpec : p.spec
    )
    const prov = providers.find((p) => p.id === updatedSpec.provider_id)
    const label =
      updatedSpec.id === updatedSpec.provider_id && prov
        ? displayProviderName(prov.id, prov.name, locale)
        : updatedSpec.id
    await savePlatforms(
      next,
      toastMsg ?? t("platforms.toastSaved", { label })
    )
  }

  async function handleConfirmRemove() {
    if (!detail || !removeTarget) return
    const target = removeTarget
    const next = detail.platforms
      .map((p) => p.spec)
      .filter((p) => p.id !== target.spec.id)
    try {
      const label =
        target.spec.id === target.spec.provider_id
          ? displayProviderName(
              target.spec.provider_id,
              target.provider_name,
              locale
            )
          : target.spec.id
      await savePlatforms(next, t("platforms.toastDisabled", { label }))
      setRemoveTarget(null)
      setAutoSecretsFor(null)
      setSelectedPlatformId(null)
      onPlatformChange?.(undefined)
    } catch {
      // toast already displayed
    }
  }

  const removeTargetLabel = removeTarget
    ? removeTarget.spec.id === removeTarget.spec.provider_id
      ? displayProviderName(
          removeTarget.spec.provider_id,
          removeTarget.provider_name,
          locale
        )
      : removeTarget.spec.id
    : ""

  const selectedIsNamed = selectedMounted
    ? selectedMounted.spec.id === selectedMounted.spec.provider_id
    : true
  const selectedPrimaryTitle = selectedMounted
    ? selectedIsNamed
      ? displayProviderName(
          selectedMounted.spec.provider_id,
          selectedMounted.provider_name,
          locale
        )
      : selectedMounted.spec.id
    : ""

  return (
    <div className="flex flex-col gap-6">
      {selectedMounted ? (
        <Breadcrumb>
          <BreadcrumbList>
            <BreadcrumbItem>
              <BreadcrumbLink asChild>
                <button
                  type="button"
                  onClick={handleBackToList}
                  className="cursor-pointer"
                >
                  {t("nav.platforms")}
                </button>
              </BreadcrumbLink>
            </BreadcrumbItem>
            <BreadcrumbSeparator />
            <BreadcrumbItem>
              <BreadcrumbPage className={cn(!selectedIsNamed && "font-mono")}>
                {selectedPrimaryTitle}
              </BreadcrumbPage>
            </BreadcrumbItem>
          </BreadcrumbList>
        </Breadcrumb>
      ) : (
        <div className="flex items-center justify-end gap-2">
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="icon-sm"
                aria-label={t("common.refresh")}
                onClick={() => void detailQuery.refetch()}
                disabled={detailQuery.isFetching}
              >
                <RefreshCw
                  className={cn(detailQuery.isFetching && "animate-spin")}
                />
              </Button>
            </TooltipTrigger>
            <TooltipContent>{t("common.refresh")}</TooltipContent>
          </Tooltip>
          {isAdmin && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setReturnToAddAfterCustom(false)
                setCustomProvidersMode("list")
                setCustomProvidersOpen(true)
              }}
            >
              <SlidersHorizontal data-icon="inline-start" />
              {t("platforms.customProviders")}
            </Button>
          )}
          {canAddPlatform && (
            <Button
              type="button"
              size="sm"
              onClick={() => {
                setAddInitialProviderId(undefined)
                setAddDialogOpen(true)
              }}
            >
              <Plus data-icon="inline-start" />
              {t("platforms.addPlatform")}
            </Button>
          )}
        </div>
      )}

      {detailQuery.isError && (
        <Alert variant="destructive" role="alert">
          <CircleAlert />
          <AlertDescription>{getErrorMessage(detailQuery.error)}</AlertDescription>
        </Alert>
      )}

      {detailQuery.isLoading || !detail ? (
        selectedPlatformId ? (
          <Skeleton className="h-96 rounded-xl" />
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-24 rounded-lg" />
            ))}
          </div>
        )
      ) : selectedMounted ? (
        <MountedPlatformWorkspace
          key={`${detail.name}:mounted:${selectedMounted.spec.id}`}
          profile={detail}
          platform={selectedMounted}
          providerMeta={selectedProviderMeta}
          isAdmin={isAdmin}
          encryptionReady={session.context.encryption_ready}
          sharedSecrets={sharedSecrets}
          savingProfile={updateProfile.isPending}
          initialTab={
            autoSecretsFor === selectedMounted.spec.id
              ? "secrets"
              : initialPlatform === selectedMounted.spec.id
                ? initialTab
                : undefined
          }
          initialSim={
            initialPlatform === selectedMounted.spec.id ? initialSim : undefined
          }
          onSavePlatformSpec={handleSaveSinglePlatform}
          onRemovePlatform={() => setRemoveTarget(selectedMounted)}
        />
      ) : mountedPlatforms.length === 0 ? (
        <Empty className="border py-14">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Blocks />
            </EmptyMedia>
            <EmptyTitle>{t("platforms.mountedEmpty")}</EmptyTitle>
          </EmptyHeader>
          {canAddPlatform && (
            <EmptyContent>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  setAddInitialProviderId(undefined)
                  setAddDialogOpen(true)
                }}
              >
                <Plus data-icon="inline-start" />
                {t("platforms.addPlatform")}
              </Button>
            </EmptyContent>
          )}
        </Empty>
      ) : (
        <ItemGroup className="grid gap-3 md:grid-cols-2">
          {mountedPlatforms.map((plat) => {
            const localizedName = displayProviderName(
              plat.spec.provider_id,
              plat.provider_name,
              locale
            )
            const isNamed = plat.spec.id === plat.spec.provider_id
            const platMeta = providers.find(
              (p) => p.id === plat.spec.provider_id
            )
            const isCustomHttp = Boolean(
              genericProvider && plat.spec.provider_id === genericProvider.id
            )
            const isCustomProvider = platMeta?.source === "custom"
            const primaryTitle = isNamed ? localizedName : plat.spec.id
            const missingSecret =
              plat.secrets.some((s) => !s.configured) &&
              !plat.web_identity_role_arn
            const primaryHost = plat.inject_hosts[0] ?? plat.spec.provider_id

            return (
              <Item
                key={plat.spec.id}
                variant="outline"
                asChild
                className="cursor-pointer flex-nowrap text-left hover:bg-muted/50"
              >
                <button
                  type="button"
                  data-platform-id={plat.spec.id}
                  onClick={() => handleSelectPlatform(plat.spec.id)}
                >
                  <ItemMedia>
                    <ProviderAvatar
                      icon={plat.provider_icon}
                      providerId={plat.spec.provider_id}
                      name={localizedName}
                      size="default"
                    />
                  </ItemMedia>
                  <ItemContent className="min-w-0">
                    <ItemTitle className="line-clamp-none w-full flex-wrap">
                      <span className={cn("truncate", !isNamed && "font-mono")}>
                        {primaryTitle}
                      </span>
                      {isCustomHttp && (
                        <Badge variant="secondary">
                          {t("platforms.customHttpTab")}
                        </Badge>
                      )}
                      {isCustomProvider && (
                        <Badge variant="secondary">
                          {t("platforms.customBadge")}
                        </Badge>
                      )}
                      {plat.web_identity_role_arn && (
                        <Badge variant="secondary">
                          {t("platforms.keylessBadge")}
                        </Badge>
                      )}
                      {missingSecret && (
                        <Badge variant="outline" className="ml-auto shrink-0">
                          {t("overview.secretPending")}
                        </Badge>
                      )}
                    </ItemTitle>
                    <ItemDescription className="line-clamp-1 font-mono text-xs">
                      {primaryHost}
                    </ItemDescription>
                  </ItemContent>
                  <ItemActions className="shrink-0">
                    <ChevronRight className="size-4 text-muted-foreground" />
                  </ItemActions>
                </button>
              </Item>
            )
          })}
        </ItemGroup>
      )}

      {detail && isAdmin && (
        <AddPlatformDialog
          open={addDialogOpen}
          onOpenChange={handleAddDialogOpenChange}
          profileName={detail.name}
          unmountedNamedProviders={unmountedNamedProviders}
          genericProvider={genericProvider}
          existingPlatformIds={detail.platforms.map((p) => p.spec.id)}
          sharedSecrets={sharedSecrets}
          initialProviderId={addInitialProviderId}
          isAdmin={isAdmin}
          submitting={updateProfile.isPending}
          onAddPlatform={handleAddOrEnablePlatform}
          onOpenCustomProviders={() => {
            setAddDialogOpen(false)
            setReturnToAddAfterCustom(true)
            setCustomProvidersMode("create")
            setCustomProvidersOpen(true)
          }}
        />
      )}

      {customProviderDialogEl}

      <AlertDialog
        open={Boolean(removeTarget)}
        onOpenChange={(open) => !open && setRemoveTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("platforms.disableTitle", { name: removeTargetLabel })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("platforms.disableDesc", { profile: activeProfile })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={updateProfile.isPending}>
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={(e) => {
                e.preventDefault()
                void handleConfirmRemove()
              }}
              disabled={updateProfile.isPending}
            >
              {updateProfile.isPending && <Spinner data-icon="inline-start" />}
              {updateProfile.isPending
                ? t("platforms.disabling")
                : t("platforms.confirmDisable")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

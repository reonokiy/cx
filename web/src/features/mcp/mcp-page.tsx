import { useEffect, useMemo, useState, type FormEvent } from "react"
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronRight,
  CircleAlert,
  Copy,
  KeyRound,
  MoreHorizontal,
  Pencil,
  Plug,
  Plus,
  RefreshCw,
  Save,
  Search,
  Terminal,
  Trash2,
  X,
} from "lucide-react"
import { toast } from "sonner"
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
import { Alert, AlertDescription } from "@/components/ui/alert"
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
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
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
import { IDENTIFIER_RE } from "@/features/platforms/custom-provider-toml"
import { PlatformSimulator } from "@/features/platforms/platform-simulator"
import {
  McpRuleBadges,
  MethodBadges,
  PresetRulesTable,
  RuleDecisionBadge,
  SecretValueDialog,
  type InitialSimParams,
  type SecretValueTarget,
} from "@/features/platforms/platforms-page"
import { RuleEditorDialog } from "@/features/policies/rule-editor-dialog"
import {
  useCreateMcpServerMutation,
  useDeleteMcpServerMutation,
  useProfileDetailQuery,
  useUpdateMcpServerMutation,
  useUpsertSecretMutation,
} from "@/hooks/use-console-queries"
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard"
import {
  getErrorMessage,
  type McpAuthMode,
  type McpServerDetail,
  type McpServerSpec,
  type PolicyRule,
  type ProfileDetail,
  type SecretBinding,
  type SecretScope,
} from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelativeTime } from "@/lib/format"
import { useI18n } from "@/lib/i18n"
import type { PolicySimulationResult } from "@/lib/policy-matcher"
import { useActiveProfile } from "@/lib/profile-context"
import {
  useUnsavedChanges,
  useUnsavedChangesGuard,
} from "@/lib/unsaved-changes"
import { cn } from "@/lib/utils"

interface McpPageProps {
  initialMcp?: string
  initialTab?: "rules" | "secrets" | "settings"
  initialSim?: InitialSimParams
  onMcpChange?: (mcpId?: string) => void
}

function isValidMcpUrl(raw: string, allowHttp: boolean): boolean {
  try {
    const u = new URL(raw.trim())
    if (u.protocol === "https:") return Boolean(u.hostname)
    if (u.protocol === "http:" && allowHttp) return Boolean(u.hostname)
    return false
  } catch {
    return false
  }
}

function scopeMcpRuleForSim(
  mcp: McpServerDetail,
  rule: PolicyRule
): PolicyRule {
  const base = mcp.path.replace(/\/+$/, "")
  const defaultPaths = base ? [base, `${base}/`, `${base}/**`] : ["/**"]
  return {
    ...rule,
    hosts: rule.hosts.length > 0 ? rule.hosts : [mcp.host],
    paths: rule.paths.length > 0 ? rule.paths : defaultPaths,
  }
}

function buildSnippetCommands(profileName: string, mcpId: string) {
  const claudeSnippet = JSON.stringify(
    {
      mcpServers: {
        [mcpId]: {
          command: "cx",
          args: ["mcp", "stdio", mcpId, "--profile", profileName],
        },
      },
    },
    null,
    2
  )
  const codexSnippet = `[mcp_servers.${mcpId}]\ncommand = "cx"\nargs = ["mcp", "stdio", "${mcpId}", "--profile", "${profileName}"]`
  const coveSnippet = JSON.stringify(
    {
      mcp: {
        [mcpId]: {
          type: "local",
          command: ["cx", "mcp", "stdio", mcpId, "--profile", profileName],
          enabled: true,
        },
      },
    },
    null,
    2
  )
  return {
    toolsCmd: `cx mcp tools ${mcpId} -p ${profileName}`,
    stdioCmd: `cx mcp stdio ${mcpId} -p ${profileName}`,
    mcpxCmd: `eval "$(cx activate bash -p ${profileName})" && mcpx tools ${mcpId}`,
    claudeSnippet,
    codexSnippet,
    coveSnippet,
  }
}

function McpConnectDialog({
  open,
  onOpenChange,
  profileName,
  mcpId,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  profileName: string
  mcpId: string
}) {
  const { t } = useI18n()
  const { copiedKey, copy } = useCopyToClipboard()
  const snippets = useMemo(
    () => buildSnippetCommands(profileName, mcpId),
    [profileName, mcpId]
  )

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("mcp.connectTitle", { id: mcpId })}</DialogTitle>
          <DialogDescription>{t("mcp.connectDesc")}</DialogDescription>
        </DialogHeader>

        <Tabs defaultValue="claude" className="gap-3">
          <TabsList className="w-full justify-start">
            <TabsTrigger value="claude">Claude / Cursor</TabsTrigger>
            <TabsTrigger value="codex">Codex</TabsTrigger>
            <TabsTrigger value="cove">Cove Code</TabsTrigger>
            <TabsTrigger value="cli">CLI</TabsTrigger>
          </TabsList>

          {(
            [
              ["claude", snippets.claudeSnippet],
              ["codex", snippets.codexSnippet],
              ["cove", snippets.coveSnippet],
            ] as const
          ).map(([key, body]) => (
            <TabsContent key={key} value={key} className="flex flex-col gap-2">
              <div className="relative">
                <pre className="overflow-x-auto rounded-lg border bg-muted/30 p-3.5 pr-12 font-mono text-xs leading-relaxed">
                  {body}
                </pre>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={t("common.copy")}
                  className="absolute top-2 right-2"
                  onClick={() => void copy(body, { key, toast: true })}
                >
                  {copiedKey === key ? (
                    <Check className="size-3.5" />
                  ) : (
                    <Copy className="size-3.5" />
                  )}
                </Button>
              </div>
            </TabsContent>
          ))}

          <TabsContent value="cli" className="flex flex-col gap-2">
            {(
              [
                ["tools", snippets.toolsCmd],
                ["stdio", snippets.stdioCmd],
                ["mcpx", snippets.mcpxCmd],
              ] as const
            ).map(([k, cmd]) => (
              <div
                key={k}
                className="flex items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2 font-mono text-xs"
              >
                <span className="truncate">{cmd}</span>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={t("common.copy")}
                  onClick={() => void copy(cmd, { key: k, toast: true })}
                >
                  {copiedKey === k ? (
                    <Check className="size-3.5" />
                  ) : (
                    <Copy className="size-3.5" />
                  )}
                </Button>
              </div>
            ))}
          </TabsContent>
        </Tabs>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            {t("common.done")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function AddMcpServerDialog({
  open,
  onOpenChange,
  profileName,
  existingIds,
  encryptionReady,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  profileName: string
  existingIds: string[]
  encryptionReady: boolean
  onCreated: (id: string) => void
}) {
  const { t } = useI18n()
  const createMcp = useCreateMcpServerMutation(profileName)
  const upsertSecret = useUpsertSecretMutation()

  const [id, setId] = useState("")
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [url, setUrl] = useState("")
  const [authMode, setAuthMode] = useState<McpAuthMode>("bearer")
  const [authHeader, setAuthHeader] = useState("X-API-Key")
  const [authScheme, setAuthScheme] = useState("Bearer")
  const [preset, setPreset] = useState("readonly")
  const [protocol, setProtocol] = useState("")
  const [allowHttp, setAllowHttp] = useState(false)
  const [secretSource, setSecretSource] = useState<"db" | "env">("db")
  const [secretScope, setSecretScope] = useState<SecretScope>("shared")
  const [secretName, setSecretName] = useState("")
  const [secretField, setSecretField] = useState("token")
  const [secretEnvVar, setSecretEnvVar] = useState("")
  const [initialSecretVal, setInitialSecretVal] = useState("")
  const [error, setError] = useState("")

  useEffect(() => {
    if (open) {
      setId("")
      setName("")
      setDescription("")
      setUrl("")
      setAuthMode("bearer")
      setAuthHeader("X-API-Key")
      setAuthScheme("Bearer")
      setPreset("readonly")
      setProtocol("")
      setAllowHttp(false)
      setSecretSource("db")
      setSecretScope("shared")
      setSecretName("")
      setSecretField("token")
      setSecretEnvVar("")
      setInitialSecretVal("")
      setError("")
    }
  }, [open])

  const defaultSecretName = id.trim()
    ? secretScope === "shared"
      ? `${profileName}/mcp/${id.trim()}`
      : `mcp/${id.trim()}`
    : ""

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    const cleanId = id.trim()
    if (!IDENTIFIER_RE.test(cleanId)) {
      setError(t("mcp.errInvalidId"))
      return
    }
    if (existingIds.includes(cleanId)) {
      setError(`ID “${cleanId}” already exists in this profile`)
      return
    }
    if (!isValidMcpUrl(url, allowHttp)) {
      setError(t("mcp.errUrlRequired"))
      return
    }
    if (authMode === "header" && !authHeader.trim()) {
      setError(t("mcp.errHeaderRequired"))
      return
    }

    const effectiveSecretName = (secretName.trim() || defaultSecretName).trim()
    const effectiveField = secretField.trim() || "token"
    let secret: SecretBinding | null = null
    if (authMode !== "none") {
      if (secretSource === "env") {
        if (!secretEnvVar.trim()) {
          setError("Environment variable name is required")
          return
        }
        secret = { source: "env", var: secretEnvVar.trim() }
      } else {
        secret = {
          source: "db",
          scope: secretScope,
          name: effectiveSecretName,
          field: effectiveField,
        }
      }
    }

    setError("")
    try {
      if (
        authMode !== "none" &&
        secretSource === "db" &&
        initialSecretVal.trim() &&
        encryptionReady
      ) {
        await upsertSecret.mutateAsync({
          name: effectiveSecretName,
          scope: secretScope,
          fields: { [effectiveField]: initialSecretVal },
        })
      }

      const spec: McpServerSpec = {
        id: cleanId,
        name: name.trim() || cleanId,
        description: description.trim(),
        url: url.trim(),
        enabled: true,
        auth_mode: authMode,
        auth_header: authMode === "header" ? authHeader.trim() : null,
        auth_scheme:
          authMode === "none" ? null : authScheme.trim(),
        secret,
        protocol: protocol.trim() || null,
        preset,
        rules: [],
        allow_insecure_http: allowHttp,
      }
      const created = await createMcp.mutateAsync(spec)
      toast.success(t("mcp.toastCreated", { id: created.spec.id }))
      onOpenChange(false)
      onCreated(created.spec.id)
    } catch (err) {
      const msg = getErrorMessage(err)
      setError(msg)
      toast.error(msg)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-xl">
        <form onSubmit={handleSubmit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>{t("mcp.addServer")}</DialogTitle>
            <DialogDescription>{t("mcp.subtitle")}</DialogDescription>
          </DialogHeader>

          <FieldGroup className="gap-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="mcp-add-id">{t("mcp.idLabel")}</FieldLabel>
                <Input
                  id="mcp-add-id"
                  value={id}
                  onChange={(e) => setId(e.target.value)}
                  placeholder="ops-mcp"
                  className="font-mono"
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="mcp-add-name">
                  {t("mcp.nameLabel")}
                </FieldLabel>
                <Input
                  id="mcp-add-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Ops MCP"
                />
              </Field>
            </div>

            <Field>
              <FieldLabel htmlFor="mcp-add-url">{t("mcp.urlLabel")}</FieldLabel>
              <Input
                id="mcp-add-url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://mcp.example.com/ops/mcp"
                className="font-mono"
              />
            </Field>

            <Field>
              <FieldLabel htmlFor="mcp-add-desc">
                {t("mcp.descLabel")}
              </FieldLabel>
              <Input
                id="mcp-add-desc"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Production operations tools"
              />
            </Field>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldTitle>{t("mcp.authModeLabel")}</FieldTitle>
                <Select
                  value={authMode}
                  onValueChange={(v) => {
                    const next = v as McpAuthMode
                    setAuthMode(next)
                    if (next === "bearer") setAuthScheme("Bearer")
                    if (next === "header") setAuthScheme("")
                  }}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="bearer">
                        {t("mcp.authBearer")}
                      </SelectItem>
                      <SelectItem value="header">
                        {t("mcp.authHeader")}
                      </SelectItem>
                      <SelectItem value="none">{t("mcp.authNone")}</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>

              <Field>
                <FieldTitle>{t("mcp.presetLabel")}</FieldTitle>
                <Select value={preset} onValueChange={setPreset}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="readonly">
                        {t("mcp.presetReadonly")}
                      </SelectItem>
                      <SelectItem value="discovery">
                        {t("mcp.presetDiscovery")}
                      </SelectItem>
                      <SelectItem value="full">{t("mcp.presetFull")}</SelectItem>
                      <SelectItem value="none">{t("mcp.presetNone")}</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            {authMode !== "none" && (
              <div className="grid gap-3 rounded-lg border p-3 sm:grid-cols-2">
                {authMode === "header" && (
                  <Field>
                    <FieldLabel htmlFor="mcp-add-hdr">
                      {t("mcp.authHeaderLabel")}
                    </FieldLabel>
                    <Input
                      id="mcp-add-hdr"
                      value={authHeader}
                      onChange={(e) => setAuthHeader(e.target.value)}
                      placeholder="X-API-Key"
                      className="font-mono"
                    />
                  </Field>
                )}
                <Field>
                  <FieldLabel htmlFor="mcp-add-scheme">
                    {t("mcp.authSchemeLabel")}
                  </FieldLabel>
                  <Input
                    id="mcp-add-scheme"
                    value={authScheme}
                    onChange={(e) => setAuthScheme(e.target.value)}
                    placeholder={authMode === "bearer" ? "Bearer" : ""}
                    className="font-mono"
                  />
                </Field>
                <Field>
                  <FieldTitle>{t("mcp.secretBindingTitle")}</FieldTitle>
                  <Select
                    value={secretSource}
                    onValueChange={(v) => setSecretSource(v as "db" | "env")}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        <SelectItem value="db">
                          {t("mcp.secretSourceDb")}
                        </SelectItem>
                        <SelectItem value="env">
                          {t("mcp.secretSourceEnv")}
                        </SelectItem>
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                {secretSource === "env" ? (
                  <Field>
                    <FieldLabel htmlFor="mcp-add-env">
                      {t("mcp.secretEnvLabel")}
                    </FieldLabel>
                    <Input
                      id="mcp-add-env"
                      value={secretEnvVar}
                      onChange={(e) => setSecretEnvVar(e.target.value)}
                      placeholder="OPS_MCP_TOKEN"
                      className="font-mono"
                    />
                  </Field>
                ) : (
                  <>
                    <Field>
                      <FieldTitle>Scope</FieldTitle>
                      <Select
                        value={secretScope}
                        onValueChange={(v) => setSecretScope(v as SecretScope)}
                      >
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="shared">
                              {t("mcp.secretScopeShared")}
                            </SelectItem>
                            <SelectItem value="personal">
                              {t("mcp.secretScopePersonal")}
                            </SelectItem>
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="mcp-add-sec-name">
                        {t("mcp.secretNameLabel")}
                      </FieldLabel>
                      <Input
                        id="mcp-add-sec-name"
                        value={secretName}
                        onChange={(e) => setSecretName(e.target.value)}
                        placeholder={defaultSecretName || `${profileName}/mcp/ops-mcp`}
                        className="font-mono"
                      />
                    </Field>
                    <Field className="sm:col-span-2">
                      <FieldLabel htmlFor="mcp-add-sec-val">
                        {t("mcp.initialSecretValue")}
                      </FieldLabel>
                      <Input
                        id="mcp-add-sec-val"
                        type="password"
                        value={initialSecretVal}
                        onChange={(e) => setInitialSecretVal(e.target.value)}
                        placeholder="sk-..."
                        autoComplete="off"
                      />
                    </Field>
                  </>
                )}
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="mcp-add-proto">
                  {t("mcp.protocolLabel")}
                </FieldLabel>
                <Input
                  id="mcp-add-proto"
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value)}
                  placeholder="2025-03-26"
                  className="font-mono"
                />
              </Field>
              <Field orientation="horizontal" className="items-center pt-5">
                <Checkbox
                  id="mcp-add-http"
                  checked={allowHttp}
                  onCheckedChange={(c) => setAllowHttp(Boolean(c))}
                />
                <FieldLabel htmlFor="mcp-add-http">
                  {t("mcp.allowHttpLabel")}
                </FieldLabel>
              </Field>
            </div>

            {error && <FieldError>{error}</FieldError>}
          </FieldGroup>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              disabled={createMcp.isPending || upsertSecret.isPending}
            >
              {(createMcp.isPending || upsertSecret.isPending) && (
                <Spinner data-icon="inline-start" />
              )}
              {t("mcp.addServer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function McpDetailView({
  profile,
  mcp,
  isAdmin,
  encryptionReady,
  initialTab,
  initialSim,
  onRequestRemove,
}: {
  profile: ProfileDetail
  mcp: McpServerDetail
  isAdmin: boolean
  encryptionReady: boolean
  initialTab?: "rules" | "secrets" | "settings"
  initialSim?: InitialSimParams
  onRequestRemove: () => void
}) {
  const { locale, t } = useI18n()
  const updateMcp = useUpdateMcpServerMutation(profile.name)

  const [tab, setTab] = useState<"rules" | "secrets" | "settings">(
    initialTab ?? "rules"
  )
  const [connectOpen, setConnectOpen] = useState(false)
  const [draftPreset, setDraftPreset] = useState<string>(
    mcp.spec.preset ?? "none"
  )
  const [draftRules, setDraftRules] = useState<PolicyRule[]>(mcp.spec.rules)
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false)
  const [editingRuleIdx, setEditingRuleIdx] = useState<number | null>(null)
  const [prefillRule, setPrefillRule] = useState<PolicyRule | undefined>(
    undefined
  )
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(
    null
  )

  const [secretTarget, setSecretTarget] = useState<SecretValueTarget | null>(
    null
  )
  const defaultSecretName = `${profile.name}/mcp/${mcp.spec.id}`
  const [bindSource, setBindSource] = useState<"db" | "env">(
    mcp.spec.secret?.source === "env" ? "env" : "db"
  )
  const [bindScope, setBindScope] = useState<SecretScope>(
    mcp.spec.secret?.source === "db" ? mcp.spec.secret.scope : "shared"
  )
  const [bindName, setBindName] = useState(
    mcp.spec.secret?.source === "db" ? mcp.spec.secret.name : defaultSecretName
  )
  const [bindField, setBindField] = useState(
    mcp.spec.secret?.source === "db" ? (mcp.spec.secret.field ?? "token") : "token"
  )
  const [bindEnvVar, setBindEnvVar] = useState(
    mcp.spec.secret?.source === "env" ? mcp.spec.secret.var : ""
  )

  const [draftName, setDraftName] = useState(mcp.spec.name)
  const [draftDesc, setDraftDesc] = useState(mcp.spec.description)
  const [draftUrl, setDraftUrl] = useState(mcp.spec.url)
  const [draftEnabled, setDraftEnabled] = useState(mcp.spec.enabled)
  const [draftAuthMode, setDraftAuthMode] = useState<McpAuthMode>(
    mcp.spec.auth_mode
  )
  const [draftAuthHeader, setDraftAuthHeader] = useState(
    mcp.spec.auth_header ?? ""
  )
  const [draftAuthScheme, setDraftAuthScheme] = useState(
    mcp.spec.auth_scheme ?? ""
  )
  const [draftProtocol, setDraftProtocol] = useState(mcp.spec.protocol ?? "")
  const [draftAllowHttp, setDraftAllowHttp] = useState(
    mcp.spec.allow_insecure_http
  )

  function resetDrafts() {
    setDraftPreset(mcp.spec.preset ?? "none")
    setDraftRules(mcp.spec.rules)
    setBindSource(mcp.spec.secret?.source === "env" ? "env" : "db")
    setBindScope(
      mcp.spec.secret?.source === "db" ? mcp.spec.secret.scope : "shared"
    )
    setBindName(
      mcp.spec.secret?.source === "db" ? mcp.spec.secret.name : defaultSecretName
    )
    setBindField(
      mcp.spec.secret?.source === "db"
        ? (mcp.spec.secret.field ?? "token")
        : "token"
    )
    setBindEnvVar(mcp.spec.secret?.source === "env" ? mcp.spec.secret.var : "")
    setDraftName(mcp.spec.name)
    setDraftDesc(mcp.spec.description)
    setDraftUrl(mcp.spec.url)
    setDraftEnabled(mcp.spec.enabled)
    setDraftAuthMode(mcp.spec.auth_mode)
    setDraftAuthHeader(mcp.spec.auth_header ?? "")
    setDraftAuthScheme(mcp.spec.auth_scheme ?? "")
    setDraftProtocol(mcp.spec.protocol ?? "")
    setDraftAllowHttp(mcp.spec.allow_insecure_http)
  }

  useEffect(() => {
    resetDrafts()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mcp, profile.name])

  useEffect(() => {
    if (initialTab) setTab(initialTab)
  }, [initialTab])

  const rulesDirty = useMemo(() => {
    return (
      draftPreset !== (mcp.spec.preset ?? "none") ||
      JSON.stringify(draftRules) !== JSON.stringify(mcp.spec.rules)
    )
  }, [draftPreset, draftRules, mcp.spec])

  const secretDirty = useMemo(() => {
    if (draftAuthMode === "none") return false
    const curSource = mcp.spec.secret?.source === "env" ? "env" : "db"
    if (bindSource !== curSource) return true
    if (bindSource === "env") {
      const curVar =
        mcp.spec.secret?.source === "env" ? mcp.spec.secret.var : ""
      return bindEnvVar.trim() !== curVar
    }
    const curScope =
      mcp.spec.secret?.source === "db" ? mcp.spec.secret.scope : "shared"
    const curName =
      mcp.spec.secret?.source === "db" ? mcp.spec.secret.name : defaultSecretName
    const curField =
      mcp.spec.secret?.source === "db"
        ? (mcp.spec.secret.field ?? "token")
        : "token"
    return (
      bindScope !== curScope ||
      bindName.trim() !== curName ||
      (bindField.trim() || "token") !== curField
    )
  }, [
    draftAuthMode,
    bindSource,
    bindScope,
    bindName,
    bindField,
    bindEnvVar,
    mcp.spec.secret,
    defaultSecretName,
  ])

  const settingsDirty = useMemo(() => {
    return (
      draftName !== mcp.spec.name ||
      draftDesc !== mcp.spec.description ||
      draftUrl !== mcp.spec.url ||
      draftEnabled !== mcp.spec.enabled ||
      draftAuthMode !== mcp.spec.auth_mode ||
      draftAuthHeader !== (mcp.spec.auth_header ?? "") ||
      draftAuthScheme !== (mcp.spec.auth_scheme ?? "") ||
      draftProtocol !== (mcp.spec.protocol ?? "") ||
      draftAllowHttp !== mcp.spec.allow_insecure_http
    )
  }, [
    draftName,
    draftDesc,
    draftUrl,
    draftEnabled,
    draftAuthMode,
    draftAuthHeader,
    draftAuthScheme,
    draftProtocol,
    draftAllowHttp,
    mcp.spec,
  ])

  const isDirty = isAdmin && (rulesDirty || secretDirty || settingsDirty)
  useUnsavedChangesGuard("mcp-workspace", isDirty, resetDrafts)

  const simCustomRules = useMemo(
    () => draftRules.map((r) => scopeMcpRuleForSim(mcp, r)),
    [draftRules, mcp]
  )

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
      const cloned = structuredClone(prev[index])
      const next = [...prev]
      next.splice(index + 1, 0, cloned)
      return next
    })
  }

  function deleteRule(index: number) {
    setDraftRules((prev) => prev.filter((_, i) => i !== index))
  }

  async function handleSaveAll() {
    if (!isValidMcpUrl(draftUrl, draftAllowHttp)) {
      toast.error(t("mcp.errUrlRequired"))
      return
    }
    if (draftAuthMode === "header" && !draftAuthHeader.trim()) {
      toast.error(t("mcp.errHeaderRequired"))
      return
    }

    let nextSecret: SecretBinding | null = null
    if (draftAuthMode !== "none") {
      if (bindSource === "env") {
        if (!bindEnvVar.trim()) {
          toast.error("Environment variable name is required")
          return
        }
        nextSecret = { source: "env", var: bindEnvVar.trim() }
      } else {
        if (!bindName.trim()) {
          toast.error("Secret name is required")
          return
        }
        nextSecret = {
          source: "db",
          scope: bindScope,
          name: bindName.trim(),
          field: bindField.trim() || "token",
        }
      }
    }

    const nextSpec: McpServerSpec = {
      ...mcp.spec,
      name: draftName.trim() || mcp.spec.id,
      description: draftDesc.trim(),
      url: draftUrl.trim(),
      enabled: draftEnabled,
      auth_mode: draftAuthMode,
      auth_header: draftAuthMode === "header" ? draftAuthHeader.trim() : null,
      auth_scheme: draftAuthMode === "none" ? null : draftAuthScheme.trim(),
      secret: nextSecret,
      protocol: draftProtocol.trim() || null,
      preset: draftPreset,
      rules: draftRules,
      allow_insecure_http: draftAllowHttp,
    }

    try {
      await updateMcp.mutateAsync({ id: mcp.spec.id, spec: nextSpec })
      toast.success(t("mcp.toastSaved", { id: mcp.spec.id }))
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const slotStatus = mcp.secrets[0]
  const displayName = mcp.spec.name && mcp.spec.name !== mcp.spec.id ? mcp.spec.name : mcp.spec.id

  return (
    <div className="flex min-w-0 flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-4">
        <Item className="min-w-0 flex-nowrap p-0">
          <ItemMedia>
            <div className="flex size-10 items-center justify-center rounded-lg border bg-muted/40">
              <Plug className="size-4 text-muted-foreground" />
            </div>
          </ItemMedia>
          <ItemContent className="min-w-0">
            <ItemTitle className="line-clamp-none w-full flex-wrap font-heading text-base font-medium">
              <span
                className={cn(
                  "truncate",
                  displayName === mcp.spec.id && "font-mono"
                )}
              >
                {displayName}
              </span>
              {displayName !== mcp.spec.id && (
                <Badge variant="secondary" className="font-mono text-xs">
                  {mcp.spec.id}
                </Badge>
              )}
              <Badge
                variant={mcp.spec.enabled ? "secondary" : "outline"}
                className="text-xs"
              >
                {mcp.spec.enabled
                  ? t("mcp.enabledBadge")
                  : t("mcp.disabledBadge")}
              </Badge>
              <Badge variant="outline" className="font-mono text-xs">
                {mcp.spec.auth_mode}
              </Badge>
            </ItemTitle>
            <ItemDescription className="line-clamp-1 font-mono text-xs">
              {mcp.spec.url}
            </ItemDescription>
          </ItemContent>
        </Item>

        <div className="flex shrink-0 items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setConnectOpen(true)}
          >
            <Terminal className="size-3.5" data-icon="inline-start" />
            {t("mcp.connectBtn")}
          </Button>
          {isDirty && (
            <>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={updateMcp.isPending}
                onClick={resetDrafts}
              >
                {t("mcp.discardChanges")}
              </Button>
              <Button
                type="button"
                size="sm"
                disabled={updateMcp.isPending}
                onClick={() => void handleSaveAll()}
              >
                {updateMcp.isPending ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <Save className="size-3.5" data-icon="inline-start" />
                )}
                {t("mcp.saveChanges")}
              </Button>
            </>
          )}
        </div>
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as "rules" | "secrets" | "settings")}
        className="gap-5"
      >
        <TabsList>
          <TabsTrigger value="rules">{t("mcp.tabRules")}</TabsTrigger>
          <TabsTrigger value="secrets">{t("mcp.tabSecrets")}</TabsTrigger>
          <TabsTrigger value="settings">{t("mcp.tabSettings")}</TabsTrigger>
        </TabsList>

        <TabsContent value="rules" className="flex flex-col gap-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Field orientation="horizontal" className="w-auto gap-3">
              <FieldLabel htmlFor="mcp-preset-select" className="shrink-0">
                {t("mcp.presetLabel")}
              </FieldLabel>
              <Select
                value={draftPreset}
                onValueChange={setDraftPreset}
                disabled={!isAdmin}
              >
                <SelectTrigger
                  id="mcp-preset-select"
                  size="sm"
                  className="w-44 font-mono text-xs"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="readonly">
                      {t("mcp.presetReadonly")}
                    </SelectItem>
                    <SelectItem value="discovery">
                      {t("mcp.presetDiscovery")}
                    </SelectItem>
                    <SelectItem value="full">{t("mcp.presetFull")}</SelectItem>
                    <SelectItem value="none">{t("mcp.presetNone")}</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            {isAdmin && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  setEditingRuleIdx(null)
                  setPrefillRule(undefined)
                  setRuleDialogOpen(true)
                }}
              >
                <Plus data-icon="inline-start" />
                {t("mcp.addRule")}
              </Button>
            )}
          </div>

          <section className="flex flex-col gap-2">
            <h2 className="text-sm font-medium">
              {t("platforms.customRules")} ({draftRules.length})
            </h2>
            {draftRules.length === 0 ? (
              <div className="rounded-lg border border-dashed p-4 text-sm text-muted-foreground">
                {t("mcp.noCustomRules")}
              </div>
            ) : (
              <div className="overflow-hidden rounded-lg border">
                <Table>
                  <TableHeader className="bg-muted/40">
                    <TableRow>
                      <TableHead className="w-10">#</TableHead>
                      <TableHead className="w-28">
                        {t("platforms.colAction")}
                      </TableHead>
                      <TableHead className="w-36">
                        {t("platforms.colMethod")}
                      </TableHead>
                      <TableHead>{t("platforms.colHost")}</TableHead>
                      <TableHead>{t("platforms.colPath")}</TableHead>
                      <TableHead>{t("platforms.colMcp")}</TableHead>
                      {isAdmin && <TableHead className="w-28 text-right" />}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {draftRules.map((rule, idx) => (
                      <TableRow key={idx}>
                        <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">
                          {idx + 1}
                        </TableCell>
                        <TableCell>
                          <RuleDecisionBadge decision={rule.effect} />
                        </TableCell>
                        <TableCell>
                          <MethodBadges methods={rule.methods} />
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {rule.hosts.join(", ") || mcp.host}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {rule.paths.join(", ") || `${mcp.path}`}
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
                                      disabled={idx === draftRules.length - 1}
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
                                      setEditingRuleIdx(idx)
                                      setPrefillRule(rule)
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
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </section>

          {draftPreset === mcp.spec.preset && mcp.preset_rules.length > 0 && (
            <section className="flex flex-col gap-2">
              <h2 className="text-sm font-medium">
                {t("platforms.presetRules")} ({mcp.spec.preset ?? "none"})
              </h2>
              <PresetRulesTable
                rules={mcp.preset_rules}
                matchedIndex={
                  simResult?.source === "preset" ? simResult.matchedIndex : null
                }
                matchedDecision={simResult?.decision}
              />
            </section>
          )}

          <section className="flex flex-col gap-2">
            <h2 className="text-sm font-medium">{t("mcp.simulatorTitle")}</h2>
            <PlatformSimulator
              presetName={draftPreset === "none" ? null : draftPreset}
              presetRules={
                draftPreset === mcp.spec.preset ? mcp.preset_rules : []
              }
              customRules={simCustomRules}
              defaultHost={mcp.host}
              initialMethod={initialSim?.method ?? "POST"}
              initialHost={initialSim?.host ?? mcp.host}
              initialPath={initialSim?.path ?? mcp.path}
              initialMcpMethod={initialSim?.mcpMethod ?? "tools/call"}
              initialMcpTool={initialSim?.mcpTool ?? "get_status"}
              fromAudit={Boolean(initialSim)}
              onResultChange={setSimResult}
              onCreateAllowRule={
                isAdmin
                  ? (rule) => {
                      setEditingRuleIdx(null)
                      setPrefillRule({ ...rule, paths: [] })
                      setRuleDialogOpen(true)
                    }
                  : undefined
              }
            />
          </section>
        </TabsContent>

        <TabsContent value="secrets" className="flex flex-col gap-4">
          {draftAuthMode === "none" ? (
            <Alert>
              <AlertDescription>{t("mcp.secretNotRequired")}</AlertDescription>
            </Alert>
          ) : (
            <>
              <div className="rounded-lg border p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-medium">
                        token
                      </span>
                      <Badge
                        variant={
                          slotStatus?.configured ? "secondary" : "outline"
                        }
                      >
                        {slotStatus?.configured
                          ? t("overview.secretReady")
                          : t("overview.secretPending")}
                      </Badge>
                    </div>
                    <p className="mt-1 font-mono text-xs text-muted-foreground">
                      {slotStatus?.source === "db"
                        ? `${slotStatus.scope}:${slotStatus.name} · ${slotStatus.field}`
                        : slotStatus?.source === "env"
                          ? `env:${slotStatus.name}`
                          : defaultSecretName}
                      {slotStatus?.updated_at
                        ? ` · ${formatRelativeTime(slotStatus.updated_at, locale)}`
                        : ""}
                    </p>
                  </div>

                  {bindSource === "db" && (slotStatus?.can_edit ?? isAdmin) && (
                    <Button
                      type="button"
                      size="sm"
                      disabled={!encryptionReady}
                      onClick={() =>
                        setSecretTarget({
                          slot: "token",
                          field: bindField.trim() || "token",
                          secretName: bindName.trim() || defaultSecretName,
                          scope: bindScope,
                          configured: Boolean(slotStatus?.configured),
                        })
                      }
                    >
                      <KeyRound data-icon="inline-start" />
                      {slotStatus?.configured
                        ? t("platforms.rotateSecret")
                        : t("platforms.setSecret")}
                    </Button>
                  )}
                </div>
              </div>

              {isAdmin && (
                <div className="flex flex-col gap-4 rounded-lg border p-4">
                  <h2 className="text-sm font-medium">
                    {t("mcp.secretBindingTitle")}
                  </h2>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <Field>
                      <FieldTitle>{t("mcp.secretBindingTitle")}</FieldTitle>
                      <Select
                        value={bindSource}
                        onValueChange={(v) => setBindSource(v as "db" | "env")}
                      >
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="db">
                              {t("mcp.secretSourceDb")}
                            </SelectItem>
                            <SelectItem value="env">
                              {t("mcp.secretSourceEnv")}
                            </SelectItem>
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>

                    {bindSource === "env" ? (
                      <Field className="sm:col-span-2">
                        <FieldLabel htmlFor="mcp-bind-env">
                          {t("mcp.secretEnvLabel")}
                        </FieldLabel>
                        <Input
                          id="mcp-bind-env"
                          value={bindEnvVar}
                          onChange={(e) => setBindEnvVar(e.target.value)}
                          placeholder="OPS_MCP_TOKEN"
                          className="font-mono"
                        />
                      </Field>
                    ) : (
                      <>
                        <Field>
                          <FieldTitle>Scope</FieldTitle>
                          <Select
                            value={bindScope}
                            onValueChange={(v) =>
                              setBindScope(v as SecretScope)
                            }
                          >
                            <SelectTrigger>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectGroup>
                                <SelectItem value="shared">
                                  {t("mcp.secretScopeShared")}
                                </SelectItem>
                                <SelectItem value="personal">
                                  {t("mcp.secretScopePersonal")}
                                </SelectItem>
                              </SelectGroup>
                            </SelectContent>
                          </Select>
                        </Field>
                        <Field>
                          <FieldLabel htmlFor="mcp-bind-name">
                            {t("mcp.secretNameLabel")}
                          </FieldLabel>
                          <Input
                            id="mcp-bind-name"
                            value={bindName}
                            onChange={(e) => setBindName(e.target.value)}
                            className="font-mono"
                          />
                        </Field>
                        <Field>
                          <FieldLabel htmlFor="mcp-bind-field">
                            {t("mcp.secretFieldLabel")}
                          </FieldLabel>
                          <Input
                            id="mcp-bind-field"
                            value={bindField}
                            onChange={(e) => setBindField(e.target.value)}
                            className="font-mono"
                          />
                        </Field>
                      </>
                    )}
                  </div>
                </div>
              )}
            </>
          )}
        </TabsContent>

        <TabsContent value="settings" className="flex flex-col gap-5">
          <div className="flex flex-col gap-4 rounded-lg border p-4">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-sm font-medium">
                {t("mcp.generalSettingsTitle")}
              </h2>
              <div className="flex items-center gap-2">
                <Switch
                  id="mcp-edit-enabled"
                  checked={draftEnabled}
                  disabled={!isAdmin}
                  onCheckedChange={setDraftEnabled}
                />
                <FieldLabel htmlFor="mcp-edit-enabled">
                  {t("mcp.enabledLabel")}
                </FieldLabel>
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="mcp-edit-name">
                  {t("mcp.nameLabel")}
                </FieldLabel>
                <Input
                  id="mcp-edit-name"
                  value={draftName}
                  disabled={!isAdmin}
                  onChange={(e) => setDraftName(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="mcp-edit-proto">
                  {t("mcp.protocolLabel")}
                </FieldLabel>
                <Input
                  id="mcp-edit-proto"
                  value={draftProtocol}
                  disabled={!isAdmin}
                  onChange={(e) => setDraftProtocol(e.target.value)}
                  placeholder="2025-03-26"
                  className="font-mono"
                />
              </Field>
              <Field className="sm:col-span-2">
                <FieldLabel htmlFor="mcp-edit-url">
                  {t("mcp.urlLabel")}
                </FieldLabel>
                <Input
                  id="mcp-edit-url"
                  value={draftUrl}
                  disabled={!isAdmin}
                  onChange={(e) => setDraftUrl(e.target.value)}
                  className="font-mono"
                />
              </Field>
              <Field className="sm:col-span-2">
                <FieldLabel htmlFor="mcp-edit-desc">
                  {t("mcp.descLabel")}
                </FieldLabel>
                <Input
                  id="mcp-edit-desc"
                  value={draftDesc}
                  disabled={!isAdmin}
                  onChange={(e) => setDraftDesc(e.target.value)}
                />
              </Field>
              <Field>
                <FieldTitle>{t("mcp.authModeLabel")}</FieldTitle>
                <Select
                  value={draftAuthMode}
                  disabled={!isAdmin}
                  onValueChange={(v) => setDraftAuthMode(v as McpAuthMode)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="bearer">
                        {t("mcp.authBearer")}
                      </SelectItem>
                      <SelectItem value="header">
                        {t("mcp.authHeader")}
                      </SelectItem>
                      <SelectItem value="none">{t("mcp.authNone")}</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              {draftAuthMode === "header" && (
                <Field>
                  <FieldLabel htmlFor="mcp-edit-hdr">
                    {t("mcp.authHeaderLabel")}
                  </FieldLabel>
                  <Input
                    id="mcp-edit-hdr"
                    value={draftAuthHeader}
                    disabled={!isAdmin}
                    onChange={(e) => setDraftAuthHeader(e.target.value)}
                    className="font-mono"
                  />
                </Field>
              )}
              {draftAuthMode !== "none" && (
                <Field>
                  <FieldLabel htmlFor="mcp-edit-scheme">
                    {t("mcp.authSchemeLabel")}
                  </FieldLabel>
                  <Input
                    id="mcp-edit-scheme"
                    value={draftAuthScheme}
                    disabled={!isAdmin}
                    onChange={(e) => setDraftAuthScheme(e.target.value)}
                    className="font-mono"
                  />
                </Field>
              )}
            </div>

            <Field orientation="horizontal" className="items-center">
              <Checkbox
                id="mcp-edit-http"
                checked={draftAllowHttp}
                disabled={!isAdmin}
                onCheckedChange={(c) => setDraftAllowHttp(Boolean(c))}
              />
              <FieldLabel htmlFor="mcp-edit-http">
                {t("mcp.allowHttpLabel")}
              </FieldLabel>
            </Field>
          </div>

          {isAdmin && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-destructive/30 p-4">
              <div className="flex flex-col gap-0.5">
                <h2 className="text-sm font-medium text-destructive">
                  {t("mcp.dangerZone")}
                </h2>
                <p className="text-xs text-muted-foreground">
                  {t("mcp.dangerDesc")}
                </p>
              </div>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                onClick={onRequestRemove}
              >
                <Trash2 data-icon="inline-start" />
                {t("mcp.removeServer")}
              </Button>
            </div>
          )}
        </TabsContent>
      </Tabs>

      <McpConnectDialog
        open={connectOpen}
        onOpenChange={setConnectOpen}
        profileName={profile.name}
        mcpId={mcp.spec.id}
      />

      <RuleEditorDialog
        open={ruleDialogOpen}
        rule={prefillRule}
        isEditing={editingRuleIdx !== null}
        suggestedHosts={[mcp.host]}
        onOpenChange={setRuleDialogOpen}
        onSubmitRule={(rule) => {
          setDraftRules((prev) => {
            const next = [...prev]
            if (editingRuleIdx !== null) {
              next[editingRuleIdx] = rule
            } else {
              next.push(rule)
            }
            return next
          })
        }}
      />

      <SecretValueDialog
        target={secretTarget}
        encryptionReady={encryptionReady}
        onOpenChange={(open) => !open && setSecretTarget(null)}
      />
    </div>
  )
}

export function McpPage({
  initialMcp,
  initialTab,
  initialSim,
  onMcpChange,
}: McpPageProps) {
  const { session } = useAuth()
  const { activeProfile } = useActiveProfile()
  const { confirmIfDirty } = useUnsavedChanges()
  const { t } = useI18n()
  const detailQuery = useProfileDetailQuery(activeProfile)
  const deleteMcp = useDeleteMcpServerMutation(activeProfile)

  const [selectedId, setSelectedId] = useState<string | null>(
    initialMcp ?? null
  )
  const [search, setSearch] = useState("")
  const [addOpen, setAddOpen] = useState(false)
  const [removeId, setRemoveId] = useState<string | null>(null)

  useEffect(() => {
    setSelectedId(initialMcp ?? null)
  }, [initialMcp])

  const detail = detailQuery.data
  const servers = detail?.mcp_servers ?? []
  const selected = useMemo(
    () => servers.find((s) => s.spec.id === selectedId) ?? null,
    [servers, selectedId]
  )
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return servers
    return servers.filter(
      (s) =>
        s.spec.id.toLowerCase().includes(q) ||
        s.spec.name.toLowerCase().includes(q) ||
        s.spec.url.toLowerCase().includes(q)
    )
  }, [servers, search])

  const isAdmin = Boolean(session?.context.admin)
  const encryptionReady = Boolean(session?.context.encryption_ready)

  function selectMcp(id?: string) {
    confirmIfDirty(() => {
      setSelectedId(id ?? null)
      onMcpChange?.(id)
    })
  }

  async function handleConfirmRemove() {
    if (!removeId) return
    try {
      await deleteMcp.mutateAsync(removeId)
      toast.success(t("mcp.toastRemoved", { id: removeId }))
      if (selectedId === removeId) {
        selectMcp(undefined)
      }
      setRemoveId(null)
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  return (
    <div className="flex flex-col gap-6">
      {selected ? (
        <Breadcrumb>
          <BreadcrumbList>
            <BreadcrumbItem>
              <BreadcrumbLink asChild>
                <button
                  type="button"
                  onClick={() => selectMcp(undefined)}
                  className="cursor-pointer"
                >
                  {t("nav.mcp")}
                </button>
              </BreadcrumbLink>
            </BreadcrumbItem>
            <BreadcrumbSeparator />
            <BreadcrumbItem>
              <BreadcrumbPage className="font-mono">
                {selected.spec.id}
              </BreadcrumbPage>
            </BreadcrumbItem>
          </BreadcrumbList>
        </Breadcrumb>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            {servers.length > 0 && (
              <InputGroup className="w-full sm:max-w-xs">
                <InputGroupAddon align="inline-start">
                  <Search className="size-3.5 text-muted-foreground" />
                </InputGroupAddon>
                <InputGroupInput
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={t("mcp.searchPlaceholder")}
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
                size="sm"
                onClick={() => setAddOpen(true)}
              >
                <Plus data-icon="inline-start" />
                {t("mcp.addServer")}
              </Button>
            )}
          </div>
        </div>
      )}

      {detailQuery.isError && (
        <Alert variant="destructive" role="alert">
          <CircleAlert />
          <AlertDescription>{getErrorMessage(detailQuery.error)}</AlertDescription>
        </Alert>
      )}

      {detailQuery.isLoading || !detail ? (
        selectedId ? (
          <Skeleton className="h-96 rounded-xl" />
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-24 rounded-lg" />
            ))}
          </div>
        )
      ) : selected ? (
        <McpDetailView
          key={`${detail.name}:mcp:${selected.spec.id}`}
          profile={detail}
          mcp={selected}
          isAdmin={isAdmin}
          encryptionReady={encryptionReady}
          initialTab={initialTab}
          initialSim={initialSim}
          onRequestRemove={() => setRemoveId(selected.spec.id)}
        />
      ) : servers.length === 0 ? (
        <Empty className="border py-14">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Plug />
            </EmptyMedia>
            <EmptyTitle>{t("mcp.emptyTitle")}</EmptyTitle>
            <EmptyDescription>{t("mcp.emptyDesc")}</EmptyDescription>
          </EmptyHeader>
          {isAdmin && (
            <EmptyContent>
              <Button
                type="button"
                size="sm"
                onClick={() => setAddOpen(true)}
              >
                <Plus data-icon="inline-start" />
                {t("mcp.addServer")}
              </Button>
            </EmptyContent>
          )}
        </Empty>
      ) : filtered.length === 0 ? (
        <Empty className="border py-14">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Search />
            </EmptyMedia>
            <EmptyTitle>{t("mcp.emptySearch")}</EmptyTitle>
          </EmptyHeader>
        </Empty>
      ) : (
        <ItemGroup className="grid gap-3 md:grid-cols-2">
          {filtered.map((m) => {
            const missingSecret =
              m.spec.auth_mode !== "none" &&
              m.secrets.some((s) => !s.configured)
            const hasDistinctName =
              Boolean(m.spec.name) && m.spec.name !== m.spec.id
            return (
              <Item
                key={m.spec.id}
                variant="outline"
                asChild
                className="cursor-pointer flex-nowrap text-left hover:bg-muted/50"
              >
                <button
                  type="button"
                  onClick={() => selectMcp(m.spec.id)}
                  className="w-full text-left"
                >
                  <ItemMedia>
                    <div className="flex size-9 items-center justify-center rounded-md border bg-muted/40">
                      <Plug className="size-4 text-muted-foreground" />
                    </div>
                  </ItemMedia>
                  <ItemContent className="min-w-0">
                    <ItemTitle className="line-clamp-none w-full flex-wrap gap-1.5">
                      <span
                        className={cn(
                          "truncate",
                          !hasDistinctName && "font-mono"
                        )}
                      >
                        {hasDistinctName ? m.spec.name : m.spec.id}
                      </span>
                      {hasDistinctName && (
                        <Badge
                          variant="secondary"
                          className="font-mono text-xs"
                        >
                          {m.spec.id}
                        </Badge>
                      )}
                      {!m.spec.enabled && (
                        <Badge variant="outline" className="text-xs">
                          {t("mcp.disabledBadge")}
                        </Badge>
                      )}
                      {missingSecret && (
                        <Badge variant="outline" className="ml-auto shrink-0">
                          {t("overview.secretPending")}
                        </Badge>
                      )}
                    </ItemTitle>
                    <ItemDescription className="line-clamp-1 font-mono text-xs">
                      {m.spec.url}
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
        <AddMcpServerDialog
          open={addOpen}
          onOpenChange={setAddOpen}
          profileName={detail.name}
          existingIds={servers.map((s) => s.spec.id)}
          encryptionReady={encryptionReady}
          onCreated={(id) => selectMcp(id)}
        />
      )}

      <AlertDialog
        open={Boolean(removeId)}
        onOpenChange={(open) => !open && setRemoveId(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("mcp.removeTitle", { id: removeId ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("mcp.removeDesc", { profile: activeProfile })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteMcp.isPending}>
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleteMcp.isPending}
              onClick={(e) => {
                e.preventDefault()
                void handleConfirmRemove()
              }}
            >
              {deleteMcp.isPending && <Spinner data-icon="inline-start" />}
              {t("mcp.removeServer")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

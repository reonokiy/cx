import {
  AlertTriangle,
  ArrowLeft,
  Blocks,
  CheckCircle2,
  CircleAlert,
  Code2,
  FileCode2,
  Pencil,
  Plus,
  RefreshCw,
  Save,
  SlidersHorizontal,
  Trash2,
} from "lucide-react"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { toast } from "sonner"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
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
  FieldContent,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Item,
  ItemActions,
  ItemContent,
  ItemDescription,
  ItemGroup,
  ItemMedia,
  ItemTitle,
} from "@/components/ui/item"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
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
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import {
  buildTomlFromBuilder,
  createDefaultBuilderState,
  defaultGitRewritePatterns,
  ENV_VAR_RE,
  getStarterToml,
  getTargetHostExpr,
  HEADER_NAME_RE,
  IDENTIFIER_RE,
  parseTomlToBuilder,
  PROVIDER_ICON_OPTIONS,
  suggestEnvVarFromId,
  type ApiAuthMode,
  type CustomProviderBuilderState,
  type HostMode,
  type StarterTemplateKind,
} from "@/features/platforms/custom-provider-toml"
import {
  useCreateCustomProviderMutation,
  useCustomProvidersQuery,
  useDeleteCustomProviderMutation,
  useUpdateCustomProviderMutation,
  useValidateCustomProviderMutation,
} from "@/hooks/use-console-queries"
import {
  getErrorMessage,
  type CustomProviderDetail,
  type ProviderCatalogEntry,
} from "@/lib/api"
import { useI18n } from "@/lib/i18n"
import { isCustomImageIcon, ProviderGlyph } from "@/lib/provider-glyphs"
import { cn } from "@/lib/utils"

type DialogView = "list" | "editor"
type EditorTab = "visual" | "toml"

const GIT_USERNAME_PRESETS = ["x-access-token", "oauth2", "user", "git"] as const

export interface CustomProviderDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialMode?: "list" | "create"
  onProviderCreated?: (created: CustomProviderDetail) => void
}

function ProviderIconAvatar({
  icon,
  providerId,
  name,
}: {
  icon?: string | null
  providerId?: string | null
  name: string
}) {
  return (
    <Avatar size="default">
      {isCustomImageIcon(icon) && <AvatarImage src={icon} alt={name} />}
      <AvatarFallback className="text-foreground">
        <ProviderGlyph icon={icon} providerId={providerId} className="size-4" />
      </AvatarFallback>
    </Avatar>
  )
}

function ValidationPreviewCard({ entry }: { entry: ProviderCatalogEntry }) {
  const { t } = useI18n()
  const presetEntries = Object.entries(entry.presets)

  return (
    <div className="flex flex-col gap-3 rounded-lg border bg-muted/30 p-3.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <CheckCircle2 className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
        <span className="font-medium">{t("customProviders.validationOk")}</span>
        <Separator orientation="vertical" className="h-3.5" />
        <div className="flex items-center gap-1.5">
          <ProviderGlyph
            icon={entry.icon}
            providerId={entry.id}
            className="size-3.5 text-muted-foreground"
          />
          <span className="font-medium">{entry.name}</span>
          <Badge variant="secondary" className="font-mono">
            {entry.id}
          </Badge>
          {entry.allow_multiple && (
            <Badge variant="outline">
              {t("platforms.multiInstanceBadge")}
            </Badge>
          )}
        </div>
      </div>

      <div className="grid gap-2.5 sm:grid-cols-2">
        <div className="space-y-1">
          <div className="text-muted-foreground">
            {t("customProviders.previewParams")}
          </div>
          {entry.params.length === 0 ? (
            <span className="text-muted-foreground">
              {t("customProviders.previewNoItems")}
            </span>
          ) : (
            <div className="flex flex-wrap gap-1">
              {entry.params.map((p) => (
                <Badge key={p.name} variant="outline" className="font-mono">
                  {p.name}
                  {p.required ? "*" : p.default ? `=${p.default}` : ""}
                </Badge>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-1">
          <div className="text-muted-foreground">
            {t("customProviders.previewSecrets")}
          </div>
          {entry.secret_fields.length === 0 ? (
            <span className="text-muted-foreground">
              {t("customProviders.previewNoItems")}
            </span>
          ) : (
            <div className="flex flex-wrap gap-1">
              {entry.secret_fields.map((field) => (
                <Badge key={field} variant="secondary" className="font-mono">
                  {field}
                </Badge>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-1">
          <div className="text-muted-foreground">
            {t("customProviders.previewInjectHosts")}
          </div>
          {entry.default_inject_hosts.length === 0 ? (
            <span className="text-muted-foreground">
              {t("customProviders.previewNoItems")}
            </span>
          ) : (
            <div className="flex flex-wrap gap-1">
              {entry.default_inject_hosts.map((host) => (
                <Badge key={host} variant="secondary" className="font-mono">
                  {host}
                </Badge>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-1">
          <div className="text-muted-foreground">
            {t("customProviders.previewPassthroughHosts")}
          </div>
          {entry.default_passthrough_hosts.length === 0 ? (
            <span className="text-muted-foreground">
              {t("customProviders.previewNoItems")}
            </span>
          ) : (
            <div className="flex flex-wrap gap-1">
              {entry.default_passthrough_hosts.map((host) => (
                <Badge key={host} variant="outline" className="font-mono">
                  {host}
                </Badge>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="space-y-1">
        <div className="text-muted-foreground">
          {t("customProviders.previewPresets")}
        </div>
        {presetEntries.length === 0 ? (
          <span className="text-muted-foreground">
            {t("customProviders.previewNoItems")}
          </span>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {presetEntries.map(([name, rules]) => (
              <Badge key={name} variant="secondary" className="font-mono">
                {name} ({rules.length})
              </Badge>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

export function CustomProviderDialog({
  open,
  onOpenChange,
  initialMode = "list",
  onProviderCreated,
}: CustomProviderDialogProps) {
  const { locale, t } = useI18n()
  const listQuery = useCustomProvidersQuery(open)
  const validateMutation = useValidateCustomProviderMutation()
  const createMutation = useCreateCustomProviderMutation()
  const updateMutation = useUpdateCustomProviderMutation()
  const deleteMutation = useDeleteCustomProviderMutation()

  const [view, setView] = useState<DialogView>("list")
  const [editingId, setEditingId] = useState<string | null>(null)
  const [editorTab, setEditorTab] = useState<EditorTab>("visual")

  const [builder, setBuilder] = useState<CustomProviderBuilderState>(() =>
    createDefaultBuilderState()
  )
  const [tomlText, setTomlText] = useState("")
  const [hasManualTomlEdits, setHasManualTomlEdits] = useState(false)
  const [envAutoSync, setEnvAutoSync] = useState(true)
  const [gitRewriteAutoSync, setGitRewriteAutoSync] = useState(true)

  const [formError, setFormError] = useState("")
  const [validationError, setValidationError] = useState("")
  const [validationPreview, setValidationPreview] =
    useState<ProviderCatalogEntry | null>(null)
  const [deleteTarget, setDeleteTarget] =
    useState<CustomProviderDetail | null>(null)

  const isEditing = editingId !== null
  const isSaving = createMutation.isPending || updateMutation.isPending

  function clearValidationAndError() {
    if (formError) setFormError("")
    if (validationError) setValidationError("")
    if (validationPreview) setValidationPreview(null)
  }

  function startCreate() {
    const initial = createDefaultBuilderState()
    setEditingId(null)
    setView("editor")
    setEditorTab("visual")
    setBuilder(initial)
    setTomlText(buildTomlFromBuilder(initial, locale))
    setHasManualTomlEdits(false)
    setEnvAutoSync(true)
    setGitRewriteAutoSync(true)
    setFormError("")
    setValidationError("")
    setValidationPreview(null)
  }

  function startEdit(detail: CustomProviderDetail) {
    setEditingId(detail.id)
    setView("editor")
    setTomlText(detail.manifest_toml)
    setEnvAutoSync(false)
    setGitRewriteAutoSync(false)
    setFormError("")
    setValidationError("")
    setValidationPreview(null)

    const parsed = parseTomlToBuilder(detail.manifest_toml)
    if (parsed) {
      setBuilder(parsed.builder)
      setHasManualTomlEdits(parsed.lossy)
      setEditorTab("visual")
    } else {
      setBuilder({
        ...createDefaultBuilderState(),
        id: detail.id,
        name: detail.name,
        description: detail.description,
        icon: detail.icon ?? "globe",
        version: detail.version,
        allowMultiple: detail.allow_multiple,
      })
      setHasManualTomlEdits(true)
      setEditorTab("toml")
    }
  }

  useEffect(() => {
    if (!open) {
      setDeleteTarget(null)
      return
    }
    if (initialMode === "create") {
      startCreate()
    } else {
      setView("list")
      setEditingId(null)
      setFormError("")
      setValidationError("")
      setValidationPreview(null)
    }
  }, [open, initialMode])

  function updateBuilderState(
    updater: (prev: CustomProviderBuilderState) => CustomProviderBuilderState
  ) {
    clearValidationAndError()
    setHasManualTomlEdits(false)
    setBuilder((prev) => {
      const next = updater(prev)
      setTomlText(buildTomlFromBuilder(next, locale))
      return next
    })
  }

  function handleIdChange(rawValue: string) {
    const clean = rawValue.toLowerCase()
    updateBuilderState((prev) => {
      const nextEnvVars =
        envAutoSync && prev.envVars.length <= 1
          ? [suggestEnvVarFromId(clean)]
          : prev.envVars
      return {
        ...prev,
        id: clean,
        envVars: nextEnvVars,
      }
    })
  }

  function handleHostModeChange(mode: HostMode) {
    updateBuilderState((prev) => {
      const nextHostExpr =
        mode === "param" ? "{{host}}" : prev.fixedHost.trim() || "api.example.com"
      return {
        ...prev,
        hostMode: mode,
        gitRewritePatterns: gitRewriteAutoSync
          ? defaultGitRewritePatterns(nextHostExpr)
          : prev.gitRewritePatterns,
      }
    })
  }

  function handleFixedHostChange(val: string) {
    updateBuilderState((prev) => ({
      ...prev,
      fixedHost: val,
      gitRewritePatterns:
        gitRewriteAutoSync && prev.hostMode === "fixed"
          ? defaultGitRewritePatterns(val.trim() || "api.example.com")
          : prev.gitRewritePatterns,
    }))
  }

  function handleApplyStarter(kind: StarterTemplateKind) {
    clearValidationAndError()
    const starter = getStarterToml(kind, editingId, locale)
    setTomlText(starter)
    const parsed = parseTomlToBuilder(starter)
    if (parsed) {
      setBuilder(parsed.builder)
      setHasManualTomlEdits(parsed.lossy)
      setEnvAutoSync(false)
      setGitRewriteAutoSync(false)
    } else {
      setHasManualTomlEdits(true)
    }
  }

  function handleEditorTabChange(nextTab: EditorTab) {
    if (nextTab === editorTab) return
    if (nextTab === "visual" && hasManualTomlEdits) {
      const parsed = parseTomlToBuilder(tomlText)
      if (parsed) {
        setBuilder((prev) => ({
          ...parsed.builder,
          id: editingId ?? parsed.builder.id ?? prev.id,
        }))
      }
    }
    setEditorTab(nextTab)
  }

  function handleRebuildTomlFromVisual() {
    clearValidationAndError()
    setHasManualTomlEdits(false)
    setTomlText(buildTomlFromBuilder(builder, locale))
  }

  function validateBuilderLocally(state: CustomProviderBuilderState): string | null {
    const cleanId = (editingId ?? state.id).trim().toLowerCase()
    if (!IDENTIFIER_RE.test(cleanId)) {
      return t("customProviders.errId")
    }
    if (state.hostMode === "fixed") {
      const host = state.fixedHost.trim()
      if (!host || /[/:@\s]/.test(host)) {
        return t("customProviders.errFixedHost")
      }
    }
    for (const rawEnv of state.envVars) {
      const env = rawEnv.trim()
      if (env && !ENV_VAR_RE.test(env)) {
        return t("customProviders.errEnvVar", { name: env })
      }
    }
    if (!state.enableApiInject && !state.enableGit) {
      return t("customProviders.errNoInjector")
    }
    if (state.enableApiInject && state.apiAuthMode === "header") {
      const header = state.headerName.trim()
      if (!HEADER_NAME_RE.test(header)) {
        return t("customProviders.errHeaderName")
      }
    }
    return null
  }

  async function handleValidateToml() {
    if (!tomlText.trim()) {
      setValidationError(t("customProviders.errEmptyToml"))
      setValidationPreview(null)
      return
    }
    setValidationError("")
    setValidationPreview(null)
    try {
      const res = await validateMutation.mutateAsync({
        manifest_toml: tomlText,
      })
      setValidationPreview(res.catalog_entry)
    } catch (err) {
      setValidationError(getErrorMessage(err))
    }
  }

  async function handleSubmitEditor(e: FormEvent) {
    e.preventDefault()
    if (isSaving) return

    let finalToml = tomlText
    if (editorTab === "visual" && !hasManualTomlEdits) {
      const localErr = validateBuilderLocally(builder)
      if (localErr) {
        setFormError(localErr)
        return
      }
      finalToml = buildTomlFromBuilder(
        editingId ? { ...builder, id: editingId } : builder,
        locale
      )
      setTomlText(finalToml)
    } else if (!finalToml.trim()) {
      setFormError(t("customProviders.errEmptyToml"))
      return
    }

    setFormError("")
    try {
      if (isEditing && editingId) {
        const updated = await updateMutation.mutateAsync({
          id: editingId,
          manifest_toml: finalToml,
        })
        toast.success(
          t("customProviders.toastUpdated", { name: updated.name || updated.id })
        )
        setView("list")
        setEditingId(null)
      } else {
        const created = await createMutation.mutateAsync({
          manifest_toml: finalToml,
        })
        toast.success(
          t("customProviders.toastCreated", { name: created.name || created.id })
        )
        onProviderCreated?.(created)
        if (initialMode === "create" && onProviderCreated) {
          onOpenChange(false)
        } else {
          setView("list")
          setEditingId(null)
        }
      }
    } catch (err) {
      setFormError(getErrorMessage(err))
    }
  }

  async function handleConfirmDelete() {
    if (!deleteTarget || deleteMutation.isPending) return
    const target = deleteTarget
    try {
      await deleteMutation.mutateAsync(target.id)
      toast.success(
        t("customProviders.toastDeleted", { name: target.name || target.id })
      )
      setDeleteTarget(null)
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const iconOptions = useMemo(() => {
    const base = [...PROVIDER_ICON_OPTIONS] as string[]
    if (
      builder.icon &&
      !isCustomImageIcon(builder.icon) &&
      !base.includes(builder.icon)
    ) {
      base.unshift(builder.icon)
    }
    return base
  }, [builder.icon])

  const customProviders = listQuery.data ?? []
  const hostExprPreview = getTargetHostExpr(builder)

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="flex max-h-[90dvh] flex-col overflow-hidden sm:max-w-3xl">
          {view === "list" ? (
            <>
              <DialogHeader className="shrink-0 pr-8">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <DialogTitle>{t("customProviders.title")}</DialogTitle>
                    <DialogDescription className="mt-1">
                      {t("customProviders.description")}
                    </DialogDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Button
                          type="button"
                          variant="outline"
                          size="icon-sm"
                          aria-label={t("common.refresh")}
                          onClick={() => void listQuery.refetch()}
                          disabled={listQuery.isFetching}
                        >
                          <RefreshCw
                            className={cn(
                              listQuery.isFetching && "animate-spin"
                            )}
                          />
                        </Button>
                      </TooltipTrigger>
                      <TooltipContent>{t("common.refresh")}</TooltipContent>
                    </Tooltip>
                    <Button type="button" size="sm" onClick={startCreate}>
                      <Plus data-icon="inline-start" />
                      {t("customProviders.newProvider")}
                    </Button>
                  </div>
                </div>
              </DialogHeader>

              <ScrollArea className="-mx-4 min-h-0 flex-1 [&>[data-slot=scroll-area-viewport]]:max-h-[calc(90dvh-10rem)]">
                <div className="px-4 py-1">
                  {listQuery.isError && (
                    <Alert variant="destructive" className="mb-3">
                      <CircleAlert />
                      <AlertDescription>
                        {getErrorMessage(listQuery.error)}
                      </AlertDescription>
                    </Alert>
                  )}

                  {listQuery.isLoading ? (
                    <div className="flex flex-col gap-3">
                      {Array.from({ length: 3 }).map((_, idx) => (
                        <Skeleton key={idx} className="h-20 rounded-lg" />
                      ))}
                    </div>
                  ) : customProviders.length === 0 ? (
                    <Empty className="border py-12">
                      <EmptyHeader>
                        <EmptyMedia variant="icon">
                          <Blocks />
                        </EmptyMedia>
                        <EmptyTitle>
                          {t("customProviders.emptyTitle")}
                        </EmptyTitle>
                        <EmptyDescription>
                          {t("customProviders.emptyDesc")}
                        </EmptyDescription>
                      </EmptyHeader>
                      <EmptyContent>
                        <Button type="button" size="sm" onClick={startCreate}>
                          <Plus data-icon="inline-start" />
                          {t("customProviders.newProvider")}
                        </Button>
                      </EmptyContent>
                    </Empty>
                  ) : (
                    <ItemGroup className="gap-2.5">
                      {customProviders.map((item) => {
                        const inUse = item.used_by_profiles.length > 0
                        const deleteBtn = (
                          <Button
                            type="button"
                            variant="outline"
                            size="icon-sm"
                            aria-label={t("common.delete")}
                            disabled={inUse || deleteMutation.isPending}
                            onClick={() => setDeleteTarget(item)}
                            className={cn(
                              !inUse &&
                                "text-destructive hover:bg-destructive/10 hover:text-destructive"
                            )}
                          >
                            <Trash2 />
                          </Button>
                        )

                        return (
                          <Item key={item.id} variant="outline">
                            <ItemMedia>
                              <ProviderIconAvatar
                                icon={item.icon}
                                providerId={item.id}
                                name={item.name}
                              />
                            </ItemMedia>
                            <ItemContent className="min-w-0">
                              <ItemTitle className="line-clamp-none w-full flex-wrap">
                                <span className="truncate font-medium">
                                  {item.name}
                                </span>
                                <Badge
                                  variant="secondary"
                                  className="font-mono"
                                >
                                  {item.id}
                                </Badge>
                                {item.allow_multiple && (
                                  <Badge variant="outline">
                                    {t("platforms.multiInstanceBadge")}
                                  </Badge>
                                )}
                              </ItemTitle>

                              {item.description && (
                                <ItemDescription className="line-clamp-1 text-xs">
                                  {item.description}
                                </ItemDescription>
                              )}

                              <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs">
                                {inUse ? (
                                  <>
                                    <span className="text-muted-foreground">
                                      {t("customProviders.usedBy")}
                                    </span>
                                    {item.used_by_profiles.map((prof) => (
                                      <Badge
                                        key={prof}
                                        variant="secondary"
                                        className="font-mono"
                                      >
                                        {prof}
                                      </Badge>
                                    ))}
                                  </>
                                ) : (
                                  <span className="text-muted-foreground">
                                    {t("customProviders.unused")}
                                  </span>
                                )}
                              </div>
                            </ItemContent>

                            <ItemActions className="shrink-0">
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={() => startEdit(item)}
                              >
                                <Pencil data-icon="inline-start" />
                                {t("common.edit")}
                              </Button>

                              {inUse ? (
                                <Tooltip>
                                  <TooltipTrigger asChild>
                                    <span tabIndex={0} className="inline-flex">
                                      {deleteBtn}
                                    </span>
                                  </TooltipTrigger>
                                  <TooltipContent>
                                    {t("customProviders.deleteBlockedInUse", {
                                      profiles: item.used_by_profiles.join(", "),
                                    })}
                                  </TooltipContent>
                                </Tooltip>
                              ) : (
                                deleteBtn
                              )}
                            </ItemActions>
                          </Item>
                        )
                      })}
                    </ItemGroup>
                  )}
                </div>
              </ScrollArea>

              <DialogFooter className="shrink-0">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => onOpenChange(false)}
                >
                  {t("common.done")}
                </Button>
              </DialogFooter>
            </>
          ) : (
            <form
              onSubmit={handleSubmitEditor}
              className="flex min-h-0 flex-1 flex-col gap-4"
            >
              <DialogHeader className="shrink-0 pr-8">
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t("customProviders.backToList")}
                    onClick={() => {
                      if (initialMode === "create" && onProviderCreated) {
                        onOpenChange(false)
                      } else {
                        setView("list")
                        setEditingId(null)
                        setFormError("")
                      }
                    }}
                  >
                    <ArrowLeft />
                  </Button>
                  <DialogTitle>
                    {isEditing && editingId
                      ? t("customProviders.editTitle", { id: editingId })
                      : t("customProviders.createTitle")}
                  </DialogTitle>
                </div>
                <DialogDescription className="sr-only">
                  {t("customProviders.description")}
                </DialogDescription>
              </DialogHeader>

              <Tabs
                value={editorTab}
                onValueChange={(v) => handleEditorTabChange(v as EditorTab)}
                className="flex min-h-0 flex-1 flex-col gap-3"
              >
                <TabsList className="w-full shrink-0">
                  <TabsTrigger value="visual">
                    <SlidersHorizontal data-icon="inline-start" />
                    {t("customProviders.tabVisual")}
                  </TabsTrigger>
                  <TabsTrigger value="toml">
                    <FileCode2 data-icon="inline-start" />
                    {t("customProviders.tabToml")}
                  </TabsTrigger>
                </TabsList>

                <ScrollArea className="-mx-4 min-h-0 flex-1 [&>[data-slot=scroll-area-viewport]]:max-h-[calc(90dvh-15rem)]">
                  <div className="px-4 py-1">
                    <TabsContent value="visual" className="mt-0 space-y-6">
                      {hasManualTomlEdits && (
                        <Alert>
                          <AlertTriangle />
                          <AlertTitle>
                            {t("customProviders.tabToml")}
                          </AlertTitle>
                          <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
                            <span>
                              {t("customProviders.manualTomlWarning")}
                            </span>
                            <div className="flex items-center gap-2">
                              <Button
                                type="button"
                                size="xs"
                                variant="outline"
                                onClick={() => setEditorTab("toml")}
                              >
                                {t("customProviders.backToToml")}
                              </Button>
                              <Button
                                type="button"
                                size="xs"
                                variant="secondary"
                                onClick={handleRebuildTomlFromVisual}
                              >
                                {t("customProviders.overwriteFromVisual")}
                              </Button>
                            </div>
                          </AlertDescription>
                        </Alert>
                      )}

                      {/* Identity */}
                      <section className="space-y-4">
                        <h3 className="text-sm font-medium">
                          {t("customProviders.sectionIdentity")}
                        </h3>
                        <FieldGroup className="gap-4">
                          <div className="grid gap-4 sm:grid-cols-2">
                            <Field>
                              <FieldLabel htmlFor="cp-id">
                                {t("customProviders.idLabel")}
                                <span className="text-destructive">*</span>
                              </FieldLabel>
                              <Input
                                id="cp-id"
                                value={editingId ?? builder.id}
                                disabled={isEditing || isSaving}
                                placeholder={t("customProviders.idPlaceholder")}
                                onChange={(e) => handleIdChange(e.target.value)}
                                className="font-mono text-xs"
                                autoFocus={!isEditing}
                              />
                              <FieldDescription className="text-xs">
                                {t("customProviders.idHint")}
                              </FieldDescription>
                            </Field>

                            <Field>
                              <FieldLabel htmlFor="cp-name">
                                {t("customProviders.nameLabel")}
                              </FieldLabel>
                              <Input
                                id="cp-name"
                                value={builder.name}
                                disabled={isSaving}
                                placeholder={t(
                                  "customProviders.namePlaceholder"
                                )}
                                onChange={(e) =>
                                  updateBuilderState((prev) => ({
                                    ...prev,
                                    name: e.target.value,
                                  }))
                                }
                              />
                            </Field>
                          </div>

                          <div className="grid gap-4 sm:grid-cols-2">
                            <Field>
                              <FieldLabel htmlFor="cp-icon">
                                {t("customProviders.iconLabel")}
                              </FieldLabel>
                              {isCustomImageIcon(builder.icon) ? (
                                <div className="flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs">
                                  <ProviderIconAvatar
                                    icon={builder.icon}
                                    providerId={editingId ?? builder.id}
                                    name={builder.name || "icon"}
                                  />
                                  <span className="truncate font-mono text-muted-foreground">
                                    data:image/*
                                  </span>
                                  <Button
                                    type="button"
                                    size="xs"
                                    variant="ghost"
                                    className="ml-auto"
                                    onClick={() =>
                                      updateBuilderState((prev) => ({
                                        ...prev,
                                        icon: "globe",
                                      }))
                                    }
                                  >
                                    {t("common.reset")}
                                  </Button>
                                </div>
                              ) : (
                                <Select
                                  value={builder.icon || "globe"}
                                  onValueChange={(val) =>
                                    updateBuilderState((prev) => ({
                                      ...prev,
                                      icon: val,
                                    }))
                                  }
                                  disabled={isSaving}
                                >
                                  <SelectTrigger id="cp-icon" className="w-full">
                                    <SelectValue />
                                  </SelectTrigger>
                                  <SelectContent>
                                    <SelectGroup>
                                      {iconOptions.map((iconName) => (
                                        <SelectItem
                                          key={iconName}
                                          value={iconName}
                                        >
                                          <span className="flex items-center gap-2 font-mono text-xs">
                                            <ProviderGlyph
                                              icon={iconName}
                                              className="size-4"
                                            />
                                            {iconName}
                                          </span>
                                        </SelectItem>
                                      ))}
                                    </SelectGroup>
                                  </SelectContent>
                                </Select>
                              )}
                            </Field>

                            <Field>
                              <FieldLabel htmlFor="cp-vk-prefix">
                                {t("customProviders.vkPrefixLabel")}
                              </FieldLabel>
                              <Input
                                id="cp-vk-prefix"
                                value={builder.vkPrefix}
                                disabled={isSaving}
                                placeholder={t(
                                  "customProviders.vkPrefixPlaceholder"
                                )}
                                onChange={(e) =>
                                  updateBuilderState((prev) => ({
                                    ...prev,
                                    vkPrefix: e.target.value,
                                  }))
                                }
                                className="font-mono text-xs"
                              />
                            </Field>
                          </div>

                          <Field>
                            <FieldLabel htmlFor="cp-desc">
                              {t("customProviders.descLabel")}
                            </FieldLabel>
                            <Input
                              id="cp-desc"
                              value={builder.description}
                              disabled={isSaving}
                              placeholder={t("customProviders.descPlaceholder")}
                              onChange={(e) =>
                                updateBuilderState((prev) => ({
                                  ...prev,
                                  description: e.target.value,
                                }))
                              }
                            />
                          </Field>

                          <Field orientation="horizontal">
                            <FieldContent>
                              <FieldLabel htmlFor="cp-allow-multiple">
                                {t("customProviders.allowMultipleLabel")}
                              </FieldLabel>
                              <FieldDescription className="text-xs">
                                {t("customProviders.allowMultipleDesc")}
                              </FieldDescription>
                            </FieldContent>
                            <Switch
                              id="cp-allow-multiple"
                              checked={builder.allowMultiple}
                              disabled={isSaving}
                              onCheckedChange={(checked) =>
                                updateBuilderState((prev) => ({
                                  ...prev,
                                  allowMultiple: Boolean(checked),
                                }))
                              }
                            />
                          </Field>
                        </FieldGroup>
                      </section>

                      <Separator />

                      {/* Target Host */}
                      <section className="space-y-4">
                        <h3 className="text-sm font-medium">
                          {t("customProviders.sectionHost")}
                        </h3>
                        <FieldGroup className="gap-4">
                          <RadioGroup
                            value={builder.hostMode}
                            onValueChange={(v) =>
                              handleHostModeChange(v as HostMode)
                            }
                            className="grid gap-3 sm:grid-cols-2"
                          >
                            <FieldLabel htmlFor="cp-host-param">
                              <Field orientation="horizontal">
                                <FieldContent>
                                  <FieldTitle className="text-xs">
                                    {t("customProviders.hostModeParam")}
                                  </FieldTitle>
                                  <FieldDescription className="text-xs">
                                    {t("customProviders.hostModeParamDesc")}
                                  </FieldDescription>
                                </FieldContent>
                                <RadioGroupItem
                                  value="param"
                                  id="cp-host-param"
                                  disabled={isSaving}
                                />
                              </Field>
                            </FieldLabel>

                            <FieldLabel htmlFor="cp-host-fixed">
                              <Field orientation="horizontal">
                                <FieldContent>
                                  <FieldTitle className="text-xs">
                                    {t("customProviders.hostModeFixed")}
                                  </FieldTitle>
                                  <FieldDescription className="text-xs">
                                    {t("customProviders.hostModeFixedDesc")}
                                  </FieldDescription>
                                </FieldContent>
                                <RadioGroupItem
                                  value="fixed"
                                  id="cp-host-fixed"
                                  disabled={isSaving}
                                />
                              </Field>
                            </FieldLabel>
                          </RadioGroup>

                          {builder.hostMode === "param" ? (
                            <Field>
                              <FieldLabel htmlFor="cp-host-default">
                                {t("customProviders.hostParamDefaultLabel")}
                              </FieldLabel>
                              <Input
                                id="cp-host-default"
                                value={builder.hostParamDefault}
                                disabled={isSaving}
                                placeholder={t(
                                  "customProviders.hostParamDefaultPlaceholder"
                                )}
                                onChange={(e) =>
                                  updateBuilderState((prev) => ({
                                    ...prev,
                                    hostParamDefault: e.target.value,
                                  }))
                                }
                                className="font-mono text-xs"
                              />
                            </Field>
                          ) : (
                            <Field>
                              <FieldLabel htmlFor="cp-fixed-host">
                                {t("customProviders.fixedHostLabel")}
                                <span className="text-destructive">*</span>
                              </FieldLabel>
                              <Input
                                id="cp-fixed-host"
                                value={builder.fixedHost}
                                disabled={isSaving}
                                placeholder={t(
                                  "customProviders.fixedHostPlaceholder"
                                )}
                                onChange={(e) =>
                                  handleFixedHostChange(e.target.value)
                                }
                                className="font-mono text-xs"
                              />
                            </Field>
                          )}
                        </FieldGroup>
                      </section>

                      <Separator />

                      {/* Env Vars */}
                      <section className="space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <h3 className="text-sm font-medium">
                              {t("customProviders.sectionEnv")}
                            </h3>
                            <p className="text-xs text-muted-foreground">
                              {t("customProviders.envDesc")}
                            </p>
                          </div>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            disabled={isSaving}
                            onClick={() => {
                              setEnvAutoSync(false)
                              updateBuilderState((prev) => ({
                                ...prev,
                                envVars: [...prev.envVars, ""],
                              }))
                            }}
                          >
                            <Plus data-icon="inline-start" />
                            {t("customProviders.addEnvVar")}
                          </Button>
                        </div>

                        <div className="flex flex-col gap-2">
                          {builder.envVars.map((envVar, idx) => (
                            <div
                              key={idx}
                              className="flex items-center gap-2"
                            >
                              <Input
                                value={envVar}
                                disabled={isSaving}
                                placeholder={t("customProviders.envPlaceholder")}
                                onChange={(e) => {
                                  setEnvAutoSync(false)
                                  const nextVal = e.target.value.toUpperCase()
                                  updateBuilderState((prev) => {
                                    const next = [...prev.envVars]
                                    next[idx] = nextVal
                                    return { ...prev, envVars: next }
                                  })
                                }}
                                className="font-mono text-xs"
                              />
                              <span className="shrink-0 font-mono text-xs text-muted-foreground">
                                = {"{{virtual_key}}"}
                              </span>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-sm"
                                aria-label={t("common.delete")}
                                disabled={isSaving}
                                onClick={() => {
                                  setEnvAutoSync(false)
                                  updateBuilderState((prev) => ({
                                    ...prev,
                                    envVars: prev.envVars.filter(
                                      (_, i) => i !== idx
                                    ),
                                  }))
                                }}
                              >
                                <Trash2 />
                              </Button>
                            </div>
                          ))}
                        </div>
                      </section>

                      <Separator />

                      {/* API Auth Injection */}
                      <section className="space-y-4">
                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="cp-enable-api">
                              {t("customProviders.sectionApiAuth")}
                            </FieldLabel>
                            <FieldDescription className="text-xs">
                              {t("customProviders.enableApiInject")}
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="cp-enable-api"
                            checked={builder.enableApiInject}
                            disabled={isSaving}
                            onCheckedChange={(checked) =>
                              updateBuilderState((prev) => ({
                                ...prev,
                                enableApiInject: Boolean(checked),
                              }))
                            }
                          />
                        </Field>

                        {builder.enableApiInject && (
                          <FieldGroup className="gap-4 rounded-lg border p-3.5">
                            <Field>
                              <FieldLabel htmlFor="cp-auth-mode">
                                {t("customProviders.authModeLabel")}
                              </FieldLabel>
                              <Select
                                value={builder.apiAuthMode}
                                onValueChange={(v) =>
                                  updateBuilderState((prev) => ({
                                    ...prev,
                                    apiAuthMode: v as ApiAuthMode,
                                  }))
                                }
                                disabled={isSaving}
                              >
                                <SelectTrigger
                                  id="cp-auth-mode"
                                  className="w-full sm:w-64"
                                >
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectGroup>
                                    <SelectItem value="bearer">
                                      {t("customProviders.authModeBearer")}
                                    </SelectItem>
                                    <SelectItem value="header">
                                      {t("customProviders.authModeHeader")}
                                    </SelectItem>
                                  </SelectGroup>
                                </SelectContent>
                              </Select>
                            </Field>

                            {builder.apiAuthMode === "bearer" ? (
                              <div className="grid gap-4 sm:grid-cols-2">
                                <Field>
                                  <FieldLabel htmlFor="cp-accept-schemes">
                                    {t("customProviders.acceptSchemesLabel")}
                                  </FieldLabel>
                                  <Input
                                    id="cp-accept-schemes"
                                    value={builder.acceptSchemes}
                                    disabled={isSaving}
                                    placeholder="Bearer, token"
                                    onChange={(e) =>
                                      updateBuilderState((prev) => ({
                                        ...prev,
                                        acceptSchemes: e.target.value,
                                      }))
                                    }
                                    className="font-mono text-xs"
                                  />
                                  <FieldDescription className="text-xs">
                                    {t("customProviders.acceptSchemesHint")}
                                  </FieldDescription>
                                </Field>

                                <Field>
                                  <FieldLabel htmlFor="cp-inject-scheme">
                                    {t("customProviders.injectSchemeLabel")}
                                  </FieldLabel>
                                  <Input
                                    id="cp-inject-scheme"
                                    value={builder.injectScheme}
                                    disabled={isSaving}
                                    placeholder="Bearer"
                                    onChange={(e) =>
                                      updateBuilderState((prev) => ({
                                        ...prev,
                                        injectScheme: e.target.value,
                                      }))
                                    }
                                    className="font-mono text-xs"
                                  />
                                </Field>
                              </div>
                            ) : (
                              <div className="grid gap-4 sm:grid-cols-2">
                                <Field>
                                  <FieldLabel htmlFor="cp-header-name">
                                    {t("customProviders.headerNameLabel")}
                                    <span className="text-destructive">*</span>
                                  </FieldLabel>
                                  <Input
                                    id="cp-header-name"
                                    value={builder.headerName}
                                    disabled={isSaving}
                                    placeholder={t(
                                      "customProviders.headerNamePlaceholder"
                                    )}
                                    onChange={(e) =>
                                      updateBuilderState((prev) => ({
                                        ...prev,
                                        headerName: e.target.value,
                                      }))
                                    }
                                    className="font-mono text-xs"
                                  />
                                </Field>

                                <Field>
                                  <FieldLabel htmlFor="cp-header-prefix">
                                    {t("customProviders.headerPrefixLabel")}
                                  </FieldLabel>
                                  <Input
                                    id="cp-header-prefix"
                                    value={builder.headerPrefix}
                                    disabled={isSaving}
                                    placeholder={t(
                                      "customProviders.headerPrefixPlaceholder"
                                    )}
                                    onChange={(e) =>
                                      updateBuilderState((prev) => ({
                                        ...prev,
                                        headerPrefix: e.target.value,
                                      }))
                                    }
                                    className="font-mono text-xs"
                                  />
                                </Field>
                              </div>
                            )}
                          </FieldGroup>
                        )}
                      </section>

                      <Separator />

                      {/* Git over HTTPS & SSH Rewrite */}
                      <section className="space-y-4">
                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="cp-enable-git">
                              {t("customProviders.sectionGit")}
                            </FieldLabel>
                            <FieldDescription className="text-xs">
                              {t("customProviders.enableGitDesc")}
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="cp-enable-git"
                            checked={builder.enableGit}
                            disabled={isSaving}
                            onCheckedChange={(checked) =>
                              updateBuilderState((prev) => ({
                                ...prev,
                                enableGit: Boolean(checked),
                                gitRewritePatterns:
                                  checked && !prev.gitRewritePatterns.trim()
                                    ? defaultGitRewritePatterns(hostExprPreview)
                                    : prev.gitRewritePatterns,
                              }))
                            }
                          />
                        </Field>

                        {builder.enableGit && (
                          <FieldGroup className="gap-4 rounded-lg border p-3.5">
                            <Field>
                              <FieldLabel htmlFor="cp-git-username">
                                {t("customProviders.gitUsernameLabel")}
                              </FieldLabel>
                              <div className="flex flex-wrap items-center gap-2">
                                <Input
                                  id="cp-git-username"
                                  value={builder.gitUsername}
                                  disabled={isSaving}
                                  placeholder="x-access-token"
                                  onChange={(e) =>
                                    updateBuilderState((prev) => ({
                                      ...prev,
                                      gitUsername: e.target.value,
                                    }))
                                  }
                                  className="w-full font-mono text-xs sm:w-56"
                                />
                                <div className="flex flex-wrap gap-1">
                                  {GIT_USERNAME_PRESETS.map((presetUser) => (
                                    <Button
                                      key={presetUser}
                                      type="button"
                                      size="xs"
                                      variant={
                                        builder.gitUsername === presetUser
                                          ? "secondary"
                                          : "outline"
                                      }
                                      className="font-mono"
                                      disabled={isSaving}
                                      onClick={() =>
                                        updateBuilderState((prev) => ({
                                          ...prev,
                                          gitUsername: presetUser,
                                        }))
                                      }
                                    >
                                      {presetUser}
                                    </Button>
                                  ))}
                                </div>
                              </div>
                            </Field>

                            <Field>
                              <FieldLabel htmlFor="cp-git-rewrite">
                                {t("customProviders.gitRewriteLabel")}
                              </FieldLabel>
                              <Textarea
                                id="cp-git-rewrite"
                                rows={2}
                                value={builder.gitRewritePatterns}
                                disabled={isSaving}
                                onChange={(e) => {
                                  setGitRewriteAutoSync(false)
                                  const nextVal = e.target.value
                                  updateBuilderState((prev) => ({
                                    ...prev,
                                    gitRewritePatterns: nextVal,
                                  }))
                                }}
                                className="font-mono text-xs"
                              />
                              <FieldDescription className="text-xs">
                                {t("customProviders.gitRewriteHint")}
                              </FieldDescription>
                            </Field>
                          </FieldGroup>
                        )}
                      </section>

                      <Separator />

                      {/* Passthrough Hosts */}
                      <section className="space-y-3">
                        <Field>
                          <FieldLabel htmlFor="cp-passthrough">
                            {t("customProviders.sectionPassthrough")}
                          </FieldLabel>
                          <Textarea
                            id="cp-passthrough"
                            rows={2}
                            value={builder.passthroughHosts}
                            disabled={isSaving}
                            placeholder={t(
                              "customProviders.passthroughPlaceholder"
                            )}
                            onChange={(e) =>
                              updateBuilderState((prev) => ({
                                ...prev,
                                passthroughHosts: e.target.value,
                              }))
                            }
                            className="font-mono text-xs"
                          />
                          <FieldDescription className="text-xs">
                            {t("customProviders.passthroughHint")}
                          </FieldDescription>
                        </Field>
                      </section>

                      <div className="rounded-lg border bg-muted/30 px-3.5 py-2.5 text-xs">
                        <div className="font-medium">
                          {t("customProviders.presetsSummaryTitle")}
                        </div>
                        <div className="mt-0.5 text-muted-foreground">
                          {t("customProviders.presetsSummaryDesc", {
                            gitHint: builder.enableGit
                              ? t("customProviders.presetsSummaryGit")
                              : "",
                          })}
                        </div>
                      </div>
                    </TabsContent>

                    <TabsContent value="toml" className="mt-0 space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs text-muted-foreground">
                            {t("customProviders.startersLabel")}
                          </span>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            disabled={isSaving}
                            onClick={() => handleApplyStarter("bearer")}
                          >
                            {t("customProviders.starterBearer")}
                          </Button>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            disabled={isSaving}
                            onClick={() => handleApplyStarter("git-api")}
                          >
                            {t("customProviders.starterGitApi")}
                          </Button>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            disabled={isSaving}
                            onClick={() => handleApplyStarter("header")}
                          >
                            {t("customProviders.starterHeader")}
                          </Button>
                        </div>

                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={validateMutation.isPending || isSaving}
                          onClick={() => void handleValidateToml()}
                        >
                          {validateMutation.isPending ? (
                            <Spinner data-icon="inline-start" />
                          ) : (
                            <Code2 data-icon="inline-start" />
                          )}
                          {validateMutation.isPending
                            ? t("customProviders.validatingBtn")
                            : t("customProviders.validateBtn")}
                        </Button>
                      </div>

                      <Textarea
                        value={tomlText}
                        onChange={(e) => {
                          clearValidationAndError()
                          setHasManualTomlEdits(true)
                          setTomlText(e.target.value)
                        }}
                        spellCheck={false}
                        disabled={isSaving}
                        rows={16}
                        className="min-h-80 font-mono text-xs leading-relaxed"
                      />

                      {validationError && (
                        <Alert variant="destructive">
                          <CircleAlert />
                          <AlertDescription>{validationError}</AlertDescription>
                        </Alert>
                      )}

                      {validationPreview && (
                        <ValidationPreviewCard entry={validationPreview} />
                      )}
                    </TabsContent>
                  </div>
                </ScrollArea>
              </Tabs>

              {formError && (
                <FieldError className="shrink-0">{formError}</FieldError>
              )}

              <DialogFooter className="shrink-0">
                <Button
                  type="button"
                  variant="outline"
                  disabled={isSaving}
                  onClick={() => {
                    if (initialMode === "create" && onProviderCreated) {
                      onOpenChange(false)
                    } else {
                      setView("list")
                      setEditingId(null)
                      setFormError("")
                    }
                  }}
                >
                  {t("common.cancel")}
                </Button>
                <Button type="submit" disabled={isSaving}>
                  {isSaving ? (
                    <Spinner data-icon="inline-start" />
                  ) : (
                    <Save data-icon="inline-start" />
                  )}
                  {isSaving ? t("common.saving") : t("common.save")}
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(nextOpen) => !nextOpen && setDeleteTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("customProviders.deleteTitle", {
                name: deleteTarget?.name || deleteTarget?.id || "",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("customProviders.deleteDesc", {
                id: deleteTarget?.id || "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteMutation.isPending}>
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleteMutation.isPending}
              onClick={(e) => {
                e.preventDefault()
                void handleConfirmDelete()
              }}
            >
              {deleteMutation.isPending && <Spinner data-icon="inline-start" />}
              {deleteMutation.isPending
                ? t("common.deleting")
                : t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

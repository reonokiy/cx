import { zodResolver } from "@hookform/resolvers/zod"
import {
  Check,
  CircleAlert,
  Copy,
  KeySquare,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  X,
} from "lucide-react"
import { useMemo, useState } from "react"
import { useForm } from "react-hook-form"
import { toast } from "sonner"
import { z } from "zod"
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
  useCreateScopedTokenMutation,
  useRevokeScopedTokenMutation,
  useScopedTokensQuery,
} from "@/hooks/use-console-queries"
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard"
import {
  getErrorMessage,
  type CreateScopedTokenResponse,
  type ScopedTokenSummary,
} from "@/lib/api"
import { formatDateTime, formatRelativeTime } from "@/lib/format"
import { useI18n, type MessageKey } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import { cn } from "@/lib/utils"

const PAT_TTLS: { labelKey: MessageKey; value: string }[] = [
  { labelKey: "tokens.ttl1d", value: "86400" },
  { labelKey: "tokens.ttl7d", value: "604800" },
  { labelKey: "tokens.ttl30d", value: "2592000" },
  { labelKey: "tokens.ttl90d", value: "7776000" },
  { labelKey: "tokens.ttl365d", value: "31536000" },
]

interface ScopedTokenFormValues {
  name: string
  ttlSecs: string
}

export function ScopedTokensTab() {
  const { profiles, activeProfile } = useActiveProfile()
  const { locale, t } = useI18n()
  const { copiedKey, copy } = useCopyToClipboard()
  const tokensQuery = useScopedTokensQuery()
  const createToken = useCreateScopedTokenMutation()
  const revokeToken = useRevokeScopedTokenMutation()
  const [createOpen, setCreateOpen] = useState(false)
  const [issued, setIssued] = useState<{
    res: CreateScopedTokenResponse
    profile: string
  } | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<ScopedTokenSummary | null>(
    null
  )
  const [submitError, setSubmitError] = useState("")
  const [query, setQuery] = useState("")

  const issuableProfiles = useMemo(
    () => profiles.filter((p) => p.can_issue_keys),
    [profiles]
  )
  const canIssueKeys = issuableProfiles.length > 0
  const defaultTargetProfile = useMemo(() => {
    if (issuableProfiles.some((p) => p.name === activeProfile)) {
      return activeProfile
    }
    return issuableProfiles[0]?.name ?? ""
  }, [issuableProfiles, activeProfile])
  const [targetProfile, setTargetProfile] = useState(defaultTargetProfile)

  const scopedTokenSchema = useMemo(
    () =>
      z.object({
        name: z
          .string()
          .trim()
          .min(2, t("tokens.errNameMin"))
          .max(64, t("tokens.errNameMax")),
        ttlSecs: z.string(),
      }),
    [t]
  )

  const form = useForm<ScopedTokenFormValues>({
    resolver: zodResolver(scopedTokenSchema),
    defaultValues: {
      name: "",
      ttlSecs: "2592000",
    },
  })

  async function onSubmit(values: ScopedTokenFormValues) {
    const selectedProfile = targetProfile || defaultTargetProfile
    if (!selectedProfile) return
    setSubmitError("")
    try {
      const res = await createToken.mutateAsync({
        name: values.name,
        profiles: [selectedProfile],
        ttl_secs: Number(values.ttlSecs),
      })
      setIssued({ res, profile: selectedProfile })
      form.reset({ name: "", ttlSecs: values.ttlSecs })
      toast.success(t("tokens.toastIssued", { profile: selectedProfile }))
    } catch (err) {
      const msg = getErrorMessage(err)
      setSubmitError(msg)
      toast.error(msg)
    }
  }

  async function handleConfirmRevoke() {
    if (!revokeTarget) return
    const target = revokeTarget
    try {
      await revokeToken.mutateAsync(target.id)
      toast.success(t("tokens.toastRevoked", { name: target.name }))
      setRevokeTarget(null)
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const serverOrigin =
    typeof window !== "undefined"
      ? window.location.origin
      : "http://127.0.0.1:8080"
  const cliCommand = issued
    ? `cx login --server "${serverOrigin}" --token "${issued.res.token}" --default-profile "${issued.profile}"`
    : ""

  const tokens = tokensQuery.data ?? []
  const filteredTokens = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return tokens
    return tokens.filter(
      (tok) =>
        tok.name.toLowerCase().includes(q) ||
        tok.id.toLowerCase().includes(q) ||
        (tok.allowed_profiles ?? []).some((p) => p.toLowerCase().includes(q))
    )
  }, [tokens, query])
  const nowSec = Math.floor(Date.now() / 1000)
  const nameError = form.formState.errors.name

  function openCreateDialog() {
    setSubmitError("")
    setIssued(null)
    setTargetProfile(defaultTargetProfile)
    setCreateOpen(true)
  }

  return (
    <div className="flex flex-col gap-4">
      {tokensQuery.isError && (
        <Alert variant="destructive" role="alert">
          <CircleAlert />
          <AlertDescription>
            {getErrorMessage(tokensQuery.error)}
          </AlertDescription>
        </Alert>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <InputGroup className="w-full sm:max-w-xs">
          <InputGroupAddon>
            <Search aria-hidden="true" />
          </InputGroupAddon>
          <InputGroupInput
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("tokens.searchPlaceholder")}
            aria-label={t("tokens.searchPlaceholder")}
            className="text-xs"
          />
          {query && (
            <InputGroupAddon align="inline-end">
              <InputGroupButton
                type="button"
                size="icon-xs"
                aria-label={t("common.clearSearch")}
                onClick={() => setQuery("")}
              >
                <X />
              </InputGroupButton>
            </InputGroupAddon>
          )}
        </InputGroup>

        <div className="flex items-center gap-2">
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="icon-sm"
                aria-label={t("common.refresh")}
                onClick={() => void tokensQuery.refetch()}
                disabled={tokensQuery.isFetching}
              >
                <RefreshCw
                  className={cn(tokensQuery.isFetching && "animate-spin")}
                />
              </Button>
            </TooltipTrigger>
            <TooltipContent>{t("common.refresh")}</TooltipContent>
          </Tooltip>
          {canIssueKeys && (
            <Button type="button" size="sm" onClick={openCreateDialog}>
              <Plus data-icon="inline-start" />
              {t("tokens.newButton")}
            </Button>
          )}
        </div>
      </div>

      {tokensQuery.isLoading ? (
        <div className="overflow-hidden rounded-lg border" role="status">
          <span className="sr-only">{t("common.loading")}</span>
          <Table>
            <TableHeader className="bg-muted/40">
              <TableRow className="hover:bg-transparent">
                <TableHead>{t("tokens.colName")}</TableHead>
                <TableHead>{t("tokens.colScope")}</TableHead>
                <TableHead>{t("tokens.colStatus")}</TableHead>
                <TableHead className="text-right">
                  {t("tokens.colCreated")}
                </TableHead>
                <TableHead className="text-right">
                  {t("tokens.colExpires")}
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
                    <Skeleton className="h-5 w-16" />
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
      ) : tokensQuery.isError && tokens.length === 0 ? null : tokens.length ===
        0 ? (
        <Empty className="border py-14">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <KeySquare />
            </EmptyMedia>
            <EmptyDescription>{t("tokens.listEmpty")}</EmptyDescription>
          </EmptyHeader>
          {canIssueKeys && (
            <EmptyContent>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={openCreateDialog}
              >
                <Plus data-icon="inline-start" />
                {t("tokens.newButton")}
              </Button>
            </EmptyContent>
          )}
        </Empty>
      ) : filteredTokens.length === 0 ? (
        <Empty className="border py-12">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Search />
            </EmptyMedia>
            <EmptyDescription>{t("cmd.empty")}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setQuery("")}
            >
              {t("common.clearSearch")}
            </Button>
          </EmptyContent>
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader className="bg-muted/40">
              <TableRow className="hover:bg-transparent">
                <TableHead>{t("tokens.colName")}</TableHead>
                <TableHead>{t("tokens.colScope")}</TableHead>
                <TableHead>{t("tokens.colStatus")}</TableHead>
                <TableHead className="text-right">
                  {t("tokens.colCreated")}
                </TableHead>
                <TableHead className="text-right">
                  {t("tokens.colExpires")}
                </TableHead>
                <TableHead className="w-12 text-right">
                  <span className="sr-only">{t("tokens.colActions")}</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredTokens.map((token) => {
                const isRevoked = token.revoked_at !== null
                const isExpired = !isRevoked && token.expires_at <= nowSec
                const shortId =
                  token.id.length > 12 ? `${token.id.slice(0, 12)}…` : token.id
                return (
                  <TableRow
                    key={token.id}
                    className={cn(isRevoked && "opacity-60")}
                  >
                    <TableCell>
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <span className="truncate font-medium">
                          {token.name}
                        </span>
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <code className="w-fit cursor-default font-mono text-xs text-muted-foreground">
                              {shortId}
                            </code>
                          </TooltipTrigger>
                          <TooltipContent className="font-mono">
                            {token.id}
                          </TooltipContent>
                        </Tooltip>
                      </div>
                    </TableCell>

                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {token.allowed_profiles === null ||
                        token.allowed_profiles.length === 0 ? (
                          <Badge variant="outline">
                            {t("tokens.scopeAll")}
                          </Badge>
                        ) : (
                          token.allowed_profiles.map((prof) => (
                            <Badge
                              key={prof}
                              variant="outline"
                              className="font-mono"
                            >
                              {prof}
                            </Badge>
                          ))
                        )}
                      </div>
                    </TableCell>

                    <TableCell>
                      {isRevoked ? (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <Badge variant="destructive">
                              {t("keys.statusRevoked")}
                            </Badge>
                          </TooltipTrigger>
                          <TooltipContent className="tabular-nums">
                            {t("tokens.revokedAt", {
                              time: formatDateTime(token.revoked_at!, locale),
                            })}
                          </TooltipContent>
                        </Tooltip>
                      ) : isExpired ? (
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
                            {formatRelativeTime(token.created_at, locale)}
                          </span>
                        </TooltipTrigger>
                        <TooltipContent className="tabular-nums">
                          {formatDateTime(token.created_at, locale)}
                        </TooltipContent>
                      </Tooltip>
                    </TableCell>

                    <TableCell className="text-right text-xs tabular-nums">
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <span
                            className={cn(
                              "cursor-default whitespace-nowrap",
                              isRevoked || isExpired
                                ? "text-muted-foreground"
                                : "text-foreground"
                            )}
                          >
                            {formatRelativeTime(token.expires_at, locale)}
                          </span>
                        </TooltipTrigger>
                        <TooltipContent className="tabular-nums">
                          {formatDateTime(token.expires_at, locale)}
                        </TooltipContent>
                      </Tooltip>
                    </TableCell>

                    <TableCell className="text-right">
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={t("tokens.colActions")}
                          >
                            <MoreHorizontal />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuGroup>
                            <DropdownMenuItem
                              onSelect={() =>
                                void copy(token.id, {
                                  key: `id-${token.id}`,
                                  toast: true,
                                })
                              }
                            >
                              <Copy />
                              {t("common.copyId")}
                            </DropdownMenuItem>
                          </DropdownMenuGroup>
                          {!isRevoked && (
                            <>
                              <DropdownMenuSeparator />
                              <DropdownMenuGroup>
                                <DropdownMenuItem
                                  variant="destructive"
                                  onSelect={() => setRevokeTarget(token)}
                                >
                                  <Trash2 />
                                  {t("tokens.revoke")}
                                </DropdownMenuItem>
                              </DropdownMenuGroup>
                            </>
                          )}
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
          if (!open) setSubmitError("")
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {issued ? (
            <>
              <DialogHeader>
                <DialogTitle>{t("tokens.dialogTitle")}</DialogTitle>
                <DialogDescription>{t("tokens.dialogDesc")}</DialogDescription>
              </DialogHeader>

              <FieldGroup className="gap-4">
                <Field>
                  <FieldLabel htmlFor="issued-pat-value">
                    {t("tokens.tokenLabel")}
                  </FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="issued-pat-value"
                      readOnly
                      value={issued.res.token}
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
                              void copy(issued.res.token, {
                                key: "pat-token",
                                toast: true,
                              })
                            }
                          >
                            {copiedKey === "pat-token" ? <Check /> : <Copy />}
                          </InputGroupButton>
                        </TooltipTrigger>
                        <TooltipContent>
                          {copiedKey === "pat-token"
                            ? t("common.copied")
                            : t("common.copy")}
                        </TooltipContent>
                      </Tooltip>
                    </InputGroupAddon>
                  </InputGroup>
                </Field>

                <Field>
                  <FieldLabel htmlFor="issued-pat-cli">
                    {t("tokens.cliCommandLabel")}
                  </FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="issued-pat-cli"
                      readOnly
                      value={cliCommand}
                      onFocus={(e) => e.target.select()}
                      className="font-mono text-xs"
                    />
                    <InputGroupAddon align="inline-end">
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <InputGroupButton
                            type="button"
                            size="icon-xs"
                            aria-label={t("tokens.copyCommand")}
                            onClick={() =>
                              void copy(cliCommand, {
                                key: "pat-cli",
                                toast: true,
                              })
                            }
                          >
                            {copiedKey === "pat-cli" ? <Check /> : <Copy />}
                          </InputGroupButton>
                        </TooltipTrigger>
                        <TooltipContent>
                          {copiedKey === "pat-cli"
                            ? t("common.copied")
                            : t("tokens.copyCommand")}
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
                <DialogTitle>{t("tokens.newButton")}</DialogTitle>
                <DialogDescription className="sr-only">
                  {t("tokens.desc")}
                </DialogDescription>
              </DialogHeader>

              <form
                onSubmit={form.handleSubmit(onSubmit)}
                className="flex flex-col gap-5"
              >
                <FieldGroup className="gap-4">
                  <Field>
                    <FieldLabel htmlFor="pat-profile">
                      {t("tokens.selectProfile")}
                    </FieldLabel>
                    <Select
                      value={targetProfile || defaultTargetProfile}
                      onValueChange={setTargetProfile}
                      disabled={createToken.isPending}
                    >
                      <SelectTrigger id="pat-profile" className="w-full font-mono text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {issuableProfiles.map((prof) => (
                            <SelectItem
                              key={prof.name}
                              value={prof.name}
                              className="font-mono text-xs"
                            >
                              {prof.name}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>

                  <Field data-invalid={Boolean(nameError) || undefined}>
                    <FieldLabel htmlFor="pat-name">
                      {t("tokens.name")}
                    </FieldLabel>
                    <Input
                      id="pat-name"
                      autoFocus
                      aria-invalid={Boolean(nameError) || undefined}
                      placeholder={t("tokens.namePlaceholder")}
                      disabled={createToken.isPending}
                      {...form.register("name")}
                    />
                    {nameError && <FieldError errors={[nameError]} />}
                  </Field>

                  <Field>
                    <FieldTitle id="pat-ttl-label">
                      {t("tokens.ttl")}
                    </FieldTitle>
                    <ToggleGroup
                      type="single"
                      variant="outline"
                      size="sm"
                      spacing={0}
                      aria-labelledby="pat-ttl-label"
                      value={form.watch("ttlSecs")}
                      onValueChange={(v) => {
                        if (v) form.setValue("ttlSecs", v)
                      }}
                      disabled={createToken.isPending}
                      className="w-full sm:w-fit"
                    >
                      {PAT_TTLS.map((item) => (
                        <ToggleGroupItem
                          key={item.value}
                          value={item.value}
                          className="flex-1 sm:flex-none sm:px-3"
                        >
                          {t(item.labelKey)}
                        </ToggleGroupItem>
                      ))}
                    </ToggleGroup>
                  </Field>

                  {submitError && (
                    <Alert variant="destructive" role="alert">
                      <CircleAlert />
                      <AlertDescription>{submitError}</AlertDescription>
                    </Alert>
                  )}
                </FieldGroup>

                <DialogFooter>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setCreateOpen(false)}
                    disabled={createToken.isPending}
                  >
                    {t("common.cancel")}
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={createToken.isPending}
                  >
                    {createToken.isPending ? (
                      <Spinner data-icon="inline-start" />
                    ) : (
                      <KeySquare data-icon="inline-start" />
                    )}
                    {createToken.isPending
                      ? t("tokens.issuing")
                      : t("tokens.issue")}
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
          if (!open && !revokeToken.isPending) setRevokeTarget(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("tokens.revokeConfirmTitle", {
                name: revokeTarget?.name ?? "",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("tokens.revokeConfirmDesc")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revokeToken.isPending}>
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={revokeToken.isPending}
              onClick={(e) => {
                e.preventDefault()
                void handleConfirmRevoke()
              }}
            >
              {revokeToken.isPending && <Spinner data-icon="inline-start" />}
              {revokeToken.isPending
                ? t("tokens.revoking")
                : t("tokens.confirmRevoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

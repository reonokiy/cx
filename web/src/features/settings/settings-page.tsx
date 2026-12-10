import {
  CircleAlert,
  CircleDot,
  Lock,
  Route,
  Save,
  SlidersHorizontal,
  Trash2,
  Users,
} from "lucide-react"
import { useEffect, useState, type FormEvent } from "react"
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
import { Button } from "@/components/ui/button"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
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
import { Textarea } from "@/components/ui/textarea"
import {
  useDeleteProfileMutation,
  useProfileDetailQuery,
  useUpdateProfileMutation,
} from "@/hooks/use-console-queries"
import { getErrorMessage, type DefaultRouteAction } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { useI18n } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import {
  useUnsavedChanges,
  useUnsavedChangesGuard,
} from "@/lib/unsaved-changes"
import { cn } from "@/lib/utils"

type SettingsSection = "general" | "access" | "routing"

function normalizeSection(raw?: string): SettingsSection {
  if (raw === "access" || raw === "routing") return raw
  return "general"
}

function splitTokens(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function splitLines(raw: string): string[] {
  return raw
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean)
}

function ProfileSettingsWorkspace({
  section,
  onSelectSection,
  onDeleted,
}: {
  section: SettingsSection
  onSelectSection: (section: SettingsSection) => void
  onDeleted: () => void
}) {
  const { activeProfile } = useActiveProfile()
  const { clearAllDirty } = useUnsavedChanges()
  const { t } = useI18n()
  const detailQuery = useProfileDetailQuery(activeProfile)
  const updateProfile = useUpdateProfileMutation(activeProfile)
  const deleteProfile = useDeleteProfileMutation()

  const detail = detailQuery.data

  const [description, setDescription] = useState("")
  const [groupsRaw, setGroupsRaw] = useState("")
  const [usersRaw, setUsersRaw] = useState("")
  const [denyHostsRaw, setDenyHostsRaw] = useState("")
  const [fallback, setFallback] =
    useState<DefaultRouteAction>("client_passthrough")
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [error, setError] = useState("")

  useEffect(() => {
    if (!detail) return
    setDescription(detail.description)
    setGroupsRaw(detail.allowed_groups.join(", "))
    setUsersRaw(detail.allowed_users.join(", "))
    setDenyHostsRaw(detail.deny_hosts.join("\n"))
    setFallback(detail.fallback)
    setError("")
  }, [detail])

  const generalDirty = Boolean(
    detail && description.trim() !== detail.description
  )
  const accessDirty = Boolean(
    detail &&
      (JSON.stringify(splitTokens(groupsRaw)) !==
        JSON.stringify(detail.allowed_groups) ||
        JSON.stringify(splitTokens(usersRaw)) !==
          JSON.stringify(detail.allowed_users))
  )
  const routingDirty = Boolean(
    detail &&
      (JSON.stringify(splitLines(denyHostsRaw)) !==
        JSON.stringify(detail.deny_hosts) ||
        fallback !== detail.fallback)
  )
  const isDirty = generalDirty || accessDirty || routingDirty

  function handleDiscard() {
    if (!detail) return
    setDescription(detail.description)
    setGroupsRaw(detail.allowed_groups.join(", "))
    setUsersRaw(detail.allowed_users.join(", "))
    setDenyHostsRaw(detail.deny_hosts.join("\n"))
    setFallback(detail.fallback)
    setError("")
  }

  useUnsavedChangesGuard("settings-profile", isDirty, handleDiscard)

  useEffect(() => {
    if (!isDirty) return
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault()
        if (!updateProfile.isPending && detail) {
          void updateProfile
            .mutateAsync({
              revision: detail.revision,
              description: description.trim(),
              allowed_groups: splitTokens(groupsRaw),
              allowed_users: splitTokens(usersRaw),
              deny_hosts: splitLines(denyHostsRaw),
              fallback,
              platforms: detail.platforms.map((p) => p.spec),
            })
            .then(() => {
              toast.success(t("settings.toastSaved", { name: detail.name }))
            })
            .catch((err) => {
              const msg = getErrorMessage(err)
              setError(msg)
              toast.error(msg)
            })
        }
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => {
      window.removeEventListener("keydown", onKeyDown)
    }
  }, [
    isDirty,
    updateProfile,
    detail,
    description,
    groupsRaw,
    usersRaw,
    denyHostsRaw,
    fallback,
    t,
  ])

  async function handleSave(e: FormEvent) {
    e.preventDefault()
    if (!detail) return
    setError("")
    try {
      await updateProfile.mutateAsync({
        revision: detail.revision,
        description: description.trim(),
        allowed_groups: splitTokens(groupsRaw),
        allowed_users: splitTokens(usersRaw),
        deny_hosts: splitLines(denyHostsRaw),
        fallback,
        platforms: detail.platforms.map((p) => p.spec),
      })
      toast.success(t("settings.toastSaved", { name: detail.name }))
    } catch (err) {
      const msg = getErrorMessage(err)
      setError(msg)
      toast.error(msg)
    }
  }

  async function handleDelete() {
    if (!detail) return
    try {
      await deleteProfile.mutateAsync(detail.name)
      toast.success(t("settings.toastDeleted", { name: detail.name }))
      setConfirmDelete(false)
      clearAllDirty()
      onDeleted()
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const navItems: Array<{
    id: SettingsSection
    label: string
    icon: typeof SlidersHorizontal
    dirty: boolean
  }> = [
    {
      id: "general",
      label: t("settings.tabProfile"),
      icon: SlidersHorizontal,
      dirty: generalDirty,
    },
    {
      id: "access",
      label: t("settings.accessControl"),
      icon: Users,
      dirty: accessDirty,
    },
    {
      id: "routing",
      label: t("settings.routing"),
      icon: Route,
      dirty: routingDirty,
    },
  ]

  const sectionHeader =
    section === "access"
      ? {
          title: t("settings.accessControl"),
          desc: t("settings.accessDesc"),
        }
      : section === "routing"
        ? {
            title: t("settings.routing"),
            desc: t("settings.routingDesc"),
          }
        : {
            title: t("settings.tabProfile"),
            desc: t("settings.generalDesc"),
          }

  return (
    <div className="flex flex-col gap-6 md:flex-row md:items-start md:gap-12">
      <nav
        aria-label={t("nav.settings")}
        className="flex shrink-0 gap-1 overflow-x-auto md:w-44 md:flex-col"
      >
        {navItems.map((item) => {
          const Icon = item.icon
          const active = section === item.id
          return (
            <Button
              key={item.id}
              type="button"
              variant={active ? "secondary" : "ghost"}
              size="sm"
              aria-current={active ? "page" : undefined}
              onClick={() => onSelectSection(item.id)}
              className={cn(
                "justify-start",
                !active && "text-muted-foreground"
              )}
            >
              <Icon data-icon="inline-start" />
              <span className="truncate">{item.label}</span>
              {item.dirty && (
                <CircleDot
                  className="ml-auto size-3 shrink-0 text-muted-foreground"
                  aria-label={t("unsaved.banner")}
                />
              )}
            </Button>
          )
        })}
      </nav>

      <div className="min-w-0 flex-1">
        {detailQuery.isLoading || !detail ? (
          <Skeleton className="h-72 max-w-2xl rounded-xl" />
        ) : (
          <div className="flex max-w-2xl flex-col gap-6">
            <div className="space-y-0.5">
              <h2 className="text-lg font-medium tracking-tight">
                {sectionHeader.title}
              </h2>
              <p className="text-xs text-muted-foreground">
                {sectionHeader.desc}
              </p>
            </div>

            <Separator />

            <form onSubmit={handleSave} className="flex flex-col gap-6">
              {section === "general" && (
                <Field>
                  <FieldLabel htmlFor="settings-desc">
                    {t("settings.desc")}
                  </FieldLabel>
                  <Input
                    id="settings-desc"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder={t("settings.descPlaceholder")}
                  />
                </Field>
              )}

              {section === "access" && (
                <FieldGroup className="gap-5">
                  <Field>
                    <FieldLabel htmlFor="settings-groups">
                      {t("settings.groups")}
                    </FieldLabel>
                    <Input
                      id="settings-groups"
                      value={groupsRaw}
                      onChange={(e) => setGroupsRaw(e.target.value)}
                      placeholder="eng, cx-admins"
                      className="font-mono text-xs"
                    />
                    <FieldDescription className="text-xs">
                      {t("settings.groupsDesc")}
                    </FieldDescription>
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="settings-users">
                      {t("settings.users")}
                    </FieldLabel>
                    <Input
                      id="settings-users"
                      value={usersRaw}
                      onChange={(e) => setUsersRaw(e.target.value)}
                      placeholder="alice@example.com"
                      className="font-mono text-xs"
                    />
                    <FieldDescription className="text-xs">
                      {t("settings.usersDesc")}
                    </FieldDescription>
                  </Field>
                </FieldGroup>
              )}

              {section === "routing" && (
                <FieldGroup className="gap-5">
                  <Field>
                    <FieldLabel htmlFor="settings-fallback">
                      {t("settings.fallback")}
                    </FieldLabel>
                    <Select
                      value={fallback}
                      onValueChange={(v) =>
                        setFallback(v as DefaultRouteAction)
                      }
                    >
                      <SelectTrigger id="settings-fallback" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="client_passthrough">
                            {t("settings.fallbackPassthrough")}
                          </SelectItem>
                          <SelectItem value="deny">
                            {t("settings.fallbackDeny")}
                          </SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <FieldDescription className="text-xs">
                      {t("settings.fallbackDesc")}
                    </FieldDescription>
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="settings-deny-hosts">
                      {t("settings.denyHosts")}
                    </FieldLabel>
                    <Textarea
                      id="settings-deny-hosts"
                      rows={4}
                      value={denyHostsRaw}
                      onChange={(e) => setDenyHostsRaw(e.target.value)}
                      placeholder="blocked.example.com"
                      className="font-mono text-xs"
                    />
                    <FieldDescription className="text-xs">
                      {t("settings.denyHostsDesc")}
                    </FieldDescription>
                  </Field>
                </FieldGroup>
              )}

              {error && (
                <Alert variant="destructive" role="alert">
                  <CircleAlert />
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}

              {isDirty && (
                <div className="flex items-center justify-end gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={updateProfile.isPending}
                    onClick={handleDiscard}
                  >
                    {t("common.reset")}
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={updateProfile.isPending}
                  >
                    {updateProfile.isPending ? (
                      <Spinner data-icon="inline-start" />
                    ) : (
                      <Save data-icon="inline-start" />
                    )}
                    {updateProfile.isPending
                      ? t("common.saving")
                      : t("settings.saveSettings")}
                  </Button>
                </div>
              )}
            </form>

            {section === "general" && (
              <>
                <Separator />

                <div className="flex items-center justify-between gap-4">
                  <div className="space-y-0.5">
                    <p className="text-sm font-medium">
                      {t("settings.deleteTitle")}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t("settings.deleteDescBefore")}{" "}
                      <code className="font-mono text-foreground/80">
                        {detail.name}
                      </code>{" "}
                      {t("settings.deleteDescAfter")}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    onClick={() => setConfirmDelete(true)}
                    disabled={deleteProfile.isPending}
                  >
                    <Trash2 data-icon="inline-start" />
                    {t("common.delete")}
                  </Button>
                </div>

                <AlertDialog
                  open={confirmDelete}
                  onOpenChange={setConfirmDelete}
                >
                  <AlertDialogContent>
                    <AlertDialogHeader>
                      <AlertDialogTitle>
                        {t("settings.deleteConfirmTitle", {
                          name: detail.name,
                        })}
                      </AlertDialogTitle>
                      <AlertDialogDescription>
                        {t("settings.deleteConfirmDesc")}
                      </AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogCancel disabled={deleteProfile.isPending}>
                        {t("common.cancel")}
                      </AlertDialogCancel>
                      <AlertDialogAction
                        variant="destructive"
                        onClick={(e) => {
                          e.preventDefault()
                          void handleDelete()
                        }}
                        disabled={deleteProfile.isPending}
                      >
                        {deleteProfile.isPending && (
                          <Spinner data-icon="inline-start" />
                        )}
                        {deleteProfile.isPending
                          ? t("common.deleting")
                          : t("settings.confirmDelete")}
                      </AlertDialogAction>
                    </AlertDialogFooter>
                  </AlertDialogContent>
                </AlertDialog>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

export function SettingsPage({
  initialTab,
  onTabChange,
  onProfileDeleted,
}: {
  initialTab?: string
  onTabChange?: (tab: string) => void
  onProfileDeleted: () => void
}) {
  const { session } = useAuth()
  const { activeProfile } = useActiveProfile()
  const { t } = useI18n()
  const isAdmin = Boolean(session?.context.admin)

  const [section, setSection] = useState<SettingsSection>(() =>
    normalizeSection(initialTab)
  )

  useEffect(() => {
    setSection(normalizeSection(initialTab))
  }, [initialTab])

  if (!activeProfile) {
    return (
      <Empty className="border py-14">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <SlidersHorizontal />
          </EmptyMedia>
          <EmptyTitle>{t("settings.emptyTitle")}</EmptyTitle>
          <EmptyDescription>{t("settings.emptyDesc")}</EmptyDescription>
        </EmptyHeader>
      </Empty>
    )
  }

  if (!isAdmin) {
    return (
      <Empty className="border py-14">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <Lock />
          </EmptyMedia>
          <EmptyTitle>{t("nav.settings")}</EmptyTitle>
          <EmptyDescription>{t("settings.adminOnly")}</EmptyDescription>
        </EmptyHeader>
      </Empty>
    )
  }

  function handleSelectSection(next: SettingsSection) {
    if (next === section) return
    setSection(next)
    onTabChange?.(next === "general" ? "" : next)
  }

  return (
    <ProfileSettingsWorkspace
      key={activeProfile}
      section={section}
      onSelectSection={handleSelectSection}
      onDeleted={onProfileDeleted}
    />
  )
}

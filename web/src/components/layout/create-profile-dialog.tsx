import { Plus } from "lucide-react"
import { useEffect, useState, type FormEvent } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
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
  Field,
  FieldError,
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
import { Spinner } from "@/components/ui/spinner"
import { useCreateProfileMutation } from "@/hooks/use-console-queries"
import { getErrorMessage, type DefaultRouteAction } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { useI18n } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"

const IDENTIFIER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/

export function CreateProfileDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated?: (name: string) => void
}) {
  const { session } = useAuth()
  const { setActiveProfile } = useActiveProfile()
  const createProfile = useCreateProfileMutation()
  const { t } = useI18n()

  const defaultGroups =
    session?.user?.groups && session.user.groups.length > 0
      ? session.user.groups.join(", ")
      : "eng, cx-admins"

  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [groupsRaw, setGroupsRaw] = useState(defaultGroups)
  const [fallback, setFallback] =
    useState<DefaultRouteAction>("client_passthrough")
  const [nameError, setNameError] = useState("")
  const [groupsError, setGroupsError] = useState("")
  const [submitError, setSubmitError] = useState("")

  useEffect(() => {
    if (open) {
      setName("")
      setDescription("")
      setGroupsRaw(defaultGroups)
      setFallback("client_passthrough")
      setNameError("")
      setGroupsError("")
      setSubmitError("")
    }
  }, [open, defaultGroups])

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    const cleanName = name.trim().toLowerCase()
    const groups = groupsRaw
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)

    const nextNameError = IDENTIFIER_RE.test(cleanName)
      ? ""
      : t("profile.create.errName")
    const nextGroupsError =
      groups.length > 0 ? "" : t("profile.create.errGroups")

    setNameError(nextNameError)
    setGroupsError(nextGroupsError)
    setSubmitError("")

    if (nextNameError || nextGroupsError) {
      return
    }

    try {
      const created = await createProfile.mutateAsync({
        name: cleanName,
        description: description.trim(),
        allowed_groups: groups,
        allowed_users: [],
        deny_hosts: [],
        fallback,
        platforms: [],
      })
      setActiveProfile(created.name)
      toast.success(t("profile.create.created", { name: created.name }))
      onOpenChange(false)
      onCreated?.(created.name)
    } catch (err) {
      setSubmitError(getErrorMessage(err))
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("profile.create.title")}</DialogTitle>
          <DialogDescription className="sr-only">
            {t("profile.create.description")}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="flex flex-col gap-5" noValidate>
          <FieldGroup className="gap-4">
            <Field data-invalid={Boolean(nameError) || undefined}>
              <FieldLabel htmlFor="create-profile-name">
                {t("profile.create.name")}
              </FieldLabel>
              <Input
                id="create-profile-name"
                placeholder={t("profile.create.namePlaceholder")}
                value={name}
                onChange={(e) => {
                  setName(e.target.value)
                  if (nameError) setNameError("")
                }}
                aria-invalid={Boolean(nameError) || undefined}
                className="font-mono"
                autoFocus
              />
              {nameError && <FieldError>{nameError}</FieldError>}
            </Field>

            <Field>
              <FieldLabel htmlFor="create-profile-desc">
                {t("profile.create.desc")}
              </FieldLabel>
              <Input
                id="create-profile-desc"
                placeholder={t("profile.create.descPlaceholder")}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </Field>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field data-invalid={Boolean(groupsError) || undefined}>
                <FieldLabel htmlFor="create-profile-groups">
                  {t("profile.create.groups")}
                </FieldLabel>
                <Input
                  id="create-profile-groups"
                  placeholder="eng, cx-admins"
                  value={groupsRaw}
                  onChange={(e) => {
                    setGroupsRaw(e.target.value)
                    if (groupsError) setGroupsError("")
                  }}
                  aria-invalid={Boolean(groupsError) || undefined}
                  className="font-mono text-xs"
                />
                {groupsError && <FieldError>{groupsError}</FieldError>}
              </Field>

              <Field>
                <FieldLabel htmlFor="create-profile-fallback">
                  {t("profile.create.fallback")}
                </FieldLabel>
                <Select
                  value={fallback}
                  onValueChange={(v) => setFallback(v as DefaultRouteAction)}
                >
                  <SelectTrigger id="create-profile-fallback" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="client_passthrough">
                        {t("profile.create.fallbackPassthrough")}
                      </SelectItem>
                      <SelectItem value="deny">
                        {t("profile.create.fallbackDeny")}
                      </SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            {submitError && <FieldError>{submitError}</FieldError>}
          </FieldGroup>

          <DialogFooter>
            <DialogClose asChild>
              <Button
                type="button"
                variant="outline"
                disabled={createProfile.isPending}
              >
                {t("common.cancel")}
              </Button>
            </DialogClose>
            <Button type="submit" disabled={createProfile.isPending}>
              {createProfile.isPending ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <Plus data-icon="inline-start" />
              )}
              {createProfile.isPending
                ? t("profile.create.submitting")
                : t("profile.create.submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

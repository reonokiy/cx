import { ChevronRight, Layers, Plus, Search } from "lucide-react"
import { useMemo, useState } from "react"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
} from "@/components/ui/input-group"
import { useAuth } from "@/lib/auth"
import { formatRelativeTime } from "@/lib/format"
import { useI18n } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import { isCustomImageIcon, ProviderGlyph } from "@/lib/provider-glyphs"

interface ProfilesPageProps {
  onSelectProfile: (name: string) => void
}

export function ProfilesPage({ onSelectProfile }: ProfilesPageProps) {
  const { session } = useAuth()
  const { profiles, setCreateDialogOpen } = useActiveProfile()
  const { locale, t } = useI18n()
  const [query, setQuery] = useState("")

  const isAdmin = Boolean(session?.context.admin)

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return profiles
    return profiles.filter(
      (prof) =>
        prof.name.toLowerCase().includes(q) ||
        prof.description.toLowerCase().includes(q) ||
        prof.platforms.some(
          (p) =>
            p.id.toLowerCase().includes(q) ||
            p.provider_name.toLowerCase().includes(q)
        )
    )
  }, [profiles, query])

  if (profiles.length === 0) {
    return (
      <Empty className="border py-14">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <Layers />
          </EmptyMedia>
          <EmptyTitle>{t("overview.emptyTitle")}</EmptyTitle>
          <EmptyDescription>
            {isAdmin ? t("overview.emptyAdmin") : t("overview.emptyMember")}
          </EmptyDescription>
        </EmptyHeader>
        {isAdmin && (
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

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <InputGroup className="w-full sm:max-w-xs">
          <InputGroupAddon align="inline-start">
            <Search />
          </InputGroupAddon>
          <InputGroupInput
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("profiles.searchPlaceholder")}
            aria-label={t("profiles.searchPlaceholder")}
          />
        </InputGroup>

        {isAdmin && (
          <Button size="sm" onClick={() => setCreateDialogOpen(true)}>
            <Plus data-icon="inline-start" />
            {t("sidebar.newProfile")}
          </Button>
        )}
      </div>

      {filtered.length === 0 ? (
        <Empty className="border py-12">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Search />
            </EmptyMedia>
            <EmptyDescription>{t("profiles.noMatch")}</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((prof) => {
            const hasPendingSecret = prof.platforms.some(
              (plat) =>
                !plat.web_identity_role_arn &&
                plat.secrets.some((s) => !s.configured)
            )
            const visiblePlatforms = prof.platforms.slice(0, 3)
            const extraCount = Math.max(0, prof.platforms.length - 3)

            return (
              <button
                key={prof.name}
                type="button"
                onClick={() => onSelectProfile(prof.name)}
                className="group text-left outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 rounded-xl"
              >
                <Card className="h-full transition-colors group-hover:bg-muted/30">
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2 font-mono text-sm font-medium">
                      <Layers className="size-4 shrink-0 text-muted-foreground" />
                      <span className="truncate">{prof.name}</span>
                    </CardTitle>
                    <CardAction>
                      <ChevronRight className="size-4 text-muted-foreground transition-transform group-hover:translate-x-0.5" />
                    </CardAction>
                    {prof.description && (
                      <CardDescription className="line-clamp-1">
                        {prof.description}
                      </CardDescription>
                    )}
                  </CardHeader>

                  <CardContent className="flex flex-1 flex-wrap items-center gap-1.5">
                    {visiblePlatforms.length === 0 ? (
                      <span className="text-xs text-muted-foreground">
                        {t("overview.noPlatforms")}
                      </span>
                    ) : (
                      <>
                        {visiblePlatforms.map((plat) => (
                          <Badge
                            key={plat.id}
                            variant="outline"
                            className="gap-1.5 font-normal"
                          >
                            {isCustomImageIcon(plat.provider_icon) ? (
                              <Avatar size="sm" className="size-3.5">
                                <AvatarImage src={plat.provider_icon} alt="" />
                                <AvatarFallback>
                                  <ProviderGlyph
                                    providerId={plat.provider_id}
                                    className="size-2.5"
                                  />
                                </AvatarFallback>
                              </Avatar>
                            ) : (
                              <ProviderGlyph
                                icon={plat.provider_icon}
                                providerId={plat.provider_id}
                                className="size-3"
                              />
                            )}
                            <span className="max-w-28 truncate">
                              {plat.id === plat.provider_id
                                ? plat.provider_name
                                : plat.id}
                            </span>
                          </Badge>
                        ))}
                        {extraCount > 0 && (
                          <Badge variant="outline" className="font-mono">
                            +{extraCount}
                          </Badge>
                        )}
                      </>
                    )}
                  </CardContent>

                  <CardFooter className="justify-between py-2.5 text-xs text-muted-foreground">
                    <div className="flex items-center gap-2">
                      <span>
                        {prof.fallback === "deny"
                          ? t("overview.fallbackWhitelist")
                          : t("overview.fallbackPassthrough")}
                      </span>
                      {hasPendingSecret && (
                        <Badge variant="secondary">
                          {t("overview.secretPending")}
                        </Badge>
                      )}
                    </div>
                    <span className="tabular-nums">
                      {formatRelativeTime(prof.updated_at, locale)}
                    </span>
                  </CardFooter>
                </Card>
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}

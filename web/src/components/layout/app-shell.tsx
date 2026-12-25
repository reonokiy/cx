import {
  AlertCircle,
  ChevronsUpDown,
  CircleDot,
  KeySquare,
  Languages,
  Laptop,
  Layers,
  LayoutGrid,
  LogOut,
  Monitor,
  Moon,
  Plus,
  Search,
  Slash,
  Sun,
} from "lucide-react"
import { useCallback, useMemo, useState, type ReactNode } from "react"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Badge } from "@/components/ui/badge"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button } from "@/components/ui/button"
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuPortal,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { BrandLogo } from "@/components/brand-logo"
import {
  Item,
  ItemContent,
  ItemDescription,
  ItemFooter,
  ItemMedia,
  ItemTitle,
} from "@/components/ui/item"
import { Kbd, KbdGroup } from "@/components/ui/kbd"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { CommandMenu } from "@/components/layout/command-menu"
import { CreateProfileDialog } from "@/components/layout/create-profile-dialog"
import { useGatewayHealth } from "@/hooks/use-console-queries"
import { isAccountRoute, type AppRoute } from "@/hooks/use-hash-route"
import { useAuth } from "@/lib/auth"
import { getInitials } from "@/lib/format"
import { useI18n, type Locale } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import { useTheme, type ThemePreference } from "@/lib/theme"
import { useUnsavedChanges } from "@/lib/unsaved-changes"

interface AppShellProps {
  route: AppRoute
  params?: Record<string, string>
  onNavigate: (route: AppRoute, params?: Record<string, string>) => void
  children: ReactNode
}

export function AppShell({
  route,
  params,
  onNavigate,
  children,
}: AppShellProps) {
  const [commandOpen, setCommandOpen] = useState(false)
  const [switcherOpen, setSwitcherOpen] = useState(false)
  const { session, signOut } = useAuth()
  const { data: health } = useGatewayHealth()
  const {
    profiles,
    activeProfile,
    setActiveProfile,
    createDialogOpen,
    setCreateDialogOpen,
  } = useActiveProfile()
  const { isDirty, confirmIfDirty } = useUnsavedChanges()
  const { theme, resolvedTheme, setTheme } = useTheme()
  const { locale, setLocale, t } = useI18n()

  const isAccount = isAccountRoute(route)

  const handleGuardedNavigate = useCallback(
    (nextRoute: AppRoute, nextParams?: Record<string, string>) => {
      const entries = nextParams ? Object.entries(nextParams) : []
      const isSameDestination =
        nextRoute === route &&
        (entries.length === 0 ||
          entries.every(([k, v]) => (params?.[k] ?? "") === (v ?? "")))
      if (isSameDestination) {
        onNavigate(nextRoute, nextParams)
        return
      }
      confirmIfDirty(() => onNavigate(nextRoute, nextParams))
    },
    [route, params, onNavigate, confirmIfDirty]
  )

  const handleSelectProfile = useCallback(
    (name: string) => {
      setSwitcherOpen(false)
      if (!isAccount && name === activeProfile) return
      confirmIfDirty(() => {
        setActiveProfile(name)
        onNavigate(isAccount ? "overview" : route, { profile: name })
      })
    },
    [isAccount, activeProfile, confirmIfDirty, setActiveProfile, onNavigate, route]
  )

  const isApple = useMemo(() => {
    if (typeof navigator === "undefined") return false
    return /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)
  }, [])

  if (!session) return null
  const { context, user } = session
  const displayName = context.display_name || context.email
  const avatarUrl = context.avatar_url || user?.avatar_url || undefined
  const initials = getInitials(context.display_name, context.email)

  const profileSwitcherContent = (
    <PopoverContent align="start" className="w-64 overflow-hidden p-0">
      <Command>
        <CommandInput placeholder={t("switcher.searchPlaceholder")} />
        <CommandList>
          <CommandEmpty>{t("cmd.empty")}</CommandEmpty>
          {profiles.length > 0 && (
            <CommandGroup heading={t("cmd.groupProfiles")}>
              {profiles.map((prof) => (
                <CommandItem
                  key={prof.name}
                  value={prof.name}
                  keywords={[
                    prof.name,
                    prof.description,
                    ...prof.platforms.map((p) => p.id),
                    ...prof.platforms.map((p) => p.provider_name),
                  ]}
                  data-checked={
                    (!isAccount && prof.name === activeProfile) || undefined
                  }
                  onSelect={() => handleSelectProfile(prof.name)}
                >
                  <Layers className="text-muted-foreground" />
                  <span className="truncate font-mono text-xs">
                    {prof.name}
                  </span>
                </CommandItem>
              ))}
            </CommandGroup>
          )}
          <CommandSeparator />
          <CommandGroup>
            <CommandItem
              value="__all_profiles__"
              keywords={["all", "profiles", "全部", "列表"]}
              onSelect={() => {
                setSwitcherOpen(false)
                handleGuardedNavigate("profiles")
              }}
            >
              <LayoutGrid />
              <span>{t("switcher.allProfiles")}</span>
            </CommandItem>
            {context.admin && (
              <CommandItem
                value="__new_profile__"
                keywords={["new", "create", "profile", "新建", "创建"]}
                onSelect={() => {
                  setSwitcherOpen(false)
                  setCreateDialogOpen(true)
                }}
              >
                <Plus />
                <span>{t("sidebar.newProfile")}</span>
              </CommandItem>
            )}
          </CommandGroup>
        </CommandList>
      </Command>
    </PopoverContent>
  )

  return (
    <div className="flex min-h-svh flex-col bg-background">
      <header className="sticky top-0 z-20 border-b bg-background/95 backdrop-blur-sm">
        <div className="mx-auto flex h-14 w-full max-w-7xl items-center justify-between gap-2 px-4 sm:px-6">
          <Breadcrumb className="min-w-0">
            <BreadcrumbList className="flex-nowrap gap-1 sm:gap-1.5">
              <BreadcrumbItem>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label="CX Gateway"
                  onClick={() => handleGuardedNavigate("profiles")}
                >
                  <BrandLogo className="size-5.5" />
                </Button>
              </BreadcrumbItem>

              <BreadcrumbSeparator>
                <Slash className="size-3.5 text-muted-foreground/40" />
              </BreadcrumbSeparator>

              <BreadcrumbItem className="min-w-0">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => handleGuardedNavigate("profiles")}
                  className="max-w-44 px-2 font-medium text-foreground sm:max-w-56"
                >
                  <span className="truncate">{displayName}</span>
                </Button>
              </BreadcrumbItem>

              {!isAccount && (
                <>
                  <BreadcrumbSeparator>
                    <Slash className="size-3.5 text-muted-foreground/40" />
                  </BreadcrumbSeparator>

                  <BreadcrumbItem className="min-w-0">
                    <Popover open={switcherOpen} onOpenChange={setSwitcherOpen}>
                      <PopoverTrigger asChild>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          role="combobox"
                          aria-expanded={switcherOpen}
                          aria-label={t("sidebar.switchProfile")}
                          className="max-w-40 gap-1.5 px-2 font-medium text-foreground sm:max-w-56"
                        >
                          <Layers className="size-3.5 shrink-0 text-muted-foreground" />
                          <span className="truncate font-mono text-xs">
                            {activeProfile || t("sidebar.noProfiles")}
                          </span>
                          <ChevronsUpDown className="size-3.5 shrink-0 text-muted-foreground" />
                        </Button>
                      </PopoverTrigger>
                      {profileSwitcherContent}
                    </Popover>
                  </BreadcrumbItem>
                </>
              )}
            </BreadcrumbList>
          </Breadcrumb>

          <div className="flex shrink-0 items-center gap-2">
            {health && !health.ok && (
              <Badge variant="destructive" role="status">
                <AlertCircle />
                {t("app.controlPlaneError")}
              </Badge>
            )}

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setCommandOpen(true)}
              className="w-7 justify-center gap-2 px-0 sm:w-auto sm:px-2.5"
              aria-label={t("search.openPalette")}
            >
              <Search
                className="text-muted-foreground"
                data-icon="inline-start"
              />
              <KbdGroup className="hidden sm:inline-flex">
                <Kbd>{isApple ? "⌘" : "Ctrl"}</Kbd>
                <Kbd>K</Kbd>
              </KbdGroup>
            </Button>

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  className="rounded-full"
                  aria-label={t("sidebar.accountMenu")}
                >
                  <Avatar size="sm">
                    {avatarUrl && (
                      <AvatarImage
                        src={avatarUrl}
                        alt={displayName}
                        referrerPolicy="no-referrer"
                      />
                    )}
                    <AvatarFallback>{initials}</AvatarFallback>
                  </Avatar>
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent className="w-60 rounded-lg" align="end">
                <DropdownMenuGroup>
                  <DropdownMenuLabel className="p-1.5 font-normal text-popover-foreground">
                    <Item size="xs">
                      <ItemMedia>
                        <Avatar>
                          {avatarUrl && (
                            <AvatarImage
                              src={avatarUrl}
                              alt={displayName}
                              referrerPolicy="no-referrer"
                            />
                          )}
                          <AvatarFallback>{initials}</AvatarFallback>
                        </Avatar>
                      </ItemMedia>
                      <ItemContent className="min-w-0">
                        <ItemTitle className="w-full justify-between">
                          <span className="truncate">{displayName}</span>
                          <Badge variant="secondary">
                            {context.admin
                              ? t("sidebar.roleAdmin")
                              : t("sidebar.roleMember")}
                          </Badge>
                        </ItemTitle>
                        {context.email && context.email !== displayName && (
                          <ItemDescription className="truncate">
                            {context.email}
                          </ItemDescription>
                        )}
                      </ItemContent>
                      {user && user.groups.length > 0 && (
                        <ItemFooter>
                          <span className="truncate font-mono text-xs text-muted-foreground">
                            {user.groups.join(" · ")}
                          </span>
                        </ItemFooter>
                      )}
                    </Item>
                  </DropdownMenuLabel>
                </DropdownMenuGroup>

                <DropdownMenuSeparator />

                <DropdownMenuGroup>
                  <DropdownMenuItem
                    onSelect={() => handleGuardedNavigate("profiles")}
                  >
                    <Layers />
                    <span>{t("nav.profiles")}</span>
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onSelect={() => handleGuardedNavigate("devices")}
                  >
                    <Monitor />
                    <span>{t("nav.devices")}</span>
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onSelect={() => handleGuardedNavigate("tokens")}
                  >
                    <KeySquare />
                    <span>{t("nav.tokens")}</span>
                  </DropdownMenuItem>
                </DropdownMenuGroup>

                <DropdownMenuSeparator />

                <DropdownMenuGroup>
                  <DropdownMenuSub>
                    <DropdownMenuSubTrigger>
                      {resolvedTheme === "dark" ? <Moon /> : <Sun />}
                      <span>{t("sidebar.theme")}</span>
                    </DropdownMenuSubTrigger>
                    <DropdownMenuPortal>
                      <DropdownMenuSubContent className="w-36">
                        <DropdownMenuRadioGroup
                          value={theme}
                          onValueChange={(value) =>
                            setTheme(value as ThemePreference)
                          }
                        >
                          <DropdownMenuRadioItem value="light">
                            <Sun />
                            {t("theme.light")}
                          </DropdownMenuRadioItem>
                          <DropdownMenuRadioItem value="dark">
                            <Moon />
                            {t("theme.dark")}
                          </DropdownMenuRadioItem>
                          <DropdownMenuRadioItem value="system">
                            <Laptop />
                            {t("theme.system")}
                          </DropdownMenuRadioItem>
                        </DropdownMenuRadioGroup>
                      </DropdownMenuSubContent>
                    </DropdownMenuPortal>
                  </DropdownMenuSub>

                  <DropdownMenuSub>
                    <DropdownMenuSubTrigger>
                      <Languages />
                      <span>{t("sidebar.language")}</span>
                    </DropdownMenuSubTrigger>
                    <DropdownMenuPortal>
                      <DropdownMenuSubContent className="w-36">
                        <DropdownMenuRadioGroup
                          value={locale}
                          onValueChange={(value) => setLocale(value as Locale)}
                        >
                          <DropdownMenuRadioItem value="zh-CN">
                            {t("locale.zh")}
                          </DropdownMenuRadioItem>
                          <DropdownMenuRadioItem value="en">
                            {t("locale.en")}
                          </DropdownMenuRadioItem>
                        </DropdownMenuRadioGroup>
                      </DropdownMenuSubContent>
                    </DropdownMenuPortal>
                  </DropdownMenuSub>
                </DropdownMenuGroup>

                <DropdownMenuSeparator />

                <DropdownMenuGroup>
                  <DropdownMenuItem
                    variant="destructive"
                    onSelect={() => confirmIfDirty(() => void signOut())}
                  >
                    <LogOut />
                    <span>{t("sidebar.signOut")}</span>
                  </DropdownMenuItem>
                </DropdownMenuGroup>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>

        <div className="mx-auto flex w-full max-w-7xl items-center overflow-x-auto px-4 pb-1 sm:px-6">
          <Tabs
            value={route}
            onValueChange={(next) => handleGuardedNavigate(next as AppRoute)}
          >
            <TabsList variant="line" className="gap-1">
              {isAccount ? (
                <>
                  <TabsTrigger value="profiles" className="px-2.5">
                    {t("nav.profiles")}
                  </TabsTrigger>
                  <TabsTrigger value="devices" className="px-2.5">
                    {t("nav.devices")}
                  </TabsTrigger>
                  <TabsTrigger value="tokens" className="px-2.5">
                    {t("nav.tokens")}
                  </TabsTrigger>
                </>
              ) : (
                <>
                  <TabsTrigger value="overview" className="px-2.5">
                    {t("nav.overview")}
                  </TabsTrigger>
                  <TabsTrigger value="platforms" className="px-2.5">
                    {t("nav.platforms")}
                    {route === "platforms" && isDirty && (
                      <CircleDot
                        className="size-3 text-muted-foreground"
                        aria-label={t("unsaved.banner")}
                      />
                    )}
                  </TabsTrigger>
                  <TabsTrigger value="mcp" className="px-2.5">
                    {t("nav.mcp")}
                    {route === "mcp" && isDirty && (
                      <CircleDot
                        className="size-3 text-muted-foreground"
                        aria-label={t("unsaved.banner")}
                      />
                    )}
                  </TabsTrigger>
                  <TabsTrigger value="vkeys" className="px-2.5">
                    {t("nav.vkeys")}
                  </TabsTrigger>
                  <TabsTrigger value="audit" className="px-2.5">
                    {t("nav.audit")}
                  </TabsTrigger>
                  {session?.context.admin && (
                    <TabsTrigger value="settings" className="px-2.5">
                      {t("nav.settings")}
                      {route === "settings" && isDirty && (
                        <CircleDot
                          className="size-3 text-muted-foreground"
                          aria-label={t("unsaved.banner")}
                        />
                      )}
                    </TabsTrigger>
                  )}
                </>
              )}
            </TabsList>
          </Tabs>
        </div>
      </header>

      <main
        data-slot="page-content"
        className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 p-4 sm:p-6"
      >
        {children}
      </main>

      <CommandMenu
        open={commandOpen}
        onOpenChange={setCommandOpen}
        onNavigate={handleGuardedNavigate}
        onSelectProfile={handleSelectProfile}
      />

      <CreateProfileDialog
        open={createDialogOpen}
        onOpenChange={setCreateDialogOpen}
        onCreated={(name) => onNavigate("platforms", { profile: name })}
      />
    </div>
  )
}

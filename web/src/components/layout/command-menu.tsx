import {
  Activity,
  Blocks,
  KeyRound,
  KeySquare,
  Languages,
  Layers,
  LayoutDashboard,
  LayoutGrid,
  LogOut,
  Monitor,
  Moon,
  Plug,
  Plus,
  SlidersHorizontal,
  Sun,
} from "lucide-react"
import { useEffect } from "react"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Badge } from "@/components/ui/badge"
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
  CommandShortcut,
} from "@/components/ui/command"
import type { AppRoute } from "@/hooks/use-hash-route"
import { useAuth } from "@/lib/auth"
import { useI18n } from "@/lib/i18n"
import { useActiveProfile } from "@/lib/profile-context"
import { isCustomImageIcon, ProviderGlyph } from "@/lib/provider-glyphs"
import { useTheme } from "@/lib/theme"
import { useUnsavedChanges } from "@/lib/unsaved-changes"

interface CommandMenuProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onNavigate: (route: AppRoute, params?: Record<string, string>) => void
  onSelectProfile: (name: string) => void
}

export function CommandMenu({
  open,
  onOpenChange,
  onNavigate,
  onSelectProfile,
}: CommandMenuProps) {
  const { session, signOut } = useAuth()
  const {
    profiles,
    activeProfile,
    activeProfileMeta,
    setCreateDialogOpen,
  } = useActiveProfile()
  const { resolvedTheme, setTheme } = useTheme()
  const { confirmIfDirty } = useUnsavedChanges()
  const { locale, setLocale, t } = useI18n()

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault()
        onOpenChange(!open)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [open, onOpenChange])

  if (!session) return null
  const { context } = session
  const activePlatforms = activeProfileMeta?.platforms ?? []
  const activeMcpServers = activeProfileMeta?.mcp_servers ?? []

  function go(route: AppRoute, params?: Record<string, string>) {
    onOpenChange(false)
    onNavigate(route, params)
  }

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t("cmd.title")}
      description={t("cmd.description")}
    >
      <Command>
        <CommandInput placeholder={t("cmd.inputPlaceholder")} />
        <CommandList>
        <CommandEmpty>{t("cmd.empty")}</CommandEmpty>

        {(profiles.length > 0 || context.admin) && (
          <>
            <CommandGroup heading={t("cmd.groupProfiles")}>
              {profiles.map((prof) => (
                <CommandItem
                  key={`switch-${prof.name}`}
                  value={`profile ${prof.name}`}
                  data-checked={prof.name === activeProfile || undefined}
                  keywords={[
                    prof.name,
                    "profile",
                    ...prof.platforms.map((p) => p.id),
                    ...prof.platforms.map((p) => p.provider_name),
                  ]}
                  onSelect={() => {
                    onOpenChange(false)
                    onSelectProfile(prof.name)
                  }}
                >
                  <Layers />
                  <span className="truncate font-mono text-xs">{prof.name}</span>
                  {prof.platforms.length > 0 && (
                    <Badge
                      variant="secondary"
                      className="font-mono tabular-nums"
                    >
                      {prof.platforms.length}
                    </Badge>
                  )}
                </CommandItem>
              ))}
              {context.admin && (
                <CommandItem
                  value="new-profile"
                  keywords={["new", "create", "profile", "新建", "创建"]}
                  onSelect={() => {
                    onOpenChange(false)
                    setCreateDialogOpen(true)
                  }}
                >
                  <Plus />
                  <span>{t("cmd.newProfile")}</span>
                </CommandItem>
              )}
            </CommandGroup>
            <CommandSeparator />
          </>
        )}

        {activeMcpServers.length > 0 && (
          <>
            <CommandGroup heading={t("cmd.groupMcp")}>
              {activeMcpServers.map((mcp) => (
                <CommandItem
                  key={`mcp-${mcp.id}`}
                  value={`mcp ${mcp.id} ${mcp.name} ${mcp.host}`}
                  keywords={[mcp.id, mcp.name, mcp.host, mcp.url, "mcp"]}
                  onSelect={() => go("mcp", { mcp: mcp.id })}
                >
                  <Plug />
                  <span className="truncate font-mono">{mcp.id}</span>
                  <CommandShortcut className="max-w-44 truncate font-mono tracking-normal">
                    {mcp.host}
                    {mcp.path && mcp.path !== "/" ? mcp.path : ""}
                  </CommandShortcut>
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandSeparator />
          </>
        )}

        {activePlatforms.length > 0 && (
          <>
            <CommandGroup heading={t("cmd.groupPlatforms")}>
              {activePlatforms.map((plat) => (
                <CommandItem
                  key={`platform-${plat.id}`}
                  value={`platform ${plat.id} ${plat.provider_name}`}
                  keywords={[
                    plat.id,
                    plat.provider_id,
                    plat.provider_name,
                    ...plat.inject_hosts,
                  ]}
                  onSelect={() => go("platforms", { platform: plat.id })}
                >
                  {isCustomImageIcon(plat.provider_icon) ? (
                    <Avatar size="sm" className="size-4">
                      <AvatarImage src={plat.provider_icon} alt="" />
                      <AvatarFallback>
                        <ProviderGlyph
                          providerId={plat.provider_id}
                          className="size-3"
                        />
                      </AvatarFallback>
                    </Avatar>
                  ) : (
                    <ProviderGlyph
                      icon={plat.provider_icon}
                      providerId={plat.provider_id}
                    />
                  )}
                  <span className="truncate">
                    {plat.id === plat.provider_id ? plat.provider_name : plat.id}
                  </span>
                  {plat.inject_hosts[0] && (
                    <CommandShortcut className="max-w-44 truncate font-mono tracking-normal">
                      {plat.inject_hosts[0]}
                    </CommandShortcut>
                  )}
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandSeparator />
          </>
        )}

        {activeMcpServers.length > 0 && (
          <>
            <CommandGroup heading={t("cmd.groupMcp")}>
              {activeMcpServers.map((mcp) => (
                <CommandItem
                  key={`mcp-${mcp.id}`}
                  value={`mcp ${mcp.id} ${mcp.name} ${mcp.host}`}
                  keywords={[mcp.id, mcp.name, mcp.host, mcp.url, "mcp"]}
                  onSelect={() => go("mcp", { mcp: mcp.id })}
                >
                  <Plug />
                  <span className="truncate font-mono">{mcp.id}</span>
                  <CommandShortcut className="max-w-44 truncate font-mono tracking-normal">
                    {mcp.host}
                    {mcp.path && mcp.path !== "/" ? mcp.path : ""}
                  </CommandShortcut>
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandSeparator />
          </>
        )}

        <CommandGroup heading={t("cmd.groupPages")}>
          <CommandItem
            value="profiles"
            keywords={["profiles", "workspaces", "projects", "全部", "工作区"]}
            onSelect={() => go("profiles")}
          >
            <LayoutGrid />
            <span>{t("switcher.allProfiles")}</span>
          </CommandItem>
          <CommandItem
            value="overview"
            keywords={["overview", "dashboard", "home", "概览", "首页"]}
            onSelect={() => go("overview")}
          >
            <LayoutDashboard />
            <span>{t("nav.overview")}</span>
          </CommandItem>
          <CommandItem
            value="platforms"
            keywords={[
              "platforms",
              "providers",
              "rules",
              "policy",
              "secrets",
              "平台",
              "规则",
              "凭据",
            ]}
            onSelect={() => go("platforms")}
          >
            <Blocks />
            <span>{t("nav.platforms")}</span>
          </CommandItem>
          <CommandItem
            value="mcp"
            keywords={["mcp", "tools", "stdio", "服务", "工具"]}
            onSelect={() => go("mcp")}
          >
            <Plug />
            <span>{t("nav.mcp")}</span>
          </CommandItem>
          <CommandItem
            value="vkeys"
            keywords={[
              "virtual key",
              "vkey",
              "env",
              "虚拟密钥",
              "密钥",
            ]}
            onSelect={() => go("vkeys")}
          >
            <KeyRound />
            <span>{t("nav.vkeys")}</span>
          </CommandItem>
          <CommandItem
            value="audit"
            keywords={["audit", "logs", "events", "审计", "日志"]}
            onSelect={() => go("audit")}
          >
            <Activity />
            <span>{t("nav.audit")}</span>
          </CommandItem>
          {context.admin && (
            <CommandItem
              value="settings"
              keywords={["settings", "profile", "设置", "配置"]}
              onSelect={() => go("settings")}
            >
              <SlidersHorizontal />
              <span>{t("nav.settings")}</span>
            </CommandItem>
          )}
          <CommandItem
            value="account-devices"
            keywords={[
              "device",
              "devices",
              "session",
              "cli",
              "login",
              "设备",
              "登录设备",
            ]}
            onSelect={() => go("devices")}
          >
            <Monitor />
            <span>{t("nav.devices")}</span>
          </CommandItem>
          <CommandItem
            value="settings-tokens"
            keywords={[
              "pat",
              "token",
              "scoped",
              "cx_pat",
              "令牌",
              "限定令牌",
            ]}
            onSelect={() => go("tokens")}
          >
            <KeySquare />
            <span>{t("nav.tokens")}</span>
          </CommandItem>
        </CommandGroup>

        <CommandSeparator />
        <CommandGroup heading={t("cmd.groupSystem")}>
          <CommandItem
            value="toggle-language"
            keywords={[
              "language",
              "locale",
              "english",
              "chinese",
              "语言",
              "中文",
              "英文",
            ]}
            onSelect={() => {
              setLocale(locale === "zh-CN" ? "en" : "zh-CN")
              onOpenChange(false)
            }}
          >
            <Languages />
            <span>{t("cmd.switchLanguage")}</span>
          </CommandItem>
          <CommandItem
            value="toggle-theme"
            keywords={["theme", "dark", "light", "主题", "深色", "浅色"]}
            onSelect={() => {
              setTheme(resolvedTheme === "dark" ? "light" : "dark")
              onOpenChange(false)
            }}
          >
            {resolvedTheme === "dark" ? <Sun /> : <Moon />}
            <span>
              {resolvedTheme === "dark"
                ? t("cmd.switchToLight")
                : t("cmd.switchToDark")}
            </span>
          </CommandItem>
          <CommandItem
            value="sign-out"
            keywords={["logout", "sign out", "退出", "登出"]}
            onSelect={() => {
              onOpenChange(false)
              confirmIfDirty(() => void signOut())
            }}
          >
            <LogOut />
            <span>{t("sidebar.signOut")}</span>
          </CommandItem>
        </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}

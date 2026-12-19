import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { lazy, Suspense } from "react"
import { Skeleton } from "@/components/ui/skeleton"
import { Toaster } from "@/components/ui/sonner"
import { TooltipProvider } from "@/components/ui/tooltip"
import { AppShell } from "@/components/layout/app-shell"
import { CliAuthPage } from "@/features/auth/cli-auth-page"
import { LoginPage } from "@/features/auth/login-page"
import {
  isAccountRoute,
  useCliAuthRoute,
  useHashRoute,
} from "@/hooks/use-hash-route"
import { AuthProvider, useAuth } from "@/lib/auth"
import { I18nProvider, useI18n } from "@/lib/i18n"
import { ProfileProvider } from "@/lib/profile-context"
import { ThemeProvider } from "@/lib/theme"
import { UnsavedChangesProvider } from "@/lib/unsaved-changes"

const ProfilesPage = lazy(() =>
  import("@/features/account/profiles-page").then((m) => ({
    default: m.ProfilesPage,
  }))
)
const ScopedTokensPage = lazy(() =>
  import("@/features/keys/scoped-tokens-tab").then((m) => ({
    default: m.ScopedTokensTab,
  }))
)
const OverviewPage = lazy(() =>
  import("@/features/overview/overview-page").then((m) => ({
    default: m.OverviewPage,
  }))
)
const PlatformsPage = lazy(() =>
  import("@/features/platforms/platforms-page").then((m) => ({
    default: m.PlatformsPage,
  }))
)
const McpPage = lazy(() =>
  import("@/features/mcp/mcp-page").then((m) => ({
    default: m.McpPage,
  }))
)
const VirtualKeysPage = lazy(() =>
  import("@/features/keys/virtual-keys-tab").then((m) => ({
    default: m.VirtualKeysTab,
  }))
)
const AuditPage = lazy(() =>
  import("@/features/audit/audit-page").then((m) => ({
    default: m.AuditPage,
  }))
)
const SettingsPage = lazy(() =>
  import("@/features/settings/settings-page").then((m) => ({
    default: m.SettingsPage,
  }))
)

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      refetchOnWindowFocus: false,
    },
  },
})

function PageFallback() {
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Skeleton className="h-7 w-40" />
        <Skeleton className="h-4 w-72" />
      </div>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-28 rounded-xl" />
        ))}
      </div>
      <Skeleton className="h-80 rounded-xl" />
    </div>
  )
}

function AuthenticatedApp() {
  const { session, isRestoring } = useAuth()
  const { route, params, navigate, replaceParams } = useHashRoute()
  const { t } = useI18n()

  if (isRestoring) {
    return (
      <div className="flex min-h-svh items-center justify-center bg-background">
        <div className="flex flex-col items-center gap-3">
          <Skeleton className="size-10 rounded-xl" />
          <p className="text-xs text-muted-foreground">
            {t("app.restoringSession")}
          </p>
        </div>
      </div>
    )
  }

  if (!session) {
    return <LoginPage />
  }

  return (
    <UnsavedChangesProvider>
      <ProfileProvider
        requestedProfile={params.profile}
        syncUrl={!isAccountRoute(route)}
        onProfileChange={(profile) => replaceParams({ profile })}
      >
        <AppShell route={route} params={params} onNavigate={navigate}>
        <Suspense fallback={<PageFallback />}>
          {route === "profiles" && (
            <ProfilesPage
              onSelectProfile={(name) =>
                navigate("overview", { profile: name })
              }
            />
          )}
          {route === "tokens" && <ScopedTokensPage />}
          {route === "overview" && <OverviewPage onNavigate={navigate} />}
          {route === "platforms" && (
            <PlatformsPage
              initialPlatform={params.platform}
              initialTab={
                params.tab === "rules" ||
                params.tab === "secrets" ||
                params.tab === "params"
                  ? params.tab
                  : undefined
              }
              openAdd={params.add === "1"}
              initialSim={
                params.sim_method ||
                params.sim_host ||
                params.sim_path ||
                params.sim_mcp_method ||
                params.sim_mcp_tool
                  ? {
                      method: params.sim_method,
                      host: params.sim_host,
                      path: params.sim_path,
                      mcpMethod: params.sim_mcp_method,
                      mcpTool: params.sim_mcp_tool,
                      openAllowRule: params.sim_allow === "1",
                    }
                  : undefined
              }
              onPlatformChange={(platform) =>
                replaceParams({
                  platform,
                  tab: undefined,
                  add: undefined,
                  sim_method: undefined,
                  sim_host: undefined,
                  sim_path: undefined,
                  sim_mcp_method: undefined,
                  sim_mcp_tool: undefined,
                  sim_allow: undefined,
                })
              }
            />
          )}
          {route === "mcp" && (
            <McpPage
              initialMcp={params.mcp}
              initialTab={
                params.tab === "rules" ||
                params.tab === "secrets" ||
                params.tab === "settings"
                  ? params.tab
                  : undefined
              }
              initialSim={
                params.sim_method ||
                params.sim_host ||
                params.sim_path ||
                params.sim_mcp_method ||
                params.sim_mcp_tool
                  ? {
                      method: params.sim_method,
                      host: params.sim_host,
                      path: params.sim_path,
                      mcpMethod: params.sim_mcp_method,
                      mcpTool: params.sim_mcp_tool,
                      openAllowRule: params.sim_allow === "1",
                    }
                  : undefined
              }
              onMcpChange={(mcp) =>
                replaceParams({
                  mcp,
                  tab: undefined,
                  sim_method: undefined,
                  sim_host: undefined,
                  sim_path: undefined,
                  sim_mcp_method: undefined,
                  sim_mcp_tool: undefined,
                  sim_allow: undefined,
                })
              }
            />
          )}
          {route === "vkeys" && <VirtualKeysPage />}
          {route === "audit" && (
            <AuditPage
              initialSearch={params.q}
              initialPlatform={params.platform}
              initialDecision={params.decision}
              onFilterChange={(filters) => replaceParams(filters)}
              onNavigate={navigate}
            />
          )}
          {route === "settings" && (
            <SettingsPage
              initialTab={params.tab}
              onTabChange={(tab) => replaceParams({ tab })}
              onProfileDeleted={() => navigate("profiles")}
            />
          )}
        </Suspense>
      </AppShell>
      </ProfileProvider>
    </UnsavedChangesProvider>
  )
}

function AppContent() {
  const cliAuth = useCliAuthRoute()

  if (cliAuth) {
    return <CliAuthPage auth={cliAuth} />
  }

  return (
    <AuthProvider>
      <AuthenticatedApp />
    </AuthProvider>
  )
}

export function App() {
  return (
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={queryClient}>
          <TooltipProvider delayDuration={200}>
            <AppContent />
            <Toaster position="bottom-right" closeButton />
          </TooltipProvider>
        </QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>
  )
}

export default App

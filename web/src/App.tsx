import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { lazy, Suspense } from "react"
import { Skeleton } from "@/components/ui/skeleton"
import { Toaster } from "@/components/ui/sonner"
import { TooltipProvider } from "@/components/ui/tooltip"
import { AppShell } from "@/components/layout/app-shell"
import { ProfilesPage } from "@/features/account/profiles-page"
import { CliAuthPage } from "@/features/auth/cli-auth-page"
import { LoginPage } from "@/features/auth/login-page"
import { DevicesPage } from "@/features/devices/devices-page"
import { ScopedTokensTab as ScopedTokensPage } from "@/features/keys/scoped-tokens-tab"
import { VirtualKeysTab as VirtualKeysPage } from "@/features/keys/virtual-keys-tab"
import { McpPage } from "@/features/mcp/mcp-page"
import { PlatformsPage } from "@/features/platforms/platforms-page"
import { SettingsPage } from "@/features/settings/settings-page"
import {
  isAccountRoute,
  useCliAuthRoute,
  useHashRoute,
} from "@/hooks/use-hash-route"
import { AuthProvider, useAuth } from "@/lib/auth"
import { I18nProvider } from "@/lib/i18n"
import { ProfileProvider } from "@/lib/profile-context"
import { ThemeProvider } from "@/lib/theme"
import { UnsavedChangesProvider } from "@/lib/unsaved-changes"

const OverviewPage = lazy(() =>
  import("@/features/overview/overview-page").then((m) => ({
    default: m.OverviewPage,
  }))
)
const AuditPage = lazy(() =>
  import("@/features/audit/audit-page").then((m) => ({
    default: m.AuditPage,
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

  if (isRestoring) {
    return (
      <div className="flex min-h-svh flex-col bg-background">
        <header className="sticky top-0 z-20 border-b bg-background/95">
          <div className="mx-auto flex h-14 w-full max-w-7xl items-center justify-between gap-2 px-4 sm:px-6">
            <div className="flex items-center gap-2.5">
              <Skeleton className="size-6 rounded-md" />
              <Skeleton className="h-4 w-28" />
            </div>
            <div className="flex items-center gap-2">
              <Skeleton className="h-7 w-16 rounded-md" />
              <Skeleton className="size-7 rounded-full" />
            </div>
          </div>
          <div className="mx-auto flex w-full max-w-7xl items-center gap-3 px-4 pb-2 sm:px-6">
            <Skeleton className="h-6 w-14" />
            <Skeleton className="h-6 w-16" />
            <Skeleton className="h-6 w-16" />
          </div>
        </header>
        <main className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 p-4 sm:p-6">
          <PageFallback />
        </main>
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
          {route === "devices" && <DevicesPage />}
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

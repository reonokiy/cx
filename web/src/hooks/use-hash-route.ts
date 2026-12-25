import { useCallback, useEffect, useState } from "react"

export type AccountRoute = "profiles" | "devices" | "tokens"
export type ProfileRoute = "overview" | "platforms" | "mcp" | "vkeys" | "audit" | "settings"
export type AppRoute = AccountRoute | ProfileRoute

const ACCOUNT_ROUTES = new Set<AccountRoute>(["profiles", "devices", "tokens"])

export function isAccountRoute(route: AppRoute): route is AccountRoute {
  return ACCOUNT_ROUTES.has(route as AccountRoute)
}

const VALID_ROUTES = new Set<AppRoute>([
  "profiles",
  "devices",
  "tokens",
  "overview",
  "platforms",
  "mcp",
  "vkeys",
  "audit",
  "settings",
])

export interface ParsedRoute {
  route: AppRoute
  params: Record<string, string>
}

export interface CliAuthParams {
  status: "ok" | "warning" | "error"
  code: string | null
  email: string | null
  name: string | null
}

export function parseCliAuthHash(hash: string): CliAuthParams | null {
  const cleaned = hash.replace(/^#\/?/, "")
  const [segmentRaw, queryRaw] = cleaned.split("?")
  if (segmentRaw !== "cli-auth") return null
  const sp = new URLSearchParams(queryRaw ?? "")
  const rawStatus = sp.get("status")
  const status: CliAuthParams["status"] =
    rawStatus === "ok" || rawStatus === "warning" || rawStatus === "error"
      ? rawStatus
      : "error"
  return {
    status,
    code: sp.get("code")?.trim() || null,
    email: sp.get("email")?.trim() || null,
    name: sp.get("name")?.trim() || null,
  }
}

export function useCliAuthRoute(): CliAuthParams | null {
  const [state, setState] = useState<CliAuthParams | null>(() =>
    parseCliAuthHash(typeof window !== "undefined" ? window.location.hash : "")
  )

  useEffect(() => {
    const onHashChange = () => {
      setState(parseCliAuthHash(window.location.hash))
    }
    window.addEventListener("hashchange", onHashChange)
    return () => window.removeEventListener("hashchange", onHashChange)
  }, [])

  return state
}

function parseHash(hash: string): ParsedRoute {
  const cleaned = hash.replace(/^#\/?/, "")
  const [segmentRaw, queryRaw] = cleaned.split("?")
  const candidate = (segmentRaw || "overview") as AppRoute
  const route: AppRoute = VALID_ROUTES.has(candidate) ? candidate : "overview"
  const params: Record<string, string> = {}
  if (queryRaw) {
    const sp = new URLSearchParams(queryRaw)
    sp.forEach((value, key) => {
      if (value) params[key] = value
    })
  }
  return { route, params }
}

function serializeHash(
  route: AppRoute,
  params?: Record<string, string>
): string {
  const sp = new URLSearchParams()
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v) sp.set(k, v)
    }
  }
  const qs = sp.toString()
  return `#/${route}${qs ? `?${qs}` : ""}`
}

export function useHashRoute() {
  const [state, setState] = useState<ParsedRoute>(() =>
    parseHash(typeof window !== "undefined" ? window.location.hash : "")
  )

  useEffect(() => {
    const onHashChange = () => {
      if (parseCliAuthHash(window.location.hash)) return
      setState(parseHash(window.location.hash))
    }
    window.addEventListener("hashchange", onHashChange)
    return () => window.removeEventListener("hashchange", onHashChange)
  }, [])

  const navigate = useCallback(
    (route: AppRoute, params?: Record<string, string>) => {
      const current = parseHash(
        typeof window !== "undefined" ? window.location.hash : ""
      )
      const merged: Record<string, string> = {}
      if (
        !isAccountRoute(route) &&
        current.params.profile &&
        (!params || !("profile" in params))
      ) {
        merged.profile = current.params.profile
      }
      if (params) {
        for (const [k, v] of Object.entries(params)) {
          if (v) merged[k] = v
        }
      }
      const target = serializeHash(route, merged)
      if (window.location.hash !== target) {
        window.location.hash = target
      } else {
        setState(parseHash(target))
      }
    },
    []
  )

  const replaceParams = useCallback(
    (updates: Record<string, string | undefined>) => {
      if (typeof window === "undefined") return
      if (parseCliAuthHash(window.location.hash)) return
      const current = parseHash(window.location.hash)
      const nextParams: Record<string, string> = { ...current.params }
      for (const [k, v] of Object.entries(updates)) {
        if (v) nextParams[k] = v
        else delete nextParams[k]
      }
      const target = serializeHash(current.route, nextParams)
      if (window.location.hash !== target) {
        window.history.replaceState(null, "", target)
        setState(parseHash(target))
      }
    },
    []
  )

  return {
    route: state.route,
    params: state.params,
    navigate,
    replaceParams,
  }
}

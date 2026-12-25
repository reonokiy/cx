import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react"
import { useQueryClient } from "@tanstack/react-query"
import {
  createApiClient,
  fetchConsoleAuthConfig,
  type ConsoleAuthConfig,
  type ConsoleContext,
  type CxApiClient,
  type UserSummary,
} from "@/lib/api"

export interface AuthSession {
  context: ConsoleContext
  user: UserSummary | null
}

interface AuthContextValue {
  session: AuthSession | null
  api: CxApiClient | null
  authConfig: ConsoleAuthConfig
  isRestoring: boolean
  sessionExpired: boolean
  oidcErrorCode: string | null
  signOut: () => Promise<void>
  refreshContext: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

function consumeOidcErrorFromUrl(): string | null {
  if (typeof window === "undefined") return null
  const params = new URLSearchParams(window.location.search)
  const code = params.get("auth_error")
  if (!code) return null
  params.delete("auth_error")
  const qs = params.toString()
  const cleanUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash}`
  window.history.replaceState(null, "", cleanUrl)
  return code
}

const SESSION_CACHE_KEY = "cx_console_session_cache_v1"

function readCachedSession(): AuthSession | null {
  if (typeof window === "undefined") return null
  try {
    const raw = window.sessionStorage.getItem(SESSION_CACHE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as AuthSession
    if (!parsed?.context || typeof parsed.context.email !== "string") {
      return null
    }
    return parsed
  } catch {
    return null
  }
}

function writeCachedSession(session: AuthSession | null) {
  if (typeof window === "undefined") return
  try {
    if (session) {
      window.sessionStorage.setItem(SESSION_CACHE_KEY, JSON.stringify(session))
    } else {
      window.sessionStorage.removeItem(SESSION_CACHE_KEY)
    }
  } catch {
    // Ignore storage quota / privacy mode errors
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [session, setSession] = useState<AuthSession | null>(() =>
    readCachedSession()
  )
  const [authConfig, setAuthConfig] = useState<ConsoleAuthConfig>({
    oidc_enabled: false,
    session_active: false,
  })
  const [isRestoring, setIsRestoring] = useState<boolean>(
    () => readCachedSession() === null
  )
  const [sessionExpired, setSessionExpired] = useState(false)
  const [oidcErrorCode] = useState<string | null>(() =>
    consumeOidcErrorFromUrl()
  )
  const sessionSeqRef = useRef(0)

  const handleUnauthorized = useCallback(
    (seq: number) => {
      if (sessionSeqRef.current !== seq) return
      sessionSeqRef.current += 1
      queryClient.clear()
      writeCachedSession(null)
      setSessionExpired(true)
      setSession(null)
    },
    [queryClient]
  )

  const loadSession = useCallback(
    async (signal?: AbortSignal): Promise<AuthSession> => {
      const client = createApiClient()
      const [contextRes, userRes] = await Promise.allSettled([
        client.getConsoleContext(signal),
        client.getWhoAmI(signal),
      ])
      if (contextRes.status === "rejected") {
        throw contextRes.reason
      }
      const user = userRes.status === "fulfilled" ? userRes.value : null
      return { context: contextRes.value, user }
    },
    []
  )

  useEffect(() => {
    const controller = new AbortController()
    let cancelled = false

    async function bootstrap() {
      const client = createApiClient()
      const [cfgRes, ctxRes, userRes] = await Promise.allSettled([
        fetchConsoleAuthConfig(controller.signal),
        client.getConsoleContext(controller.signal),
        client.getWhoAmI(controller.signal),
      ])
      if (cancelled) return

      const cfg: ConsoleAuthConfig =
        cfgRes.status === "fulfilled"
          ? cfgRes.value
          : { oidc_enabled: false, session_active: false }
      setAuthConfig(cfg)

      if (ctxRes.status === "fulfilled") {
        const active: AuthSession = {
          context: ctxRes.value,
          user: userRes.status === "fulfilled" ? userRes.value : null,
        }
        sessionSeqRef.current += 1
        writeCachedSession(active)
        setSession(active)
        setSessionExpired(false)
      } else {
        writeCachedSession(null)
        setSession(null)
        if (cfg.session_active) {
          setSessionExpired(true)
        }
      }
    }

    bootstrap().finally(() => {
      if (!cancelled) setIsRestoring(false)
    })

    return () => {
      cancelled = true
      controller.abort()
    }
  }, [])

  const signOut = useCallback(async () => {
    sessionSeqRef.current += 1
    queryClient.clear()
    writeCachedSession(null)
    setSessionExpired(false)
    setSession(null)
    try {
      await createApiClient().logout()
    } catch {
      // Ignore network errors on logout cleanup
    }
  }, [queryClient])

  const refreshContext = useCallback(async () => {
    if (!session) return
    const seq = sessionSeqRef.current
    const next = await loadSession()
    if (sessionSeqRef.current === seq) {
      writeCachedSession(next)
      setSession(next)
    }
  }, [session, loadSession])

  const api = useMemo<CxApiClient | null>(() => {
    if (!session) return null
    const seq = sessionSeqRef.current
    return createApiClient(() => handleUnauthorized(seq))
  }, [session, handleUnauthorized])

  const value = useMemo<AuthContextValue>(
    () => ({
      session,
      api,
      authConfig,
      isRestoring,
      sessionExpired,
      oidcErrorCode,
      signOut,
      refreshContext,
    }),
    [
      session,
      api,
      authConfig,
      isRestoring,
      sessionExpired,
      oidcErrorCode,
      signOut,
      refreshContext,
    ]
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider")
  }
  return ctx
}

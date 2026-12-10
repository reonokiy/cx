import { CircleAlert, LogIn } from "lucide-react"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import { Field, FieldDescription, FieldGroup } from "@/components/ui/field"
import { BrandLogo } from "@/components/brand-logo"
import { LocaleToggle } from "@/components/layout/locale-toggle"
import { ThemeToggle } from "@/components/layout/theme-toggle"
import { useGatewayHealth } from "@/hooks/use-console-queries"
import { useAuth } from "@/lib/auth"
import { useI18n, type MessageKey } from "@/lib/i18n"

const OIDC_ERROR_KEYS: Record<string, MessageKey> = {
  oidc_access_denied: "login.err.oidc_access_denied",
  oidc_not_configured: "login.err.oidc_not_configured",
  oidc_provider_unreachable: "login.err.oidc_provider_unreachable",
  oidc_expired: "login.err.oidc_expired",
  oidc_invalid_session: "login.err.oidc_invalid_session",
  oidc_verification_failed: "login.err.oidc_verification_failed",
  oidc_failed: "login.err.oidc_failed",
}

export function LoginPage() {
  const { sessionExpired, authConfig, oidcErrorCode } = useAuth()
  const { data: health } = useGatewayHealth()
  const { t } = useI18n()

  const bannerError = oidcErrorCode
    ? t(OIDC_ERROR_KEYS[oidcErrorCode] ?? "login.err.oidc_failed")
    : sessionExpired
      ? t("login.sessionExpired")
      : health && !health.ok
        ? t("login.controlPlaneUnavailable")
        : ""

  return (
    <div className="flex min-h-svh flex-col bg-background">
      <header className="flex h-14 items-center justify-end px-4 sm:px-6">
        <ButtonGroup>
          <LocaleToggle />
          <ThemeToggle />
        </ButtonGroup>
      </header>

      <main className="flex flex-1 items-center justify-center px-6 pb-20">
        <div className="w-full max-w-xs">
          <FieldGroup>
            <div className="flex flex-col items-center gap-2 text-center">
              <BrandLogo className="mb-1 size-10" />
              <h1 className="font-heading text-xl font-semibold tracking-tight">
                {t("login.heading")}
              </h1>
              <FieldDescription className="text-center">
                {t("login.description")}
              </FieldDescription>
            </div>

            {bannerError && (
              <Alert variant="destructive" role="alert">
                <CircleAlert />
                <AlertDescription className="break-all">
                  {bannerError}
                </AlertDescription>
              </Alert>
            )}

            <Field>
              {authConfig.oidc_enabled ? (
                <Button size="lg" className="w-full" asChild>
                  <a href="/v1/console/auth/oidc/start">
                    <LogIn data-icon="inline-start" />
                    {t("login.oidcButton")}
                  </a>
                </Button>
              ) : (
                <Alert variant="destructive">
                  <CircleAlert />
                  <AlertTitle>{t("login.oidcDisabledTitle")}</AlertTitle>
                  <AlertDescription>
                    {t("login.oidcDisabledDescBefore")}{" "}
                    <code className="font-mono text-xs">[oidc]</code>{" "}
                    {t("login.oidcDisabledDescMid")}{" "}
                    <code className="font-mono text-xs">deploy/dev/</code>{" "}
                    {t("login.oidcDisabledDescAfter")}
                  </AlertDescription>
                </Alert>
              )}
            </Field>
          </FieldGroup>
        </div>
      </main>
    </div>
  )
}

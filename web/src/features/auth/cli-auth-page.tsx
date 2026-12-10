import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  CircleAlert,
  Copy,
} from "lucide-react"
import { Avatar, AvatarFallback } from "@/components/ui/avatar"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import { EmptyMedia } from "@/components/ui/empty"
import { Field, FieldDescription, FieldGroup } from "@/components/ui/field"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
  InputGroupText,
} from "@/components/ui/input-group"
import {
  Item,
  ItemContent,
  ItemDescription,
  ItemMedia,
  ItemTitle,
} from "@/components/ui/item"
import { BrandLogo } from "@/components/brand-logo"
import { LocaleToggle } from "@/components/layout/locale-toggle"
import { ThemeToggle } from "@/components/layout/theme-toggle"
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard"
import type { CliAuthParams } from "@/hooks/use-hash-route"
import { getInitials } from "@/lib/format"
import { useI18n, type MessageKey } from "@/lib/i18n"

const CLI_AUTH_ERROR_KEYS: Record<string, MessageKey> = {
  oidc_not_configured: "cliAuth.err.oidc_not_configured",
  missing_code: "cliAuth.err.missing_code",
  invalid_code: "cliAuth.err.invalid_code",
  missing_state: "cliAuth.err.missing_state",
  invalid_state: "cliAuth.err.invalid_state",
  expired: "cliAuth.err.expired",
  provider_unreachable: "cliAuth.err.provider_unreachable",
  access_denied: "cliAuth.err.access_denied",
  provider_error: "cliAuth.err.provider_error",
  verification_failed: "cliAuth.err.verification_failed",
  server_error: "cliAuth.err.server_error",
}

export function CliAuthPage({ auth }: { auth: CliAuthParams }) {
  const { t } = useI18n()
  const { copied, copy } = useCopyToClipboard()

  const isOk = auth.status === "ok"
  const isWarning = auth.status === "warning"

  const title = isOk
    ? t("cliAuth.okTitle")
    : isWarning
      ? t("cliAuth.warningTitle")
      : t("cliAuth.errorTitle")

  const errorKey: MessageKey =
    (auth.code ? CLI_AUTH_ERROR_KEYS[auth.code] : undefined) ??
    "cliAuth.err.unknown"

  const description = isOk ? t("cliAuth.okDesc") : t(errorKey)

  const command = isOk
    ? "cx whoami"
    : auth.code === "oidc_not_configured"
      ? "cx login --token <pat>"
      : "cx login"

  const displayName = auth.name ?? ""
  const displayEmail = auth.email ?? ""
  const showIdentity = isOk && Boolean(displayName || displayEmail)
  const showDistinctName = Boolean(displayName && displayName !== displayEmail)

  return (
    <div className="flex min-h-svh flex-col bg-background">
      <header className="flex h-14 items-center justify-between px-4 sm:px-6">
        <a
          href="#/overview"
          className="flex items-center gap-2 font-heading text-sm font-semibold tracking-tight text-foreground"
        >
          <BrandLogo className="size-5.5" />
          <span>CX Gateway</span>
        </a>
        <ButtonGroup>
          <LocaleToggle />
          <ThemeToggle />
        </ButtonGroup>
      </header>

      <main className="flex flex-1 items-center justify-center px-6 pb-20">
        <div className="w-full max-w-xs">
          <FieldGroup>
            <div className="flex flex-col items-center gap-2 text-center">
              <EmptyMedia
                variant="icon"
                className={
                  auth.status === "error"
                    ? "bg-destructive/10 text-destructive"
                    : undefined
                }
              >
                {isOk ? (
                  <CheckCircle2 />
                ) : isWarning ? (
                  <AlertTriangle />
                ) : (
                  <CircleAlert />
                )}
              </EmptyMedia>
              <h1 className="font-heading text-xl font-semibold tracking-tight">
                {title}
              </h1>
              <FieldDescription className="text-center">
                {description}
              </FieldDescription>
            </div>

            {showIdentity && (
              <Item variant="outline" size="sm">
                <ItemMedia>
                  <Avatar size="sm">
                    <AvatarFallback>
                      {getInitials(displayName, displayEmail)}
                    </AvatarFallback>
                  </Avatar>
                </ItemMedia>
                <ItemContent className="min-w-0">
                  {showDistinctName ? (
                    <>
                      <ItemTitle className="w-full truncate">
                        {displayName}
                      </ItemTitle>
                      <ItemDescription className="truncate font-mono text-xs">
                        {displayEmail}
                      </ItemDescription>
                    </>
                  ) : (
                    <ItemTitle className="w-full truncate font-mono text-xs">
                      {displayEmail || displayName}
                    </ItemTitle>
                  )}
                </ItemContent>
              </Item>
            )}

            <Field>
              <InputGroup>
                <InputGroupAddon align="inline-start">
                  <InputGroupText className="font-mono text-xs">
                    $
                  </InputGroupText>
                </InputGroupAddon>
                <InputGroupInput
                  readOnly
                  value={command}
                  aria-label={command}
                  className="font-mono text-xs"
                />
                <InputGroupAddon align="inline-end">
                  <InputGroupButton
                    size="icon-xs"
                    aria-label={t("common.copy")}
                    onClick={() => void copy(command, { toast: true })}
                  >
                    {copied ? <Check /> : <Copy />}
                  </InputGroupButton>
                </InputGroupAddon>
              </InputGroup>
            </Field>

            <Field>
              <Button size="lg" className="w-full" asChild>
                <a href="#/overview">
                  {t("cliAuth.openConsole")}
                  <ArrowRight data-icon="inline-end" />
                </a>
              </Button>
            </Field>
          </FieldGroup>
        </div>
      </main>
    </div>
  )
}

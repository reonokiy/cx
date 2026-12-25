import type { AriaAttributes, ComponentType } from "react"
import {
  Blocks,
  Bot,
  Cloud,
  Code2,
  Cpu,
  Database,
  Globe,
  KeyRound,
  Layers,
  Server,
  Shield,
  Terminal,
  Webhook,
} from "lucide-react"

interface GlyphSvgProps {
  className?: string
  "data-icon"?: "inline-start" | "inline-end"
  "aria-hidden"?: AriaAttributes["aria-hidden"]
}

function GitHubSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2Z" />
    </svg>
  )
}

function OpenAISvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M22.282 9.821a5.985 5.985 0 0 0-.516-4.91 6.046 6.046 0 0 0-6.51-2.9A6.065 6.065 0 0 0 4.981 4.18a5.985 5.985 0 0 0-3.998 2.9 6.046 6.046 0 0 0 .743 7.097 5.98 5.98 0 0 0 .51 4.911 6.051 6.051 0 0 0 6.515 2.9A5.985 5.985 0 0 0 13.26 24a6.056 6.056 0 0 0 5.772-4.206 5.99 5.99 0 0 0 3.997-2.9 6.056 6.056 0 0 0-.747-7.073ZM13.26 22.43a4.476 4.476 0 0 1-2.876-1.04l.141-.081 4.779-2.758a.795.795 0 0 0 .392-.681v-6.737l2.02 1.168a.071.071 0 0 1 .038.052v5.583a4.504 4.504 0 0 1-4.494 4.494ZM3.6 18.304a4.47 4.47 0 0 1-.535-3.014l.142.085 4.783 2.759a.771.771 0 0 0 .78 0l5.843-3.369v2.332a.08.08 0 0 1-.033.062L9.74 19.95a4.5 4.5 0 0 1-6.14-1.646ZM2.34 7.896a4.485 4.485 0 0 1 2.366-1.973V11.6a.766.766 0 0 0 .388.676l5.815 3.355-2.02 1.168a.076.076 0 0 1-.071 0l-4.83-2.786A4.504 4.504 0 0 1 2.34 7.896Zm16.597 3.855-5.833-3.387L15.119 7.2a.076.076 0 0 1 .071 0l4.83 2.791a4.494 4.494 0 0 1-.676 8.105v-5.678a.79.79 0 0 0-.407-.667Zm2.01-3.023-.141-.085-4.774-2.782a.776.776 0 0 0-.785 0L9.409 9.23V6.897a.066.066 0 0 1 .028-.061l4.83-2.787a4.5 4.5 0 0 1 6.68 4.66Zm-12.64 4.135-2.02-1.164a.08.08 0 0 1-.038-.057V6.075a4.5 4.5 0 0 1 7.375-3.453l-.142.08L8.704 5.46a.795.795 0 0 0-.393.681Zm1.097-2.365 2.602-1.5 2.607 1.5v2.999l-2.597 1.5-2.607-1.5Z" />
    </svg>
  )
}

function AnthropicSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M13.827 3.52h3.603L24 20.48h-3.603l-6.57-16.96zm-7.258 0h3.767L16.906 20.48h-3.674l-1.343-3.461H5.017l-1.344 3.46H0L6.57 3.522zm4.132 10.422L8.453 8.15l-2.248 5.792h4.496z" />
    </svg>
  )
}

function GitLabSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M22.65 14.39 12 22.13 1.35 14.39a.84.84 0 0 1-.3-.94l1.22-3.78 2.44-7.51A.42.42 0 0 1 4.82 2a.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.49h8.1l2.44-7.51A.42.42 0 0 1 18.6 2a.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.51L23 13.45a.84.84 0 0 1-.35.94z" />
    </svg>
  )
}

function CloudflareSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M16.51 15.84a2.88 2.88 0 0 0 2.85-2.9 2.9 2.9 0 0 0-2.16-2.8 4.92 4.92 0 0 0-9.42-1.24 3.63 3.63 0 0 0-4.28 3.57 3.66 3.66 0 0 0 3.66 3.66h9.35v-.29Z" />
    </svg>
  )
}

function StripeSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M13.976 9.15c-2.172-.806-3.356-1.426-3.356-2.409 0-.831.683-1.305 1.901-1.305 2.227 0 4.515.858 6.09 1.631l.89-5.494C18.252.975 15.697 0 12.165 0 9.667 0 7.589.654 6.104 1.872 4.56 3.147 3.757 4.992 3.757 7.218c0 4.039 2.467 5.76 6.476 7.219 2.585.92 3.445 1.574 3.445 2.583 0 .98-.84 1.545-2.354 1.545-1.875 0-4.965-.921-6.99-2.109l-.9 5.555C5.175 22.99 8.385 24 11.714 24c2.641 0 4.843-.624 6.328-1.813 1.664-1.305 2.525-3.236 2.525-5.732 0-4.128-2.524-5.851-6.591-7.305z" />
    </svg>
  )
}

function ForgejoSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <circle cx="7" cy="19.5" r="2.2" />
      <circle cx="17" cy="4.5" r="2.2" />
      <circle cx="17" cy="12" r="2.2" />
      <path d="M7 17.3V8a3.5 3.5 0 0 1 3.5-3.5h4.3" />
      <path d="M7 15.5A3.5 3.5 0 0 1 10.5 12h4.3" />
    </svg>
  )
}

function HuggingFaceSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M5 13.2a7.5 7.5 0 1 1 14 0" />
      <path d="M9.5 17.6a7.5 7.5 0 0 0 5 0" />
      <path d="M8.1 9.6a1.1 1.1 0 0 1 2 0" />
      <path d="M13.9 9.6a1.1 1.1 0 0 1 2 0" />
      <path d="M8.8 12.4h6.4a3.2 3.2 0 0 1-6.4 0Z" />
      <path d="M4.2 14.4c-1.1.6-1.5 2.1-.8 3.8.7 1.6 2.4 2.4 4.1 1.9 1.2-.4 1.6-1.5 1-2.5-.6-1-1.7-1.1-1.7-2.4 0-1-1.4-1.4-2.6-.8Z" />
      <path d="M19.8 14.4c1.1.6 1.5 2.1.8 3.8-.7 1.6-2.4 2.4-4.1 1.9-1.2-.4-1.6-1.5-1-2.5.6-1 1.7-1.1 1.7-2.4 0-1 1.4-1.4 2.6-.8Z" />
    </svg>
  )
}

function AwsSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <circle cx="5.2" cy="9" r="2.1" />
      <path d="M7.3 6.9v4.8" />
      <path d="M10 6.9l1.3 4.8 1.4-3.6 1.4 3.6 1.3-4.8" />
      <path d="M20.2 7.6c-.6-.6-3.1-.9-3.1.6 0 1.5 3.2.8 3.2 2.5 0 1.5-2.7 1.3-3.4.4" />
      <path d="M3.5 14.5c4.5 4.4 12.5 4.4 17 0" />
      <path d="M18.2 14.1h2.7v2.7" />
    </svg>
  )
}

function GoogleSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M21.35 11.1h-9.18v2.73h5.51c-.24 1.27-.98 2.35-2.09 3.07v2.55h3.38c1.98-1.82 3.12-4.51 3.12-7.68 0-.62-.06-1.22-.16-1.8l-.58.13ZM12.17 22c2.82 0 5.19-.94 6.92-2.55l-3.38-2.55c-.94.63-2.14 1-3.54 1-2.72 0-5.02-1.84-5.85-4.31H2.83v2.63A10.45 10.45 0 0 0 12.17 22ZM6.32 13.59a6.27 6.27 0 0 1 0-4.01V6.95H2.83a10.46 10.46 0 0 0 0 9.27l3.49-2.63ZM12.17 5.27c1.53 0 2.91.53 3.99 1.56l2.99-2.99C17.35 2.17 14.99 1.17 12.17 1.17a10.45 10.45 0 0 0-9.34 5.78l3.49 2.63c.83-2.47 3.13-4.31 5.85-4.31Z" />
    </svg>
  )
}

function TelegramSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <path d="M21.5 4.3c.3-1.2-.8-2.1-1.9-1.6L2.8 9.6c-1.2.5-1.1 2.2.1 2.6l4.4 1.4 1.7 5.3c.3 1 1.6 1.3 2.4.6l2.5-2.4 4.3 3.2c.9.7 2.2.2 2.4-.9l2.9-15.1ZM9.1 13.2l8.5-5.3c.2-.1.4.2.2.4l-7 6.5-.3 3-1.4-4.6Z" />
    </svg>
  )
}

function NetcupSvg({
  className,
  "aria-hidden": ariaHidden = true,
  ...props
}: GlyphSvgProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={ariaHidden}
      className={className}
      {...props}
    >
      <rect x="3" y="4" width="18" height="6" rx="1.5" />
      <rect x="3" y="14" width="18" height="6" rx="1.5" />
      <circle cx="7" cy="7" r="0.8" fill="currentColor" stroke="none" />
      <circle cx="7" cy="17" r="0.8" fill="currentColor" stroke="none" />
      <path d="M11 7h6M11 17h6" />
    </svg>
  )
}

const NAMED_ICONS: Record<string, ComponentType<GlyphSvgProps>> = {
  github: GitHubSvg,
  openai: OpenAISvg,
  anthropic: AnthropicSvg,
  claude: AnthropicSvg,
  gitlab: GitLabSvg,
  forgejo: ForgejoSvg,
  huggingface: HuggingFaceSvg,
  hf: HuggingFaceSvg,
  cloudflare: CloudflareSvg,
  stripe: StripeSvg,
  globe: Globe,
  "generic-http": Globe,
  http: Globe,
  server: Server,
  terminal: Terminal,
  key: KeyRound,
  cloud: Cloud,
  aws: AwsSvg,
  s3: AwsSvg,
  azure: Cloud,
  google: GoogleSvg,
  "google-workspace": GoogleSvg,
  telegram: TelegramSvg,
  "telegram-bot": TelegramSvg,
  netcup: NetcupSvg,
  "netcup-scp": NetcupSvg,
  database: Database,
  shield: Shield,
  webhook: Webhook,
  code: Code2,
  bot: Bot,
  blocks: Blocks,
  mcp: Blocks,
  "mcp-http": Blocks,
  layers: Layers,
  cpu: Cpu,
}

const CUSTOM_IMAGE_ICON_RE = /^data:image\/(png|webp|jpeg);base64,/i

export function isCustomImageIcon(
  icon?: string | null
): icon is `data:image/${string}` {
  return typeof icon === "string" && CUSTOM_IMAGE_ICON_RE.test(icon.trim())
}

export interface ProviderGlyphProps extends GlyphSvgProps {
  icon?: string | null
  providerId?: string | null
}

export function ProviderGlyph({
  icon,
  providerId,
  className,
  ...props
}: ProviderGlyphProps) {
  const iconToken = !isCustomImageIcon(icon)
    ? (icon?.trim().toLowerCase() ?? "")
    : ""
  const providerToken = providerId?.trim().toLowerCase() ?? ""
  const Glyph = NAMED_ICONS[iconToken] ?? NAMED_ICONS[providerToken] ?? Globe

  return <Glyph className={className} {...props} />
}

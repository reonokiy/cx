import type { Locale } from "@/lib/i18n"

export type HostMode = "param" | "fixed"
export type ApiAuthMode = "bearer" | "header"
export type StarterTemplateKind = "bearer" | "git-api" | "header"

export interface CustomProviderBuilderState {
  id: string
  name: string
  description: string
  icon: string
  version: string
  allowMultiple: boolean
  vkFormat: "random" | "hex" | "base64url" | "uuid"
  vkPrefix: string
  vkLength: number
  vkCharset: "alnum" | "lower_alnum" | "upper_alnum" | "hex_lower" | "hex_upper"
  hostMode: HostMode
  hostParamDefault: string
  fixedHost: string
  envVars: string[]
  enableApiInject: boolean
  apiAuthMode: ApiAuthMode
  acceptSchemes: string
  injectScheme: string
  headerName: string
  headerPrefix: string
  enableGit: boolean
  gitUsername: string
  gitRewritePatterns: string
  passthroughHosts: string
}

export const PROVIDER_ICON_OPTIONS = [
  "globe",
  "code",
  "server",
  "bot",
  "database",
  "cloud",
  "aws",
  "google",
  "telegram",
  "webhook",
  "shield",
  "terminal",
  "gitlab",
  "forgejo",
  "huggingface",
  "github",
  "openai",
  "anthropic",
  "cloudflare",
  "stripe",
  "key",
  "blocks",
  "layers",
  "cpu",
] as const

export const IDENTIFIER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/
export const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
export const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/

export function suggestEnvVarFromId(id: string): string {
  const clean = id
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase()
  if (!clean) return "API_TOKEN"
  const safe = /^[0-9]/.test(clean) ? `SVC_${clean}` : clean
  return `${safe}_TOKEN`
}

export function defaultGitRewritePatterns(hostExpr: string): string {
  const target = hostExpr.trim() || "{{host}}"
  return `git@${target}:\nssh://git@${target}/`
}

export function createDefaultBuilderState(): CustomProviderBuilderState {
  return {
    id: "",
    name: "",
    description: "",
    icon: "globe",
    version: "1.0.0",
    allowMultiple: true,
    vkFormat: "random",
    vkPrefix: "cx_vk_",
    vkLength: 32,
    vkCharset: "alnum",
    hostMode: "param",
    hostParamDefault: "",
    fixedHost: "",
    envVars: ["API_TOKEN"],
    enableApiInject: true,
    apiAuthMode: "bearer",
    acceptSchemes: "Bearer",
    injectScheme: "Bearer",
    headerName: "X-API-Key",
    headerPrefix: "",
    enableGit: false,
    gitUsername: "x-access-token",
    gitRewritePatterns: defaultGitRewritePatterns("{{host}}"),
    passthroughHosts: "",
  }
}

export function getTargetHostExpr(state: CustomProviderBuilderState): string {
  if (state.hostMode === "param") return "{{host}}"
  return state.fixedHost.trim() || "api.example.com"
}

export function parseListItems(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function tomlString(value: string): string {
  let out = '"'
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]
    const code = value.charCodeAt(i)
    if (ch === "\\") out += "\\\\"
    else if (ch === '"') out += '\\"'
    else if (ch === "\b") out += "\\b"
    else if (ch === "\f") out += "\\f"
    else if (ch === "\n") out += "\\n"
    else if (ch === "\r") out += "\\r"
    else if (ch === "\t") out += "\\t"
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, "0")}`
    else out += ch
  }
  out += '"'
  return out
}

function tomlKey(key: string): string {
  return /^[A-Za-z0-9_-]+$/.test(key) ? key : tomlString(key)
}

function tomlInlineArray(items: string[]): string {
  return `[${items.map(tomlString).join(", ")}]`
}

function tomlMultilineArray(items: string[]): string {
  if (items.length <= 1) return tomlInlineArray(items)
  return `[\n${items.map((item) => `    ${tomlString(item)},`).join("\n")}\n]`
}

export function buildTomlFromBuilder(
  state: CustomProviderBuilderState,
  locale: Locale = "zh-CN"
): string {
  const id = state.id.trim().toLowerCase() || "custom-provider"
  const hostExpr = getTargetHostExpr(state)
  const lines: string[] = []

  lines.push(`id = ${tomlString(id)}`)
  if (state.name.trim()) {
    lines.push(`name = ${tomlString(state.name.trim())}`)
  }
  if (state.icon.trim()) {
    lines.push(`icon = ${tomlString(state.icon.trim())}`)
  }
  lines.push(`version = ${tomlString(state.version.trim() || "1.0.0")}`)
  if (state.description.trim()) {
    lines.push(`description = ${tomlString(state.description.trim())}`)
  }
  lines.push(`allow_multiple = ${state.allowMultiple ? "true" : "false"}`)

  lines.push("")
  lines.push("[virtual_key]")
  lines.push(`format = ${tomlString(state.vkFormat)}`)
  lines.push(`prefix = ${tomlString(state.vkPrefix)}`)
  if (state.vkFormat !== "uuid") {
    const safeLen = Number.isFinite(state.vkLength)
      ? Math.min(256, Math.max(16, Math.round(state.vkLength)))
      : 32
    lines.push(`length = ${safeLen}`)
  }
  if (state.vkFormat === "random") {
    lines.push(`charset = ${tomlString(state.vkCharset)}`)
  }

  if (state.hostMode === "param") {
    const label = locale === "en" ? "Service host" : "服务域名"
    const desc =
      locale === "en"
        ? "Upstream hostname without scheme or port, e.g. api.example.com"
        : "上游服务域名（不含协议和端口），例如 api.example.com"
    lines.push("")
    lines.push("[params]")
    if (state.hostParamDefault.trim()) {
      lines.push(
        `host = { default = ${tomlString(state.hostParamDefault.trim())}, label = ${tomlString(label)}, description = ${tomlString(desc)} }`
      )
    } else {
      lines.push(
        `host = { required = true, label = ${tomlString(label)}, description = ${tomlString(desc)} }`
      )
    }
  }

  const seenEnv = new Set<string>()
  const cleanEnvVars = state.envVars
    .map((v) => v.trim())
    .filter((v) => {
      if (!v || seenEnv.has(v)) return false
      seenEnv.add(v)
      return true
    })
  if (cleanEnvVars.length > 0) {
    lines.push("")
    lines.push("[env]")
    for (const envName of cleanEnvVars) {
      lines.push(`${tomlKey(envName)} = "{{virtual_key}}"`)
    }
  }

  if (state.enableGit) {
    const patterns = parseListItems(state.gitRewritePatterns)
    const rewriteFrom =
      patterns.length > 0
        ? patterns
        : [`git@${hostExpr}:`, `ssh://git@${hostExpr}/`]
    const username = state.gitUsername.trim() || "x-access-token"
    lines.push("")
    lines.push("[[git]]")
    lines.push(`host = ${tomlString(hostExpr)}`)
    lines.push(`rewrite_from = ${tomlMultilineArray(rewriteFrom)}`)
    lines.push(`username = ${tomlString(username)}`)
  }

  if (state.enableApiInject) {
    lines.push("")
    lines.push("[[inject]]")
    if (state.apiAuthMode === "bearer") {
      const acceptSchemes = parseListItems(state.acceptSchemes)
      const effectiveAccept =
        acceptSchemes.length > 0 ? acceptSchemes : ["Bearer"]
      const injectScheme = state.injectScheme.trim() || "Bearer"
      lines.push(`id = ${tomlString(`${id}-api-bearer`)}`)
      lines.push(`hosts = ${tomlInlineArray([hostExpr])}`)
      lines.push('mode = "bearer"')
      lines.push(`accept_schemes = ${tomlInlineArray(effectiveAccept)}`)
      lines.push(`inject_scheme = ${tomlString(injectScheme)}`)
      lines.push('secret = "token"')
    } else {
      const header = state.headerName.trim() || "X-API-Key"
      const prefix = state.headerPrefix.trim()
      lines.push(`id = ${tomlString(`${id}-api-header`)}`)
      lines.push(`hosts = ${tomlInlineArray([hostExpr])}`)
      lines.push('mode = "header"')
      lines.push(`header = ${tomlString(header)}`)
      lines.push(`inject_scheme = ${tomlString(prefix)}`)
      lines.push('secret = "token"')
    }
  }

  if (state.enableGit) {
    const username = state.gitUsername.trim() || "x-access-token"
    lines.push("")
    lines.push("[[inject]]")
    lines.push(`id = ${tomlString(`${id}-git-basic`)}`)
    lines.push(`hosts = ${tomlInlineArray([hostExpr])}`)
    lines.push('mode = "basic"')
    lines.push(`username = ${tomlString(username)}`)
    lines.push('secret = "token"')
  }

  const passthrough = parseListItems(state.passthroughHosts)
  if (passthrough.length > 0) {
    lines.push("")
    lines.push("[passthrough]")
    lines.push(`hosts = ${tomlMultilineArray(passthrough)}`)
    lines.push("ports = [443]")
  }

  lines.push("")
  lines.push("[[presets.readonly]]")
  lines.push('effect = "allow"')
  lines.push('methods = ["GET", "HEAD"]')
  lines.push(`hosts = ${tomlInlineArray([hostExpr])}`)
  lines.push('paths = ["/**"]')

  if (state.enableGit) {
    lines.push("")
    lines.push("[[presets.readonly]]")
    lines.push('effect = "allow"')
    lines.push('methods = ["GET", "POST"]')
    lines.push(`hosts = ${tomlInlineArray([hostExpr])}`)
    lines.push('paths = ["/*/*/info/refs", "/*/*/git-upload-pack"]')
  }

  lines.push("")
  lines.push("[[presets.full]]")
  lines.push('effect = "allow"')
  lines.push('methods = ["*"]')
  lines.push(`hosts = ${tomlInlineArray([hostExpr])}`)
  lines.push('paths = ["/**"]')

  return `${lines.join("\n")}\n`
}

export function getStarterToml(
  kind: StarterTemplateKind,
  editingId?: string | null,
  locale: Locale = "zh-CN"
): string {
  const hostLabel = locale === "en" ? "Service host" : "服务域名"
  const hostDesc =
    locale === "en"
      ? "Upstream hostname without scheme or port, e.g. api.example.com"
      : "上游服务域名（不含协议和端口），例如 api.example.com"

  if (kind === "bearer") {
    const id = editingId || "my-api"
    return [
      `id = ${tomlString(id)}`,
      'name = "My API"',
      'icon = "server"',
      'version = "1.0.0"',
      'description = "Internal Bearer REST API"',
      "allow_multiple = true",
      "",
      "[virtual_key]",
      'format = "random"',
      'prefix = "cx_vk_"',
      "length = 32",
      'charset = "alnum"',
      "",
      "[params]",
      `host = { required = true, label = ${tomlString(hostLabel)}, description = ${tomlString(hostDesc)} }`,
      "",
      "[env]",
      'MY_API_TOKEN = "{{virtual_key}}"',
      "",
      "[[inject]]",
      `id = ${tomlString(`${id}-api-bearer`)}`,
      'hosts = ["{{host}}"]',
      'mode = "bearer"',
      'accept_schemes = ["Bearer", "token"]',
      'inject_scheme = "Bearer"',
      'secret = "token"',
      "",
      "[[presets.readonly]]",
      'effect = "allow"',
      'methods = ["GET", "HEAD"]',
      'hosts = ["{{host}}"]',
      'paths = ["/**"]',
      "",
      "[[presets.full]]",
      'effect = "allow"',
      'methods = ["*"]',
      'hosts = ["{{host}}"]',
      'paths = ["/**"]',
      "",
    ].join("\n")
  }

  if (kind === "git-api") {
    const id = editingId || "internal-git"
    return [
      `id = ${tomlString(id)}`,
      'name = "Internal Git"',
      'icon = "forgejo"',
      'version = "1.0.0"',
      'description = "Self-hosted Git & REST API (Forgejo / GitLab)"',
      "allow_multiple = true",
      "",
      "[virtual_key]",
      'format = "random"',
      'prefix = "git_cx_"',
      "length = 32",
      'charset = "alnum"',
      "",
      "[params]",
      `host = { required = true, label = ${tomlString(hostLabel)}, description = ${tomlString(hostDesc)} }`,
      "",
      "[env]",
      'GIT_TOKEN = "{{virtual_key}}"',
      "",
      "[[git]]",
      'host = "{{host}}"',
      "rewrite_from = [",
      '    "git@{{host}}:",',
      '    "ssh://git@{{host}}/",',
      "]",
      'username = "x-access-token"',
      "",
      "[[inject]]",
      `id = ${tomlString(`${id}-api-bearer`)}`,
      'hosts = ["{{host}}"]',
      'mode = "bearer"',
      'accept_schemes = ["Bearer", "token"]',
      'inject_scheme = "Bearer"',
      'secret = "token"',
      "",
      "[[inject]]",
      `id = ${tomlString(`${id}-git-basic`)}`,
      'hosts = ["{{host}}"]',
      'mode = "basic"',
      'username = "x-access-token"',
      'secret = "token"',
      "",
      "[[presets.readonly]]",
      'effect = "allow"',
      'methods = ["GET", "HEAD"]',
      'hosts = ["{{host}}"]',
      'paths = ["/api/v1/**", "/api/v4/**"]',
      "",
      "[[presets.readonly]]",
      'effect = "allow"',
      'methods = ["GET", "POST"]',
      'hosts = ["{{host}}"]',
      'paths = ["/*/*/info/refs", "/*/*/git-upload-pack"]',
      "",
      "[[presets.full]]",
      'effect = "allow"',
      'methods = ["*"]',
      'hosts = ["{{host}}"]',
      'paths = ["/**"]',
      "",
    ].join("\n")
  }

  const id = editingId || "custom-header-api"
  return [
    `id = ${tomlString(id)}`,
    'name = "Custom Header API"',
    'icon = "webhook"',
    'version = "1.0.0"',
    'description = "API authenticated via custom HTTP header"',
    "allow_multiple = true",
    "",
    "[virtual_key]",
    'format = "random"',
    'prefix = "cx_vk_"',
    "length = 32",
    'charset = "alnum"',
    "",
    "[params]",
    `host = { required = true, label = ${tomlString(hostLabel)}, description = ${tomlString(hostDesc)} }`,
    "",
    "[env]",
    'SERVICE_API_KEY = "{{virtual_key}}"',
    "",
    "[[inject]]",
    `id = ${tomlString(`${id}-api-header`)}`,
    'hosts = ["{{host}}"]',
    'mode = "header"',
    'header = "X-API-Key"',
    'inject_scheme = ""',
    'secret = "token"',
    "",
    "[[presets.readonly]]",
    'effect = "allow"',
    'methods = ["GET", "HEAD"]',
    'hosts = ["{{host}}"]',
    'paths = ["/**"]',
    "",
    "[[presets.full]]",
    'effect = "allow"',
    'methods = ["*"]',
    'hosts = ["{{host}}"]',
    'paths = ["/**"]',
    "",
  ].join("\n")
}

// --- Lightweight TOML subset parser for round-tripping Visual Builder <-> TOML ---

type TomlObj = Record<string, unknown>

function stripCommentsAndSplitStatements(raw: string): string[] {
  const statements: string[] = []
  let current = ""
  let inDouble = false
  let inSingle = false
  let escaped = false
  let bracketDepth = 0
  let braceDepth = 0

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]

    if (inDouble) {
      current += ch
      if (escaped) {
        escaped = false
      } else if (ch === "\\") {
        escaped = true
      } else if (ch === '"') {
        inDouble = false
      }
      continue
    }

    if (inSingle) {
      current += ch
      if (ch === "'") {
        inSingle = false
      }
      continue
    }

    if (ch === '"') {
      inDouble = true
      current += ch
      continue
    }
    if (ch === "'") {
      inSingle = true
      current += ch
      continue
    }
    if (ch === "#") {
      while (i < raw.length && raw[i] !== "\n") i += 1
      if (bracketDepth === 0 && braceDepth === 0 && current.trim()) {
        statements.push(current.trim())
        current = ""
      } else if (bracketDepth > 0 || braceDepth > 0) {
        current += "\n"
      }
      continue
    }

    if (ch === "[") bracketDepth += 1
    else if (ch === "]") bracketDepth = Math.max(0, bracketDepth - 1)
    else if (ch === "{") braceDepth += 1
    else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1)

    if ((ch === "\n" || ch === "\r") && bracketDepth === 0 && braceDepth === 0) {
      if (current.trim()) {
        statements.push(current.trim())
        current = ""
      }
      continue
    }

    current += ch
  }

  if (current.trim()) {
    statements.push(current.trim())
  }
  return statements
}

function parseDottedKey(raw: string): string[] {
  const parts: string[] = []
  let i = 0
  while (i < raw.length) {
    while (i < raw.length && /\s/.test(raw[i])) i += 1
    if (i >= raw.length) break
    if (raw[i] === '"' || raw[i] === "'") {
      const [val, next] = parseTomlStringToken(raw, i)
      parts.push(val)
      i = next
    } else {
      const start = i
      while (i < raw.length && raw[i] !== "." && !/\s/.test(raw[i])) i += 1
      parts.push(raw.slice(start, i))
    }
    while (i < raw.length && /\s/.test(raw[i])) i += 1
    if (raw[i] === ".") i += 1
  }
  return parts
}

function parseTomlStringToken(src: string, start: number): [string, number] {
  const quote = src[start]
  if (quote === "'") {
    const end = src.indexOf("'", start + 1)
    if (end === -1) throw new Error("Unterminated string")
    return [src.slice(start + 1, end), end + 1]
  }
  let out = ""
  let i = start + 1
  while (i < src.length) {
    const ch = src[i]
    if (ch === '"') return [out, i + 1]
    if (ch === "\\") {
      i += 1
      const esc = src[i]
      if (esc === "n") out += "\n"
      else if (esc === "r") out += "\r"
      else if (esc === "t") out += "\t"
      else if (esc === "b") out += "\b"
      else if (esc === "f") out += "\f"
      else if (esc === "u" && i + 4 < src.length) {
        out += String.fromCharCode(Number.parseInt(src.slice(i + 1, i + 5), 16))
        i += 4
      } else {
        out += esc ?? ""
      }
      i += 1
      continue
    }
    out += ch
    i += 1
  }
  throw new Error("Unterminated string")
}

function splitTopLevelCommas(src: string): string[] {
  const items: string[] = []
  let cur = ""
  let inDouble = false
  let inSingle = false
  let escaped = false
  let depth = 0

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i]
    if (inDouble) {
      cur += ch
      if (escaped) escaped = false
      else if (ch === "\\") escaped = true
      else if (ch === '"') inDouble = false
      continue
    }
    if (inSingle) {
      cur += ch
      if (ch === "'") inSingle = false
      continue
    }
    if (ch === '"') {
      inDouble = true
      cur += ch
      continue
    }
    if (ch === "'") {
      inSingle = true
      cur += ch
      continue
    }
    if (ch === "[" || ch === "{") depth += 1
    else if (ch === "]" || ch === "}") depth -= 1

    if (ch === "," && depth === 0) {
      if (cur.trim()) items.push(cur.trim())
      cur = ""
      continue
    }
    cur += ch
  }
  if (cur.trim()) items.push(cur.trim())
  return items
}

function findTopLevelEquals(stmt: string): number {
  let inDouble = false
  let inSingle = false
  let escaped = false
  for (let i = 0; i < stmt.length; i += 1) {
    const ch = stmt[i]
    if (inDouble) {
      if (escaped) escaped = false
      else if (ch === "\\") escaped = true
      else if (ch === '"') inDouble = false
      continue
    }
    if (inSingle) {
      if (ch === "'") inSingle = false
      continue
    }
    if (ch === '"') inDouble = true
    else if (ch === "'") inSingle = true
    else if (ch === "=") return i
  }
  return -1
}

function parseTomlValue(raw: string): unknown {
  const v = raw.trim()
  if (v === "true") return true
  if (v === "false") return false
  if (v.startsWith('"') || v.startsWith("'")) {
    const [parsed] = parseTomlStringToken(v, 0)
    return parsed
  }
  if (v.startsWith("[") && v.endsWith("]")) {
    const inner = v.slice(1, -1).trim()
    if (!inner) return []
    return splitTopLevelCommas(inner).map((item) => parseTomlValue(item))
  }
  if (v.startsWith("{") && v.endsWith("}")) {
    const inner = v.slice(1, -1).trim()
    const obj: TomlObj = {}
    if (!inner) return obj
    for (const pair of splitTopLevelCommas(inner)) {
      const eq = findTopLevelEquals(pair)
      if (eq === -1) throw new Error("Invalid inline table entry")
      const keys = parseDottedKey(pair.slice(0, eq))
      const val = parseTomlValue(pair.slice(eq + 1))
      if (keys.length === 1) obj[keys[0]] = val
    }
    return obj
  }
  if (/^-?\d+(\.\d+)?$/.test(v)) {
    return Number(v)
  }
  throw new Error(`Unsupported TOML value: ${v}`)
}

function parseSimpleToml(raw: string): TomlObj | null {
  try {
    const root: TomlObj = {}
    let current: TomlObj = root
    const statements = stripCommentsAndSplitStatements(raw)

    for (const stmt of statements) {
      if (stmt.startsWith("[[") && stmt.endsWith("]]")) {
        const path = parseDottedKey(stmt.slice(2, -2))
        if (path.length === 0) return null
        let cursor = root
        for (let i = 0; i < path.length - 1; i += 1) {
          const seg = path[i]
          if (!cursor[seg] || typeof cursor[seg] !== "object") {
            cursor[seg] = {}
          }
          cursor = cursor[seg] as TomlObj
        }
        const leaf = path[path.length - 1]
        if (!Array.isArray(cursor[leaf])) {
          cursor[leaf] = []
        }
        const nextObj: TomlObj = {}
        ;(cursor[leaf] as TomlObj[]).push(nextObj)
        current = nextObj
      } else if (stmt.startsWith("[") && stmt.endsWith("]")) {
        const path = parseDottedKey(stmt.slice(1, -1))
        if (path.length === 0) return null
        let cursor = root
        for (const seg of path) {
          if (!cursor[seg] || typeof cursor[seg] !== "object") {
            cursor[seg] = {}
          }
          cursor = cursor[seg] as TomlObj
        }
        current = cursor
      } else {
        const eq = findTopLevelEquals(stmt)
        if (eq === -1) return null
        const keys = parseDottedKey(stmt.slice(0, eq))
        if (keys.length === 0) return null
        const val = parseTomlValue(stmt.slice(eq + 1))
        let cursor = current
        for (let i = 0; i < keys.length - 1; i += 1) {
          const seg = keys[i]
          if (!cursor[seg] || typeof cursor[seg] !== "object") {
            cursor[seg] = {}
          }
          cursor = cursor[seg] as TomlObj
        }
        cursor[keys[keys.length - 1]] = val
      }
    }
    return root
  } catch {
    return null
  }
}

export interface ParsedBuilderResult {
  builder: CustomProviderBuilderState
  lossy: boolean
}

export function parseTomlToBuilder(raw: string): ParsedBuilderResult | null {
  const doc = parseSimpleToml(raw)
  if (!doc) return null

  const defaults = createDefaultBuilderState()
  let lossy = false

  const id = typeof doc.id === "string" ? doc.id : ""
  const name = typeof doc.name === "string" ? doc.name : ""
  const description =
    typeof doc.description === "string" ? doc.description : ""
  const icon = typeof doc.icon === "string" ? doc.icon : "globe"
  const version = typeof doc.version === "string" ? doc.version : "1.0.0"
  const allowMultiple =
    typeof doc.allow_multiple === "boolean" ? doc.allow_multiple : false

  if (
    (Array.isArray(doc.http_passthrough_hosts) &&
      doc.http_passthrough_hosts.length > 0) ||
    (Array.isArray(doc.mcp) && doc.mcp.length > 0) ||
    (Array.isArray(doc.files) && doc.files.length > 0) ||
    typeof doc.fallback === "string"
  ) {
    lossy = true
  }

  const vk = (doc.virtual_key as TomlObj | undefined) ?? {}
  const vkFormat =
    vk.format === "hex" || vk.format === "base64url" || vk.format === "uuid"
      ? vk.format
      : "random"
  const vkPrefix = typeof vk.prefix === "string" ? vk.prefix : "cx_vk_"
  const vkLength = typeof vk.length === "number" ? vk.length : 32
  const vkCharset =
    vk.charset === "lower_alnum" ||
    vk.charset === "upper_alnum" ||
    vk.charset === "hex_lower" ||
    vk.charset === "hex_upper"
      ? vk.charset
      : "alnum"
  if (typeof vk.suffix === "string" && vk.suffix.length > 0) {
    lossy = true
  }

  const paramsObj = (doc.params as TomlObj | undefined) ?? {}
  const paramKeys = Object.keys(paramsObj)
  let hostMode: HostMode = paramKeys.includes("host") ? "param" : "fixed"
  let hostParamDefault = ""
  if (hostMode === "param") {
    const hostSpec = paramsObj.host
    if (typeof hostSpec === "string") {
      hostParamDefault = hostSpec
    } else if (hostSpec && typeof hostSpec === "object") {
      const specObj = hostSpec as TomlObj
      if (typeof specObj.default === "string") {
        hostParamDefault = specObj.default
      }
    }
  }
  if (paramKeys.some((k) => k !== "host")) {
    lossy = true
  }

  const envObj = (doc.env as TomlObj | undefined) ?? {}
  const envVars: string[] = []
  for (const [k, v] of Object.entries(envObj)) {
    if (v === "{{virtual_key}}" && ENV_VAR_RE.test(k)) {
      envVars.push(k)
    } else {
      lossy = true
    }
  }

  const injectList = Array.isArray(doc.inject)
    ? (doc.inject as TomlObj[])
    : []
  const apiRules = injectList.filter(
    (item) => item.mode === "bearer" || item.mode === "header"
  )
  const basicRules = injectList.filter((item) => item.mode === "basic")

  if (apiRules.length > 1 || basicRules.length > 1) {
    lossy = true
  }
  if (
    injectList.some(
      (item) =>
        (typeof item.secret === "string" && item.secret !== "token") ||
        (Array.isArray(item.schemes) &&
          (item.schemes.length !== 1 || item.schemes[0] !== "https")) ||
        typeof item.expected_username === "string"
    )
  ) {
    lossy = true
  }

  if (
    injectList.some(
      (item) =>
        (typeof item.mode === "string" &&
          !["bearer", "header", "basic"].includes(item.mode)) ||
        item.access_key_secret !== undefined ||
        item.session_token_secret !== undefined ||
        item.region !== undefined ||
        item.service !== undefined ||
        item.role_arn !== undefined ||
        item.query_param !== undefined ||
        item.path_prefix !== undefined
    )
  ) {
    lossy = true
  }

  let fixedHost = ""
  let enableApiInject = apiRules.length > 0
  let apiAuthMode: ApiAuthMode = defaults.apiAuthMode
  let acceptSchemes = defaults.acceptSchemes
  let injectScheme = defaults.injectScheme
  let headerName = defaults.headerName
  let headerPrefix = defaults.headerPrefix

  if (apiRules[0]) {
    const rule = apiRules[0]
    const hosts = Array.isArray(rule.hosts)
      ? rule.hosts.filter((h): h is string => typeof h === "string")
      : []
    if (hosts.length > 1) lossy = true
    if (hosts[0] && hosts[0] !== "{{host}}") {
      if (hostMode === "param") {
        lossy = true
      } else {
        fixedHost = hosts[0]
      }
    }
    if (rule.mode === "header") {
      apiAuthMode = "header"
      headerName = typeof rule.header === "string" ? rule.header : "X-API-Key"
      headerPrefix =
        typeof rule.inject_scheme === "string" ? rule.inject_scheme : ""
    } else {
      apiAuthMode = "bearer"
      const acc = Array.isArray(rule.accept_schemes)
        ? rule.accept_schemes.filter((s): s is string => typeof s === "string")
        : ["Bearer"]
      acceptSchemes = acc.join(", ") || "Bearer"
      injectScheme =
        typeof rule.inject_scheme === "string" ? rule.inject_scheme : "Bearer"
      if (typeof rule.header === "string" && rule.header !== "Authorization") {
        lossy = true
      }
    }
  }

  const gitList = Array.isArray(doc.git) ? (doc.git as TomlObj[]) : []
  if (gitList.length > 1) lossy = true
  const enableGit = gitList.length > 0 || basicRules.length > 0
  let gitUsername = defaults.gitUsername
  let gitRewritePatterns = defaults.gitRewritePatterns

  if (gitList[0]) {
    const g = gitList[0]
    if (typeof g.host === "string" && g.host !== "{{host}}" && !fixedHost) {
      fixedHost = g.host
    }
    if (typeof g.username === "string" && g.username.trim()) {
      gitUsername = g.username
    }
    if (Array.isArray(g.rewrite_from)) {
      const rw = g.rewrite_from.filter((s): s is string => typeof s === "string")
      if (rw.length > 0) {
        gitRewritePatterns = rw.join("\n")
      }
    }
  } else if (basicRules[0]) {
    const b = basicRules[0]
    if (typeof b.username === "string" && b.username.trim()) {
      gitUsername = b.username
    }
    const bHosts = Array.isArray(b.hosts)
      ? b.hosts.filter((h): h is string => typeof h === "string")
      : []
    if (bHosts[0] && bHosts[0] !== "{{host}}" && !fixedHost) {
      fixedHost = bHosts[0]
    }
    if (gitList.length === 0) lossy = true
  }

  if (hostMode === "fixed" && !fixedHost) {
    fixedHost = ""
  }

  const pt = (doc.passthrough as TomlObj | undefined) ?? {}
  const ptHosts = Array.isArray(pt.hosts)
    ? pt.hosts.filter((h): h is string => typeof h === "string")
    : []
  const ptPorts = Array.isArray(pt.ports)
    ? pt.ports.filter((p): p is number => typeof p === "number")
    : []
  if (ptPorts.length > 0 && (ptPorts.length !== 1 || ptPorts[0] !== 443)) {
    lossy = true
  }

  const presetsObj = (doc.presets as TomlObj | undefined) ?? {}
  const presetKeys = Object.keys(presetsObj)
  if (presetKeys.some((k) => k !== "readonly" && k !== "full")) {
    lossy = true
  }

  // Check if readonly/full presets diverge from builder's auto-generated presets
  const expectedHost = hostMode === "param" ? "{{host}}" : fixedHost || "api.example.com"
  const expectedReadonly: Array<{
    effect: string
    methods: string[]
    hosts: string[]
    paths: string[]
  }> = []
  if (enableApiInject || !enableGit) {
    expectedReadonly.push({
      effect: "allow",
      methods: ["GET", "HEAD"],
      hosts: [expectedHost],
      paths: ["/**"],
    })
  }
  if (enableGit) {
    expectedReadonly.push({
      effect: "allow",
      methods: ["GET", "POST"],
      hosts: [expectedHost],
      paths: ["/*/*/info/refs", "/*/*/git-upload-pack"],
    })
  }
  const expectedFull = [
    {
      effect: "allow",
      methods: ["*"],
      hosts: [expectedHost],
      paths: ["/**"],
    },
  ]

  if (
    Object.values(presetsObj).some(
      (rules) =>
        Array.isArray(rules) &&
        rules.some((r) => ((r ?? {}) as TomlObj).aws_actions !== undefined)
    )
  ) {
    lossy = true
  }

  const normRules = (val: unknown) => {
    if (!Array.isArray(val)) return []
    return val.map((r) => {
      const obj = (r ?? {}) as TomlObj
      return {
        effect: obj.effect ?? "",
        methods: Array.isArray(obj.methods) ? obj.methods : ["*"],
        hosts: Array.isArray(obj.hosts) ? obj.hosts : [],
        paths: Array.isArray(obj.paths) ? obj.paths : ["/**"],
      }
    })
  }

  if (
    JSON.stringify(normRules(presetsObj.readonly)) !==
      JSON.stringify(expectedReadonly) ||
    JSON.stringify(normRules(presetsObj.full)) !== JSON.stringify(expectedFull)
  ) {
    lossy = true
  }

  return {
    builder: {
      id,
      name,
      description,
      icon,
      version,
      allowMultiple,
      vkFormat,
      vkPrefix,
      vkLength,
      vkCharset,
      hostMode,
      hostParamDefault,
      fixedHost,
      envVars,
      enableApiInject,
      apiAuthMode,
      acceptSchemes,
      injectScheme,
      headerName,
      headerPrefix,
      enableGit,
      gitUsername,
      gitRewritePatterns,
      passthroughHosts: ptHosts.join("\n"),
    },
    lossy,
  }
}

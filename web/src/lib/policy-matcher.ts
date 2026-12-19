import type { PolicyRule } from "@/lib/api"
import { getCurrentLocale, translate, type Locale } from "@/lib/i18n"

/**
 * Mirrors `cx_protocol::host_matches_pattern`:
 * Exact hostname or single-level leftmost wildcard (`*.example.com`).
 */
export function hostMatchesPattern(host: string, pattern: string): boolean {
  const hostLc = host.trim().replace(/\.+$/, "").toLowerCase()
  const pat = pattern.trim().replace(/\.+$/, "").toLowerCase()
  if (pat === "*") return true
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(2)
    if (!suffix) return false
    if (hostLc.endsWith(suffix)) {
      const prefix = hostLc.slice(0, hostLc.length - suffix.length)
      return prefix.endsWith(".") && prefix.length > 1
    }
    return false
  }
  return hostLc === pat
}

function globMatchesWithStar(
  value: string,
  pattern: string,
  singleStar: string
): boolean {
  let regex = "^"
  let i = 0
  while (i < pattern.length) {
    const ch = pattern[i]
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        regex += ".*"
        i += 2
      } else {
        regex += singleStar
        i += 1
      }
    } else if (ch === "?") {
      regex += singleStar === ".*" ? "." : "[^/]"
      i += 1
    } else if (ch === "{") {
      const end = pattern.indexOf("}", i)
      if (end !== -1) {
        const alts = pattern
          .slice(i + 1, end)
          .split(",")
          .map((p) => p.replace(/[.+^$|()[\]\\]/g, "\\$&"))
        regex += `(?:${alts.join("|")})`
        i = end + 1
      } else {
        regex += "\\{"
        i += 1
      }
    } else if (".+^$|()[]\\".includes(ch)) {
      regex += `\\${ch}`
      i += 1
    } else {
      regex += ch
      i += 1
    }
  }
  regex += "$"
  try {
    return new RegExp(regex).test(value)
  } catch {
    return false
  }
}

export function globMatchesValue(value: string, pattern: string): boolean {
  return globMatchesWithStar(value, pattern, ".*")
}

export function pathMatchesGlob(pathAndQuery: string, pattern: string): boolean {
  const pathOnly = pathAndQuery.split("?")[0] || "/"
  return globMatchesWithStar(pathOnly, pattern, "[^/]*")
}

export interface PolicySimulationInput {
  method: string
  host: string
  path: string
  mcpMethod?: string
  mcpTool?: string
}

export interface PolicySimulationResult {
  decision: "allow" | "deny"
  source: "preset" | "custom" | "default_deny"
  matchedIndex: number | null
  matchedRule: PolicyRule | null
  reason: string
}

function ruleMatches(
  rule: PolicyRule,
  methodUp: string,
  hostLc: string,
  pathOnly: string
): boolean {
  const methodOk =
    rule.methods.length === 0 ||
    rule.methods.some((m) => m === "*" || m.toUpperCase() === methodUp)
  if (!methodOk) return false

  const hostOk =
    rule.hosts.length === 0 ||
    rule.hosts.some((h) => h === "*" || hostMatchesPattern(hostLc, h))
  if (!hostOk) return false

  const pathOk =
    rule.paths.length === 0 ||
    rule.paths.some((p) => pathMatchesGlob(pathOnly, p))
  return pathOk
}

/**
 * Mirrors `cx_plugin::CompiledPolicy::evaluate` against preset + custom rules:
 * Explicit Deny wins immediately; otherwise at least one Allow must match; else default deny.
 */
function isMcpConstrained(rule: PolicyRule): boolean {
  return (rule.mcp_methods?.length ?? 0) > 0 || (rule.mcp_tools?.length ?? 0) > 0
}

function ruleMatchesMcp(
  rule: PolicyRule,
  mcpMethod: string,
  mcpTool: string | null
): boolean {
  if (!isMcpConstrained(rule)) return true
  const mcpMethods = rule.mcp_methods ?? []
  const mcpTools = rule.mcp_tools ?? []
  const methodOk =
    mcpMethods.length === 0
      ? mcpMethod === "tools/call"
      : mcpMethods.some((m) => globMatchesValue(mcpMethod, m))
  if (!methodOk) return false
  if (mcpTools.length === 0) return true
  return (
    mcpMethod === "tools/call" &&
    mcpTool !== null &&
    mcpTools.some((t) => globMatchesValue(mcpTool, t))
  )
}

export function simulatePlatformPolicy(
  presetName: string | null,
  presetRules: PolicyRule[],
  customRules: PolicyRule[],
  input: PolicySimulationInput,
  locale: Locale = getCurrentLocale()
): PolicySimulationResult {
  const methodUp = input.method.trim().toUpperCase() || "GET"
  const hostLc = input.host.trim().replace(/\.+$/, "").toLowerCase()
  const pathOnly = (input.path.trim() || "/").split("?")[0] || "/"
  const cleanMcpMethod = input.mcpMethod?.trim() ?? ""
  const cleanMcpTool = input.mcpTool?.trim() ?? ""
  const hasMcp = cleanMcpMethod !== "" || cleanMcpTool !== ""
  const effMcpMethod = cleanMcpMethod || "tools/call"
  const effMcpTool =
    effMcpMethod === "tools/call" && cleanMcpTool !== "" ? cleanMcpTool : null

  const httpMatched: Array<{
    source: "preset" | "custom"
    idx: number
    rule: PolicyRule
  }> = []

  for (let idx = 0; idx < presetRules.length; idx++) {
    const rule = presetRules[idx]
    if (ruleMatches(rule, methodUp, hostLc, pathOnly)) {
      httpMatched.push({ source: "preset", idx, rule })
    }
  }
  for (let idx = 0; idx < customRules.length; idx++) {
    const rule = customRules[idx]
    if (ruleMatches(rule, methodUp, hostLc, pathOnly)) {
      httpMatched.push({ source: "custom", idx, rule })
    }
  }

  const formatDeny = (entry: {
    source: "preset" | "custom"
    idx: number
    rule: PolicyRule
  }): PolicySimulationResult => ({
    decision: "deny",
    source: entry.source,
    matchedIndex: entry.idx,
    matchedRule: entry.rule,
    reason:
      entry.source === "preset"
        ? translate(locale, "sim.reasonPresetDeny", {
            preset: presetName ?? "",
            index: entry.idx + 1,
          })
        : translate(locale, "sim.reasonCustomDeny", {
            index: entry.idx + 1,
          }),
  })

  const formatAllow = (entry: {
    source: "preset" | "custom"
    idx: number
    rule: PolicyRule
  }): PolicySimulationResult => ({
    decision: "allow",
    source: entry.source,
    matchedIndex: entry.idx,
    matchedRule: entry.rule,
    reason:
      entry.source === "preset"
        ? translate(locale, "sim.reasonPresetAllow", {
            preset: presetName ?? "",
            index: entry.idx + 1,
          })
        : translate(locale, "sim.reasonCustomAllow", {
            index: entry.idx + 1,
          }),
  })

  const pureDeny = httpMatched.find(
    (entry) => entry.rule.effect === "deny" && !isMcpConstrained(entry.rule)
  )
  if (pureDeny) return formatDeny(pureDeny)

  if (!httpMatched.some((entry) => entry.rule.effect === "allow")) {
    return {
      decision: "deny",
      source: "default_deny",
      matchedIndex: null,
      matchedRule: null,
      reason: translate(locale, "sim.reasonDefaultDeny"),
    }
  }

  if (hasMcp) {
    const mcpDeny = httpMatched.find(
      (entry) =>
        entry.rule.effect === "deny" &&
        ruleMatchesMcp(entry.rule, effMcpMethod, effMcpTool)
    )
    if (mcpDeny) return formatDeny(mcpDeny)

    const mcpAllow = httpMatched.find(
      (entry) =>
        entry.rule.effect === "allow" &&
        ruleMatchesMcp(entry.rule, effMcpMethod, effMcpTool)
    )
    if (mcpAllow) return formatAllow(mcpAllow)
  } else {
    const mcpDeny = httpMatched.find(
      (entry) => entry.rule.effect === "deny" && isMcpConstrained(entry.rule)
    )
    if (
      mcpDeny &&
      methodUp !== "GET" &&
      methodUp !== "HEAD" &&
      methodUp !== "DELETE" &&
      methodUp !== "OPTIONS"
    ) {
      return formatDeny(mcpDeny)
    }

    const pureAllow = httpMatched.find(
      (entry) => entry.rule.effect === "allow" && !isMcpConstrained(entry.rule)
    )
    if (pureAllow) return formatAllow(pureAllow)
  }

  return {
    decision: "deny",
    source: "default_deny",
    matchedIndex: null,
    matchedRule: null,
    reason: translate(locale, "sim.reasonDefaultDeny"),
  }
}

export function describePolicyRule(
  rule: PolicyRule,
  locale: Locale = getCurrentLocale()
): string {
  const sep = locale === "zh-CN" ? "、" : ", "
  const action =
    rule.effect === "allow"
      ? translate(locale, "common.allow")
      : translate(locale, "common.deny")
  const methods =
    rule.methods.length === 0 || rule.methods.includes("*")
      ? translate(locale, "rule.descAnyMethod")
      : rule.methods.join(" / ")
  const hosts =
    rule.hosts.length === 0 || rule.hosts.includes("*")
      ? translate(locale, "rule.descAllHosts")
      : rule.hosts.join(sep)
  const paths =
    rule.paths.length === 0
      ? translate(locale, "rule.descAnyPath")
      : rule.paths.join(sep)
  const mcpParts: string[] = []
  if (rule.mcp_methods && rule.mcp_methods.length > 0) {
    mcpParts.push(`mcp:${rule.mcp_methods.join(sep)}`)
  }
  if (rule.mcp_tools && rule.mcp_tools.length > 0) {
    mcpParts.push(`tools:${rule.mcp_tools.join(sep)}`)
  }
  const base = `${action} ${methods} ${hosts} ${paths}`
  return mcpParts.length > 0 ? `${base} [${mcpParts.join(" · ")}]` : base
}

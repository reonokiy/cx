import { CheckCircle2, Plus, ShieldAlert } from "lucide-react"
import { useEffect, useMemo, useState } from "react"
import {
  Alert,
  AlertAction,
  AlertDescription,
} from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import type { PolicyRule } from "@/lib/api"
import { getDecisionBadgeProps } from "@/lib/format"
import { useI18n } from "@/lib/i18n"
import {
  simulatePlatformPolicy,
  type PolicySimulationResult,
} from "@/lib/policy-matcher"
import { cn } from "@/lib/utils"

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"] as const

export function PlatformSimulator({
  presetName,
  presetRules,
  customRules,
  defaultHost,
  initialMethod,
  initialHost,
  initialPath,
  initialMcpMethod,
  initialMcpTool,
  fromAudit = false,
  onResultChange,
  onCreateAllowRule,
}: {
  presetName: string | null
  presetRules: PolicyRule[]
  customRules: PolicyRule[]
  defaultHost: string
  initialMethod?: string
  initialHost?: string
  initialPath?: string
  initialMcpMethod?: string
  initialMcpTool?: string
  fromAudit?: boolean
  onResultChange?: (result: PolicySimulationResult) => void
  onCreateAllowRule?: (prefill: PolicyRule) => void
}) {
  const { locale, t } = useI18n()
  const [method, setMethod] = useState(
    initialMethod &&
      METHODS.includes(initialMethod.toUpperCase() as (typeof METHODS)[number])
      ? initialMethod.toUpperCase()
      : "GET"
  )
  const [host, setHost] = useState(initialHost || defaultHost)
  const [path, setPath] = useState(initialPath || "/")
  const [mcpMethod, setMcpMethod] = useState(initialMcpMethod || "")
  const [mcpTool, setMcpTool] = useState(initialMcpTool || "")

  useEffect(() => {
    setHost(initialHost || defaultHost)
  }, [defaultHost, initialHost])

  useEffect(() => {
    if (
      initialMethod &&
      METHODS.includes(initialMethod.toUpperCase() as (typeof METHODS)[number])
    ) {
      setMethod(initialMethod.toUpperCase())
    }
  }, [initialMethod])

  useEffect(() => {
    if (initialPath) {
      setPath(initialPath)
    }
  }, [initialPath])

  useEffect(() => {
    if (initialMcpMethod !== undefined) {
      setMcpMethod(initialMcpMethod)
    }
  }, [initialMcpMethod])

  useEffect(() => {
    if (initialMcpTool !== undefined) {
      setMcpTool(initialMcpTool)
    }
  }, [initialMcpTool])

  const result = useMemo(
    () =>
      simulatePlatformPolicy(
        presetName,
        presetRules,
        customRules,
        {
          method,
          host,
          path,
          mcpMethod,
          mcpTool,
        },
        locale
      ),
    [
      presetName,
      presetRules,
      customRules,
      method,
      host,
      path,
      mcpMethod,
      mcpTool,
      locale,
    ]
  )

  useEffect(() => {
    onResultChange?.(result)
  }, [result, onResultChange])

  const decisionBadge = getDecisionBadgeProps(result.decision)
  const canCreateAllow = result.decision === "deny" && Boolean(onCreateAllowRule)

  return (
    <div className="flex flex-col gap-3">
      {fromAudit && (
          <Badge variant="secondary" className="w-fit">
            {t("platforms.fromAuditSim")}
          </Badge>
        )}

        <ButtonGroup className="w-full">
          <Select value={method} onValueChange={setMethod}>
            <SelectTrigger
              id="sim-method"
              aria-label={t("sim.method")}
              className="w-24 shrink-0 font-mono text-xs sm:w-28"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {METHODS.map((m) => (
                  <SelectItem key={m} value={m} className="font-mono text-xs">
                    {m}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>

          <Input
            id="sim-host"
            aria-label={t("sim.host")}
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="api.github.com"
            className="font-mono text-xs"
          />

          <Input
            id="sim-path"
            aria-label={t("sim.path")}
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="/repos/example/internal/secret"
            className="font-mono text-xs"
          />
        </ButtonGroup>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <Input
            id="sim-mcp-method"
            aria-label={t("sim.mcpMethod")}
            value={mcpMethod}
            onChange={(e) => setMcpMethod(e.target.value)}
            placeholder={t("sim.mcpMethodPlaceholder")}
            className="font-mono text-xs"
          />
          <Input
            id="sim-mcp-tool"
            aria-label={t("sim.mcpTool")}
            value={mcpTool}
            onChange={(e) => setMcpTool(e.target.value)}
            placeholder={t("sim.mcpToolPlaceholder")}
            className="font-mono text-xs"
          />
        </div>

        <Alert
          variant={result.decision === "deny" ? "destructive" : "default"}
          className={cn(canCreateAllow && "pr-2.5 sm:pr-40")}
        >
          {result.decision === "allow" ? <CheckCircle2 /> : <ShieldAlert />}
          <AlertDescription className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant={decisionBadge.variant}>
              {decisionBadge.labelKey
                ? t(decisionBadge.labelKey)
                : result.decision}
            </Badge>
            <span>{result.reason}</span>
          </AlertDescription>
          {canCreateAllow && onCreateAllowRule && (
            <AlertAction className="static col-start-2 mt-2 sm:absolute sm:top-2 sm:right-2 sm:mt-0">
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => {
                  const cleanMcpMethod = mcpMethod.trim()
                  const cleanMcpTool = mcpTool.trim()
                  onCreateAllowRule({
                    effect: "allow",
                    methods: [method],
                    hosts: host.trim() ? [host.trim()] : [],
                    paths: [path.trim().split("?")[0] || "/"],
                    ...(cleanMcpMethod ? { mcp_methods: [cleanMcpMethod] } : {}),
                    ...(cleanMcpTool ? { mcp_tools: [cleanMcpTool] } : {}),
                  })
                }}
              >
                <Plus data-icon="inline-start" />
                {t("auditDetail.createAllowRule")}
              </Button>
            </AlertAction>
          )}
        </Alert>
    </div>
  )
}

import { zodResolver } from "@hookform/resolvers/zod"
import { Plus } from "lucide-react"
import { useEffect, useMemo } from "react"
import { useForm } from "react-hook-form"
import { z } from "zod"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupTextarea,
} from "@/components/ui/input-group"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import type { PolicyEffect, PolicyRule } from "@/lib/api"
import { useI18n } from "@/lib/i18n"

const HTTP_METHODS = [
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
] as const

function splitLines(raw: string): string[] {
  return raw
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
}

function normalizeMethods(raw?: string[]): string[] {
  return (raw ?? [])
    .map((m) => m.trim().toUpperCase())
    .filter((m) => m !== "" && m !== "*")
}

interface RuleFormValues {
  effect: "allow" | "deny"
  methods: string[]
  hostsText: string
  pathsText: string
  mcpMethodsText: string
  mcpToolsText: string
}

interface RuleEditorDialogProps {
  open: boolean
  rule?: PolicyRule
  isEditing?: boolean
  suggestedHosts?: string[]
  onOpenChange: (open: boolean) => void
  onSubmitRule: (rule: PolicyRule) => void
}

export function RuleEditorDialog({
  open,
  rule,
  isEditing,
  suggestedHosts = [],
  onOpenChange,
  onSubmitRule,
}: RuleEditorDialogProps) {
  const { t } = useI18n()

  const ruleFormSchema = useMemo(() => {
    const lineListSchema = z
      .string()
      .refine((val) => splitLines(val).length <= 100, t("rule.errMaxPatterns"))
      .refine(
        (val) => splitLines(val).every((item) => item.length <= 1024),
        t("rule.errMaxLen")
      )
    return z.object({
      effect: z.enum(["allow", "deny"]),
      methods: z.array(z.string()).max(100, t("rule.errMaxMethods")),
      hostsText: lineListSchema,
      pathsText: lineListSchema,
      mcpMethodsText: lineListSchema,
      mcpToolsText: lineListSchema,
    })
  }, [t])

  const form = useForm<RuleFormValues>({
    resolver: zodResolver(ruleFormSchema),
    defaultValues: {
      effect: rule?.effect ?? "deny",
      methods: normalizeMethods(rule?.methods),
      hostsText: rule?.hosts.join("\n") ?? "",
      pathsText: rule?.paths.join("\n") ?? "",
      mcpMethodsText: rule?.mcp_methods?.join("\n") ?? "",
      mcpToolsText: rule?.mcp_tools?.join("\n") ?? "",
    },
  })

  useEffect(() => {
    if (open) {
      form.reset({
        effect: rule?.effect ?? "deny",
        methods: normalizeMethods(rule?.methods),
        hostsText: rule?.hosts.join("\n") ?? "",
        pathsText: rule?.paths.join("\n") ?? "",
        mcpMethodsText: rule?.mcp_methods?.join("\n") ?? "",
        mcpToolsText: rule?.mcp_tools?.join("\n") ?? "",
      })
    }
  }, [open, rule, form])

  const effect = form.watch("effect")
  const methods = form.watch("methods")

  function handleMethodsChange(nextValues: string[]) {
    form.setValue("methods", nextValues, { shouldDirty: true })
  }

  function appendHost(value: string) {
    const existing = splitLines(form.getValues("hostsText"))
    if (existing.includes(value)) return
    form.setValue("hostsText", [...existing, value].join("\n"), {
      shouldDirty: true,
    })
  }

  function handleSave(values: RuleFormValues) {
    const mcpMethods = splitLines(values.mcpMethodsText)
    const mcpTools = splitLines(values.mcpToolsText)
    onSubmitRule({
      effect: values.effect as PolicyEffect,
      methods: normalizeMethods(values.methods),
      hosts: splitLines(values.hostsText),
      paths: splitLines(values.pathsText),
      ...(mcpMethods.length > 0 ? { mcp_methods: mcpMethods } : {}),
      ...(mcpTools.length > 0 ? { mcp_tools: mcpTools } : {}),
    })
    onOpenChange(false)
  }

  const hostsError = form.formState.errors.hostsText
  const pathsError = form.formState.errors.pathsText
  const mcpMethodsError = form.formState.errors.mcpMethodsText
  const mcpToolsError = form.formState.errors.mcpToolsText

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90dvh] flex-col overflow-hidden sm:max-w-xl">
        <DialogHeader className="shrink-0">
          <DialogTitle>
            {(isEditing ?? Boolean(rule))
              ? t("rule.editTitle")
              : t("rule.newTitle")}
          </DialogTitle>
          <DialogDescription className="sr-only">
            {t("rule.dialogDesc")}
          </DialogDescription>
        </DialogHeader>

        <form
          onSubmit={form.handleSubmit(handleSave)}
          className="flex min-h-0 flex-1 flex-col gap-4"
        >
          <ScrollArea className="-mx-4 [&>[data-slot=scroll-area-viewport]]:max-h-[calc(90dvh-11rem)]">
            <FieldGroup className="gap-4 px-4 py-1">
              {/* Effect Segmented Toggle */}
              <Field>
                <FieldTitle id="rule-effect-label">{t("rule.action")}</FieldTitle>
                <ToggleGroup
                  type="single"
                  variant="outline"
                  spacing={0}
                  aria-labelledby="rule-effect-label"
                  value={effect}
                  onValueChange={(value) => {
                    if (value === "allow" || value === "deny") {
                      form.setValue("effect", value, { shouldDirty: true })
                    }
                  }}
                >
                  <ToggleGroupItem value="deny">
                    {t("rule.denyLabel")}
                  </ToggleGroupItem>
                  <ToggleGroupItem value="allow">
                    {t("rule.allowLabel")}
                  </ToggleGroupItem>
                </ToggleGroup>
              </Field>

              {/* HTTP Methods ToggleGroup */}
              <Field>
                <FieldTitle id="rule-methods-label">
                  {t("rule.methods")}
                </FieldTitle>
                <ToggleGroup
                  type="multiple"
                  variant="outline"
                  size="sm"
                  spacing={1}
                  aria-labelledby="rule-methods-label"
                  value={methods}
                  onValueChange={handleMethodsChange}
                  className="flex-wrap justify-start"
                >
                  {HTTP_METHODS.map((method) => (
                    <ToggleGroupItem
                      key={method}
                      value={method}
                      className="font-mono text-xs"
                    >
                      {method}
                    </ToggleGroupItem>
                  ))}
                </ToggleGroup>
              </Field>

              {/* Target Hosts */}
              <Field data-invalid={Boolean(hostsError) || undefined}>
                <FieldLabel htmlFor="rule-hosts">{t("rule.hosts")}</FieldLabel>
                {suggestedHosts.length > 0 ? (
                  <InputGroup>
                    <InputGroupTextarea
                      id="rule-hosts"
                      rows={2}
                      aria-invalid={Boolean(hostsError) || undefined}
                      className="font-mono text-xs"
                      placeholder="api.github.com"
                      {...form.register("hostsText")}
                    />
                    <InputGroupAddon
                      align="block-end"
                      className="flex-wrap gap-1 border-t"
                    >
                      {suggestedHosts.map((host) => (
                        <InputGroupButton
                          key={host}
                          type="button"
                          size="xs"
                          variant="secondary"
                          className="font-mono text-xs"
                          onClick={() => appendHost(host)}
                        >
                          <Plus data-icon="inline-start" />
                          {host}
                        </InputGroupButton>
                      ))}
                    </InputGroupAddon>
                  </InputGroup>
                ) : (
                  <Textarea
                    id="rule-hosts"
                    rows={2}
                    aria-invalid={Boolean(hostsError) || undefined}
                    className="font-mono text-xs"
                    placeholder="api.github.com"
                    {...form.register("hostsText")}
                  />
                )}
                {hostsError && <FieldError errors={[hostsError]} />}
              </Field>

              {/* Path Globs */}
              <Field data-invalid={Boolean(pathsError) || undefined}>
                <FieldLabel htmlFor="rule-paths">{t("rule.paths")}</FieldLabel>
                <Textarea
                  id="rule-paths"
                  rows={2}
                  aria-invalid={Boolean(pathsError) || undefined}
                  className="font-mono text-xs"
                  placeholder="/repos/**"
                  {...form.register("pathsText")}
                />
                {pathsError && <FieldError errors={[pathsError]} />}
              </Field>

              {/* Optional MCP Method Globs */}
              <Field data-invalid={Boolean(mcpMethodsError) || undefined}>
                <FieldLabel htmlFor="rule-mcp-methods">
                  {t("rule.mcpMethods")}
                </FieldLabel>
                <Textarea
                  id="rule-mcp-methods"
                  rows={2}
                  aria-invalid={Boolean(mcpMethodsError) || undefined}
                  className="font-mono text-xs"
                  placeholder={"initialize\nnotifications/*\ntools/list\ntools/call"}
                  {...form.register("mcpMethodsText")}
                />
                <FieldDescription className="text-xs">
                  {t("rule.mcpMethodsHint")}
                </FieldDescription>
                {mcpMethodsError && <FieldError errors={[mcpMethodsError]} />}
              </Field>

              {/* Optional MCP Tool Globs */}
              <Field data-invalid={Boolean(mcpToolsError) || undefined}>
                <FieldLabel htmlFor="rule-mcp-tools">
                  {t("rule.mcpTools")}
                </FieldLabel>
                <Textarea
                  id="rule-mcp-tools"
                  rows={2}
                  aria-invalid={Boolean(mcpToolsError) || undefined}
                  className="font-mono text-xs"
                  placeholder={"read_*\nget_status"}
                  {...form.register("mcpToolsText")}
                />
                <FieldDescription className="text-xs">
                  {t("rule.mcpToolsHint")}
                </FieldDescription>
                {mcpToolsError && <FieldError errors={[mcpToolsError]} />}
              </Field>
            </FieldGroup>
          </ScrollArea>

          <DialogFooter className="shrink-0">
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button type="submit">{t("rule.applyDraft")}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

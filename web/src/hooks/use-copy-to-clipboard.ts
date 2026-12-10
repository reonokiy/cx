import { useCallback, useEffect, useRef, useState } from "react"
import { toast } from "sonner"
import { getCurrentLocale, translate } from "@/lib/i18n"

export interface CopyToClipboardOptions {
  /** Optional key to distinguish multiple copy controls sharing one hook instance. */
  key?: string
  /**
   * Optional sonner toast feedback:
   * - `string`: show `toast.success(toast)` (and `errorToast` / localized error on failure)
   * - `true`: show localized `common.copiedToast` / `common.copyFailed`
   * - `false` or omitted: no toast (caller-controlled)
   */
  toast?: string | boolean
  /** Custom error toast message when `toast` is enabled and copy fails. */
  errorToast?: string
}

export interface UseCopyToClipboardReturn {
  copied: boolean
  copiedKey: string | null
  copy: (text: string, options?: CopyToClipboardOptions) => Promise<boolean>
}

async function writeTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // Fall through to legacy textarea fallback (e.g. non-HTTPS or focus restrictions).
    }
  }

  if (typeof document === "undefined") return false

  const textarea = document.createElement("textarea")
  textarea.value = text
  textarea.setAttribute("readonly", "")
  textarea.style.position = "fixed"
  textarea.style.top = "-9999px"
  textarea.style.left = "-9999px"
  textarea.style.opacity = "0"
  document.body.appendChild(textarea)
  textarea.focus()
  textarea.select()

  try {
    return document.execCommand("copy")
  } catch {
    return false
  } finally {
    textarea.remove()
  }
}

export function useCopyToClipboard(
  timeoutMs = 1500
): UseCopyToClipboardReturn {
  const [copied, setCopied] = useState(false)
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
    }
  }, [])

  const copy = useCallback(
    async (
      text: string,
      options?: CopyToClipboardOptions
    ): Promise<boolean> => {
      const ok = await writeTextToClipboard(text)

      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
        timerRef.current = null
      }

      if (ok) {
        setCopied(true)
        setCopiedKey(options?.key ?? null)
        if (options?.toast) {
          toast.success(
            typeof options.toast === "string"
              ? options.toast
              : translate(getCurrentLocale(), "common.copiedToast")
          )
        }
        timerRef.current = window.setTimeout(() => {
          setCopied(false)
          setCopiedKey(null)
          timerRef.current = null
        }, timeoutMs)
        return true
      }

      setCopied(false)
      setCopiedKey(null)
      if (options?.toast || options?.errorToast) {
        toast.error(
          options.errorToast ??
            translate(getCurrentLocale(), "common.copyFailed")
        )
      }
      return false
    },
    [timeoutMs]
  )

  return { copied, copiedKey, copy }
}

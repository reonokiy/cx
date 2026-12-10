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
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { useI18n } from "@/lib/i18n"

type DiscardFn = () => void

interface UnsavedChangesContextValue {
  isDirty: boolean
  setDirty: (sourceId: string, dirty: boolean, onDiscard?: DiscardFn) => void
  clearAllDirty: () => void
  confirmIfDirty: (action: () => void) => void
}

const UnsavedChangesContext = createContext<UnsavedChangesContextValue | null>(
  null
)

export function UnsavedChangesProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n()
  const sourcesRef = useRef<Map<string, DiscardFn | undefined>>(new Map())
  const [isDirty, setIsDirty] = useState(false)
  const [pendingAction, setPendingAction] = useState<{
    run: () => void
  } | null>(null)

  const syncDirtyState = useCallback(() => {
    setIsDirty(sourcesRef.current.size > 0)
  }, [])

  const setDirty = useCallback(
    (sourceId: string, dirty: boolean, onDiscard?: DiscardFn) => {
      if (dirty) {
        sourcesRef.current.set(sourceId, onDiscard)
      } else {
        sourcesRef.current.delete(sourceId)
      }
      syncDirtyState()
    },
    [syncDirtyState]
  )

  const clearAllDirty = useCallback(() => {
    sourcesRef.current.clear()
    syncDirtyState()
  }, [syncDirtyState])

  const confirmIfDirty = useCallback((action: () => void) => {
    if (sourcesRef.current.size === 0) {
      action()
      return
    }
    setPendingAction({ run: action })
  }, [])

  useEffect(() => {
    if (!isDirty) return
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      e.returnValue = ""
    }
    window.addEventListener("beforeunload", onBeforeUnload)
    return () => {
      window.removeEventListener("beforeunload", onBeforeUnload)
    }
  }, [isDirty])

  const handleConfirmDiscard = useCallback(() => {
    const next = pendingAction
    const discarders = Array.from(sourcesRef.current.values())
    sourcesRef.current.clear()
    setIsDirty(false)
    setPendingAction(null)
    for (const discard of discarders) {
      discard?.()
    }
    next?.run()
  }, [pendingAction])

  const value = useMemo<UnsavedChangesContextValue>(
    () => ({
      isDirty,
      setDirty,
      clearAllDirty,
      confirmIfDirty,
    }),
    [isDirty, setDirty, clearAllDirty, confirmIfDirty]
  )

  return (
    <UnsavedChangesContext.Provider value={value}>
      {children}

      <AlertDialog
        open={Boolean(pendingAction)}
        onOpenChange={(open) => {
          if (!open) setPendingAction(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("unsaved.dialogTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("unsaved.dialogDesc")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>
              {t("unsaved.continueEditing")}
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={handleConfirmDiscard}
            >
              {t("unsaved.discardAndSwitch")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </UnsavedChangesContext.Provider>
  )
}

export function useUnsavedChanges(): UnsavedChangesContextValue {
  const ctx = useContext(UnsavedChangesContext)
  if (!ctx) {
    throw new Error(
      "useUnsavedChanges must be used within an UnsavedChangesProvider"
    )
  }
  return ctx
}

export function useUnsavedChangesGuard(
  sourceId: string,
  dirty: boolean,
  onDiscard?: DiscardFn
) {
  const { setDirty } = useUnsavedChanges()
  const onDiscardRef = useRef(onDiscard)
  onDiscardRef.current = onDiscard

  useEffect(() => {
    if (dirty) {
      setDirty(sourceId, true, () => onDiscardRef.current?.())
    } else {
      setDirty(sourceId, false)
    }
    return () => {
      setDirty(sourceId, false)
    }
  }, [sourceId, dirty, setDirty])
}

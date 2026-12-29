import { lazy, Suspense, useState } from "react"
import {
  CircleAlertIcon,
  DownloadIcon,
  RefreshCwIcon,
  RotateCwIcon,
  ShieldCheckIcon,
  XIcon,
} from "lucide-react"

import { cn } from "@/lib/utils"
import { useApp } from "@/store/app"
import { useUpdate } from "@/store/update"
import { MigrationNotice } from "@/components/migration-notice"
import { Alert, AlertDescription } from "@/components/ui/alert"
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
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"

const ReleaseNotes = lazy(() =>
  import("@/components/release-notes").then((m) => ({ default: m.ReleaseNotes }))
)

export function UpdateStatusCard({ onOpenPolicy }: { onOpenPolicy?: () => void }) {
  const versionInfo = useApp((s) => s.versionInfo)
  const snapshot = useUpdate((s) => s.snapshot)
  const blocked = useApp((s) => s.status?.upgrade_blocked)
  const checking = useUpdate((s) => s.checking)
  const applying = useUpdate((s) => s.applying)
  const dismissing = useUpdate((s) => s.dismissing)
  const check = useUpdate((s) => s.check)
  const apply = useUpdate((s) => s.apply)
  const dismiss = useUpdate((s) => s.dismiss)

  const [target, setTarget] = useState<{ version: string; pending: boolean } | null>(null)

  const state = snapshot?.state || "idle"
  const busy = state === "checking" || state === "downloading" || state === "applying"
  const currentVersion = snapshot?.current_version || versionInfo?.version || "--"
  const currentCommit = snapshot?.current_commit || versionInfo?.commit || ""
  const shortCommit = currentCommit && currentCommit !== "unknown" ? currentCommit.slice(0, 7) : ""

  const latest = snapshot?.latest_version || ""
  const hasUpdate = Boolean(snapshot?.has_update && latest)
  const verifiedUpToDate = state === "idle" && !hasUpdate && Boolean(snapshot?.last_check && !snapshot.error)
  const notes = snapshot?.release_notes || ""
  const progress = Math.min(100, Math.max(0, snapshot?.progress ?? snapshot?.download_progress ?? 0))
  const showProgress = busy || state === "ready"
  const error = state === "failed" ? snapshot?.error || "Update failed" : ""

  const statusLabel = (() => {
    switch (state) {
      case "checking":
        return "Checking for updates…"
      case "downloading":
        return `Downloading update (${Math.round(progress)}%)`
      case "ready":
        return "Downloaded & verified — ready to restart"
      case "applying":
        return "Applying update and restarting service…"
      case "failed":
        return "Last update attempt failed"
      default:
        if (hasUpdate && latest) return `Update available (${latest})`
        if (verifiedUpToDate) return "No newer release available"
        return "Not checked yet"
    }
  })()

  function handleConfirmApply() {
    if (target) void apply(target)
    setTarget(null)
  }

  return (
    <div className="flex flex-col gap-4">
      <MigrationNotice />
      <div className="flex flex-col gap-3 rounded-xl border bg-card p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 flex-col gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm font-semibold tabular-nums">{currentVersion}</span>
              {shortCommit && (
                <Badge variant="outline" className="font-mono text-xs">
                  {shortCommit}
                </Badge>
              )}
              {versionInfo?.update_channel && (
                <Badge variant="secondary" className="uppercase">
                  {versionInfo.update_channel}
                </Badge>
              )}
              {hasUpdate && latest && (
                <Badge variant="success" className="font-mono">
                  {state === "ready" ? "Staged" : "Latest"} · {latest}
                </Badge>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
              <ShieldCheckIcon className="size-3.5 shrink-0 text-primary" />
              <span
                className={cn(
                  state === "failed" && "text-destructive",
                  (busy || state === "ready") && "text-primary"
                )}
              >
                {statusLabel}
              </span>
              {versionInfo?.update_source && (
                <span>· Source: {versionInfo.update_source === "proxy" ? "Proxy" : "GitHub CDN"}</span>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {onOpenPolicy && (
              <Button variant="ghost" size="sm" onClick={onOpenPolicy}>
                Policy
              </Button>
            )}
            {state === "ready" && (
              <Button variant="ghost" size="sm" onClick={() => void dismiss()} disabled={busy || dismissing}>
                {dismissing ? <Spinner data-icon="inline-start" /> : <XIcon data-icon="inline-start" />}
                Dismiss
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={() => void check()} disabled={checking || busy || applying}>
              {checking ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
              Check now
            </Button>
            {(state === "ready" || hasUpdate) && (
              <Button size="sm" onClick={() => setTarget({ version: latest, pending: state === "ready" })} disabled={busy || checking || applying || Boolean(blocked)}>
                {applying ? (
                  <Spinner data-icon="inline-start" />
                ) : state === "ready" ? (
                  <RotateCwIcon data-icon="inline-start" />
                ) : (
                  <DownloadIcon data-icon="inline-start" />
                )}
                {state === "ready" ? "Restart & Apply" : "Update now"}
              </Button>
            )}
          </div>
        </div>

        {showProgress && (
          <div className="flex flex-col gap-1.5">
            <div className="relative h-2 overflow-hidden rounded-full bg-muted">
              <div
                className="relative h-full overflow-hidden rounded-full bg-primary transition-all duration-300"
                style={{ width: `${Math.max(4, progress)}%` }}
              >
                {busy && (
                  <div
                    aria-hidden
                    className="fx-progress-sheen absolute inset-y-0 left-0 w-1/2 bg-gradient-to-r from-transparent via-white/35 to-transparent"
                  />
                )}
              </div>
            </div>
            <div className="flex items-center justify-between text-xs text-muted-foreground tabular-nums">
              <span>
                {state === "applying"
                  ? "Restarting binary — page reloads automatically once ready…"
                  : state === "ready"
                    ? "SHA-256 verified — awaiting confirmation"
                    : state === "checking"
                      ? "Fetching release manifest…"
                      : "Downloading and verifying SHA256SUMS…"}
              </span>
              <span>{Math.round(progress)}%</span>
            </div>
          </div>
        )}

        {error && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
      </div>

      {notes && (
        <Suspense fallback={<Skeleton className="h-36 w-full rounded-xl" />}>
          <ReleaseNotes notes={notes} />
        </Suspense>
      )}

      <AlertDialog open={target !== null} onOpenChange={(open) => { if (!open) setTarget(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {target?.pending ? "Restart and apply update?" : "Download and install update?"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {target?.pending
                ? `WARP Proxies will replace its binary with ${target.version} and restart briefly. Active proxy connections will reset, and this page reloads automatically once the new version is healthy.`
                : `WARP Proxies will verify and download ${target?.version}. Stable upgrades restart automatically. Dev builds and switches from dev to stable wait for confirmation.`}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={handleConfirmApply}>
              {target?.pending ? "Restart & Apply" : "Continue"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

import { lazy, Suspense, useEffect } from "react"

import { useApp } from "@/store/app"
import { useUpdate } from "@/store/update"
import { AppSidebar } from "@/components/app-sidebar"
import { SiteHeader } from "@/components/site-header"
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar"
import { Skeleton } from "@/components/ui/skeleton"
import { Toaster } from "@/components/ui/sonner"
import { TooltipProvider } from "@/components/ui/tooltip"
import { LoginPage } from "@/pages/login"
import { OverviewPage } from "@/pages/overview"
import { AccountsPage } from "@/pages/accounts"
import { LogsPage } from "@/pages/logs"
import { SettingsPage } from "@/pages/settings"

const CommandPalette = lazy(() =>
  import("@/components/command-palette").then((m) => ({ default: m.CommandPalette }))
)
const UpdateDialog = lazy(() =>
  import("@/components/update-dialog").then((m) => ({ default: m.UpdateDialog }))
)

function DashboardShell() {
  const page = useApp((s) => s.page)
  const refreshInterval = useApp((s) => s.refreshInterval)
  const commandOpen = useApp((s) => s.commandOpen)
  const updateDialogOpen = useApp((s) => s.updateDialogOpen)

  useEffect(() => {
    const app = useApp.getState()
    const upd = useUpdate.getState()
    void app.refreshCore()
    void app.loadVersion()
    upd.startPolling()

    const onVisibility = () => {
      if (!document.hidden) {
        void useApp.getState().refreshCore(true, true)
        void useUpdate.getState().loadStatus(true)
      }
    }
    document.addEventListener("visibilitychange", onVisibility)

    const onKeyDown = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey
      if (mod && e.key.toLowerCase() === "k") {
        e.preventDefault()
        const cur = useApp.getState().commandOpen
        useApp.getState().setCommandOpen(!cur)
        return
      }
      if (mod && e.key === ",") {
        e.preventDefault()
        useApp.getState().openSettings("proxy")
      }
    }
    window.addEventListener("keydown", onKeyDown)

    return () => {
      upd.stopPolling()
      document.removeEventListener("visibilitychange", onVisibility)
      window.removeEventListener("keydown", onKeyDown)
    }
  }, [])

  useEffect(() => {
    if (refreshInterval <= 0) return
    const timer = setInterval(() => {
      if (!document.hidden) {
        void useApp.getState().refreshCore(true, true)
      }
    }, refreshInterval * 1000)
    return () => clearInterval(timer)
  }, [refreshInterval])

  return (
    <SidebarProvider className="h-svh overflow-hidden">
      <AppSidebar />
      <SidebarInset className="flex h-svh min-w-0 flex-col overflow-hidden">
        <SiteHeader />
        <main className="min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-7xl px-4 py-5 sm:px-6 md:py-6">
            {page === "overview" && <OverviewPage />}
            {page === "accounts" && <AccountsPage />}
            {page === "logs" && <LogsPage />}
            {page === "settings" && <SettingsPage />}
          </div>
        </main>
      </SidebarInset>

      {commandOpen && (
        <Suspense fallback={null}>
          <CommandPalette />
        </Suspense>
      )}
      {updateDialogOpen && (
        <Suspense fallback={null}>
          <UpdateDialog />
        </Suspense>
      )}
    </SidebarProvider>
  )
}

export default function App() {
  const authChecked = useApp((s) => s.authChecked)
  const authenticated = useApp((s) => s.authenticated)

  useEffect(() => {
    void useApp.getState().initAuth()
  }, [])

  return (
    <TooltipProvider>
      {!authChecked ? (
        <div className="flex min-h-svh items-center justify-center bg-background p-6">
          <div className="flex w-full max-w-sm flex-col gap-3">
            <Skeleton className="h-10 w-40" />
            <Skeleton className="h-32 w-full rounded-xl" />
          </div>
        </div>
      ) : authenticated ? (
        <DashboardShell />
      ) : (
        <LoginPage />
      )}
      <Toaster position="bottom-right" />
    </TooltipProvider>
  )
}

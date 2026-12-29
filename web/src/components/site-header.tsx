import { RefreshCwIcon, SearchIcon } from "lucide-react"

import { MOD_KEY } from "@/lib/keys"
import { cn } from "@/lib/utils"
import { useApp, type PageId } from "@/store/app"
import { useUpdate } from "@/store/update"
import { Button } from "@/components/ui/button"
import { Kbd, KbdGroup } from "@/components/ui/kbd"
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
import { SidebarTrigger } from "@/components/ui/sidebar"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { ModeToggle } from "@/components/mode-toggle"

const PAGE_META: Record<PageId, { group: string; title: string }> = {
  overview: { group: "Proxy Pool", title: "Overview" },
  accounts: { group: "Proxy Pool", title: "Accounts" },
  logs: { group: "Diagnostics", title: "Live Logs" },
  settings: { group: "System", title: "Settings" },
}

const REFRESH_ITEMS = [
  { value: "5", label: "5s" },
  { value: "10", label: "10s" },
  { value: "30", label: "30s" },
  { value: "60", label: "60s" },
  { value: "0", label: "Off" },
]

function getUpdateCapsule(
  snapshot: ReturnType<typeof useUpdate.getState>["snapshot"],
  fallbackVersion?: string
) {
  const state = snapshot?.state || "idle"
  switch (state) {
    case "checking":
      return { text: "Checking…", tone: "active" as const }
    case "downloading": {
      const pct = Math.round(snapshot?.progress ?? snapshot?.download_progress ?? 0)
      return { text: `Updating ${pct}%`, tone: "active" as const }
    }
    case "ready":
      return { text: `Ready · ${snapshot?.latest_version || "Update"}`, tone: "ready" as const }
    case "applying":
      return { text: "Restarting…", tone: "active" as const }
    case "failed":
      return { text: "Update failed", tone: "failed" as const }
    default:
      if (snapshot?.has_update && snapshot.latest_version) {
        return { text: `Update ${snapshot.latest_version}`, tone: "ready" as const }
      }
      return {
        text: snapshot?.current_version || fallbackVersion || "dev",
        tone: "idle" as const,
      }
  }
}

export function SiteHeader() {
  const page = useApp((s) => s.page)
  const loading = useApp((s) => s.loading)
  const refreshInterval = useApp((s) => s.refreshInterval)
  const setRefreshInterval = useApp((s) => s.setRefreshInterval)
  const refreshCore = useApp((s) => s.refreshCore)
  const setCommandOpen = useApp((s) => s.setCommandOpen)
  const setUpdateDialogOpen = useApp((s) => s.setUpdateDialogOpen)
  const versionInfo = useApp((s) => s.versionInfo)

  const snapshot = useUpdate((s) => s.snapshot)

  const meta = PAGE_META[page]
  const capsule = getUpdateCapsule(snapshot, versionInfo?.version)

  return (
    <header className="flex h-13 shrink-0 items-center gap-2 border-b bg-background/90 px-3 backdrop-blur-md">
      <SidebarTrigger />
      <Separator orientation="vertical" className="mr-1 h-4 data-vertical:self-center" />
      <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-sm">
        <span className="text-muted-foreground max-md:hidden">{meta.group}</span>
        <span aria-hidden className="text-muted-foreground/50 max-md:hidden">/</span>
        <span aria-current="page" className="truncate font-medium">
          {meta.title}
        </span>
      </nav>

      <div className="ml-auto flex items-center gap-1.5">
        <Button
          variant="outline"
          size="sm"
          onClick={() => setCommandOpen(true)}
          className="hidden w-52 justify-start font-normal text-muted-foreground lg:flex"
        >
          <SearchIcon data-icon="inline-start" />
          Search or jump…
          <KbdGroup className="ml-auto">
            <Kbd>{MOD_KEY}</Kbd>
            <Kbd>K</Kbd>
          </KbdGroup>
        </Button>

        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label="Command palette"
                onClick={() => setCommandOpen(true)}
                className="lg:hidden"
              />
            }
          >
            <SearchIcon />
          </TooltipTrigger>
          <TooltipContent>Command palette ({MOD_KEY}K)</TooltipContent>
        </Tooltip>

        <div className="hidden items-center gap-1 sm:flex">
          <Select
            items={REFRESH_ITEMS}
            value={String(refreshInterval)}
            onValueChange={(val) => {
              if (val !== null) setRefreshInterval(parseInt(val, 10))
            }}
          >
            <SelectTrigger size="sm" aria-label="Auto-refresh interval" className="w-18 tabular-nums">
              <SelectValue />
            </SelectTrigger>
            <SelectContent align="end">
              <SelectGroup>
                {REFRESH_ITEMS.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>

          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label="Refresh now"
                  disabled={loading}
                  onClick={() => void refreshCore()}
                />
              }
            >
              <RefreshCwIcon className={cn(loading && "animate-spin")} />
            </TooltipTrigger>
            <TooltipContent>Refresh status</TooltipContent>
          </Tooltip>
        </div>

        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                variant={capsule.tone === "ready" ? "secondary" : "ghost"}
                size="sm"
                aria-label={`Software update — ${capsule.text}`}
                onClick={() => setUpdateDialogOpen(true)}
                className={cn(
                  "max-w-44",
                  capsule.tone === "idle" && "font-normal text-muted-foreground",
                  capsule.tone === "ready" && "text-success",
                  capsule.tone === "failed" && "text-destructive"
                )}
              />
            }
          >
            <span
              className={cn(
                "size-2 shrink-0 rounded-full",
                capsule.tone === "ready" && "bg-success",
                capsule.tone === "active" && "animate-pulse bg-primary",
                capsule.tone === "failed" && "bg-destructive",
                capsule.tone === "idle" && "bg-muted-foreground/40"
              )}
            />
            <span className="truncate font-mono text-xs tabular-nums max-sm:hidden">{capsule.text}</span>
          </TooltipTrigger>
          <TooltipContent>Software update — {capsule.text}</TooltipContent>
        </Tooltip>

        <ModeToggle />
      </div>
    </header>
  )
}

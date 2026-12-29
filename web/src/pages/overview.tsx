import { useState } from "react"
import { toast } from "sonner"
import {
  ActivityIcon,
  ArrowRightIcon,
  CopyIcon,
  LayersIcon,
  NetworkIcon,
  PlusIcon,
  RotateCwIcon,
  ServerIcon,
  ShuffleIcon,
  TriangleAlertIcon,
} from "lucide-react"

import { copyText } from "@/lib/api"
import type { RotationMode } from "@/lib/types"
import { cn } from "@/lib/utils"
import { getSelectableFixedAccounts, useApp } from "@/store/app"
import { AddAccountDialog, BatchAddDialog, GoolPairDialog } from "@/components/account-dialogs"
import { MigrationNotice } from "@/components/migration-notice"
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Field, FieldLabel } from "@/components/ui/field"
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"

const MODE_OPTIONS: Array<{ value: RotationMode; label: string; hint: string }> = [
  { value: "urltest", label: "URLTest", hint: "Automatically picks the lowest-latency tunnel" },
  { value: "random", label: "Random", hint: "Rotates to a random tunnel on a timer" },
  { value: "roundrobin", label: "RoundRobin", hint: "Cycles across tunnels per connection" },
  { value: "fixed", label: "Fixed", hint: "Pins all traffic to a single selected account" },
]

export function OverviewPage() {
  const status = useApp((s) => s.status)
  const accounts = useApp((s) => s.accounts)
  const pendingRestart = useApp((s) => s.pendingRestart)
  const restarting = useApp((s) => s.restarting)
  const switchMode = useApp((s) => s.switchMode)
  const restartEngine = useApp((s) => s.restartEngine)
  const setPage = useApp((s) => s.setPage)

  const [addOpen, setAddOpen] = useState(false)
  const [batchOpen, setBatchOpen] = useState(false)
  const [goolOpen, setGoolOpen] = useState(false)
  const [switching, setSwitching] = useState(false)

  const selectable = getSelectableFixedAccounts(accounts)
  const fixedItems = [
    { value: "__auto__", label: selectable.length > 0 ? "First enabled account" : "No enabled MASQUE accounts" },
    ...selectable.map((a) => ({ value: a.id, label: a.name })),
  ]
  const currentFixed = status?.fixed_account_id && selectable.some((a) => a.id === status.fixed_account_id)
    ? status.fixed_account_id
    : "__auto__"

  const socksAddr = status && status.socks_port > 0 ? `${status.proxy_host}:${status.socks_port}` : "Disabled"
  const httpAddr = status && status.http_port > 0 ? `${status.proxy_host}:${status.http_port}` : "Disabled"

  async function onModeSelect(values: string[]) {
    const next = values[0] as RotationMode | undefined
    if (!next || next === status?.mode) return
    setSwitching(true)
    try {
      await switchMode(next, next === "fixed" ? (currentFixed === "__auto__" ? "" : currentFixed) : undefined)
    } finally {
      setSwitching(false)
    }
  }

  async function onFixedAccountSelect(val: string | null) {
    if (val === null) return
    setSwitching(true)
    try {
      await switchMode("fixed", val === "__auto__" ? "" : val)
    } finally {
      setSwitching(false)
    }
  }

  async function handleCopy(label: string, value: string) {
    try {
      await copyText(value)
      toast.success(`${label} copied: ${value}`)
    } catch {
      toast.error("Failed to copy to clipboard")
    }
  }

  const activeModeInfo = MODE_OPTIONS.find((m) => m.value === status?.mode)

  return (
    <div className="flex flex-col gap-6">
      {pendingRestart && (
        <Alert variant="warning">
          <TriangleAlertIcon />
          <AlertTitle>Engine restart required</AlertTitle>
          <AlertDescription>
            Your recent account, routing mode, or proxy settings changes are saved on disk and waiting for a MASQUE engine restart.
          </AlertDescription>
          <AlertAction>
            <Button size="sm" onClick={() => void restartEngine()} disabled={restarting}>
              {restarting ? <Spinner data-icon="inline-start" /> : <RotateCwIcon data-icon="inline-start" />}
              Restart Engine
            </Button>
          </AlertAction>
        </Alert>
      )}

      <MigrationNotice />

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card size="sm">
          <CardHeader>
            <CardDescription>Engine Status</CardDescription>
            <CardTitle className="flex items-center gap-2 text-lg tabular-nums">
              {status ? (
                <>
                  <span
                    className={cn(
                      "size-2.5 rounded-full",
                      status.running ? "bg-success shadow-[0_0_8px_var(--success)]" : "bg-destructive"
                    )}
                  />
                  {status.running ? "Running" : "Stopped"}
                </>
              ) : (
                <Skeleton className="h-6 w-24" />
              )}
            </CardTitle>
            <CardAction>
              <ActivityIcon className="size-4 text-muted-foreground" />
            </CardAction>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Active outbound:{" "}
            <span className="font-mono text-foreground">{status?.current || "none"}</span>
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader>
            <CardDescription>Active MASQUE Tunnels</CardDescription>
            <CardTitle className="text-2xl font-semibold tabular-nums">
              {status ? status.masque_enabled : <Skeleton className="h-7 w-12" />}
            </CardTitle>
            <CardAction>
              <NetworkIcon className="size-4 text-muted-foreground" />
            </CardAction>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground tabular-nums">
            {status ? `${status.account_count} enabled of ${status.total_accounts} total accounts` : "Loading…"}
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader>
            <CardDescription>Rotation Mode</CardDescription>
            <CardTitle className="text-lg font-semibold uppercase">
              {status ? status.mode : <Skeleton className="h-6 w-20" />}
            </CardTitle>
            <CardAction>
              <ShuffleIcon className="size-4 text-muted-foreground" />
            </CardAction>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {activeModeInfo?.hint || "Balancer strategy"}
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader>
            <CardDescription>Proxy Listeners</CardDescription>
            <CardTitle className="text-sm font-medium">
              {status ? (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">SOCKS5</span>
                    <button
                      type="button"
                      disabled={socksAddr === "Disabled"}
                      onClick={() => void handleCopy("SOCKS5 proxy", `socks5://${socksAddr}`)}
                      className="inline-flex items-center gap-1 rounded px-1 font-mono text-xs tabular-nums hover:bg-muted disabled:opacity-50"
                    >
                      {socksAddr}
                      {socksAddr !== "Disabled" && <CopyIcon className="size-3 text-muted-foreground" />}
                    </button>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">HTTP</span>
                    <button
                      type="button"
                      disabled={httpAddr === "Disabled"}
                      onClick={() => void handleCopy("HTTP proxy", `http://${httpAddr}`)}
                      className="inline-flex items-center gap-1 rounded px-1 font-mono text-xs tabular-nums hover:bg-muted disabled:opacity-50"
                    >
                      {httpAddr}
                      {httpAddr !== "Disabled" && <CopyIcon className="size-3 text-muted-foreground" />}
                    </button>
                  </div>
                </div>
              ) : (
                <Skeleton className="h-10 w-full" />
              )}
            </CardTitle>
            <CardAction>
              <ServerIcon className="size-4 text-muted-foreground" />
            </CardAction>
          </CardHeader>
        </Card>
      </div>

      {/* Routing & Quick Actions */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Balancer &amp; Outbound Routing</CardTitle>
            <CardDescription>
              Select how proxy connections are distributed across enabled MASQUE tunnels.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-3">
              <ToggleGroup
                variant="outline"
                spacing={0}
                value={status?.mode ? [status.mode] : []}
                onValueChange={(vals) => void onModeSelect(vals)}
                disabled={switching || !status}
                aria-label="Rotation mode"
              >
                {MODE_OPTIONS.map((opt) => (
                  <ToggleGroupItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </ToggleGroupItem>
                ))}
              </ToggleGroup>
            </div>

            <Field className="max-w-sm">
              <FieldLabel htmlFor="overviewFixedNode">Fixed Mode Target Node</FieldLabel>
              <Select
                items={fixedItems}
                value={currentFixed}
                disabled={switching || selectable.length === 0}
                onValueChange={(val) => void onFixedAccountSelect(val)}
              >
                <SelectTrigger id="overviewFixedNode" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {fixedItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Quick Actions</CardTitle>
            <CardDescription>Provision new WARP tunnels or reload the engine.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Button className="justify-start" onClick={() => setAddOpen(true)}>
              <PlusIcon data-icon="inline-start" />
              Register MASQUE Account
            </Button>
            <Button variant="outline" className="justify-start" onClick={() => setBatchOpen(true)}>
              <LayersIcon data-icon="inline-start" />
              Batch Register (1–20)
            </Button>
            <Button variant="outline" className="justify-start" onClick={() => setGoolOpen(true)}>
              <NetworkIcon data-icon="inline-start" />
              Create Gool Pair
            </Button>
            <Button
              variant={pendingRestart ? "default" : "secondary"}
              className="justify-start"
              disabled={restarting}
              onClick={() => void restartEngine()}
            >
              {restarting ? <Spinner data-icon="inline-start" /> : <RotateCwIcon data-icon="inline-start" />}
              {pendingRestart ? "Restart Engine (Pending)" : "Restart Engine"}
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* Pool Snapshot */}
      <Card>
        <CardHeader>
          <CardTitle>Active Tunnel Pool</CardTitle>
          <CardDescription>
            Quick overview of registered accounts. Manage endpoints, exit IP checks, and enrollment in Accounts.
          </CardDescription>
          <CardAction>
            <Button variant="outline" size="sm" onClick={() => setPage("accounts")}>
              Manage All
              <ArrowRightIcon data-icon="inline-end" />
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent>
          {accounts.length === 0 ? (
            <div className="flex items-center justify-between gap-4 rounded-lg border border-dashed p-4 text-sm text-muted-foreground">
              <span>No WARP accounts registered yet.</span>
              <Button size="sm" onClick={() => setAddOpen(true)}>
                <PlusIcon data-icon="inline-start" />
                Add First Account
              </Button>
            </div>
          ) : (
            <div className="flex flex-wrap gap-2">
              {accounts.slice(0, 16).map((a) => (
                <div
                  key={a.id}
                  className="inline-flex items-center gap-2 rounded-lg border bg-muted/40 px-2.5 py-1.5 text-xs"
                >
                  <span
                    className={cn(
                      "size-1.5 rounded-full",
                      a.enabled && a.protocol === "masque" ? "bg-success" : "bg-muted-foreground/40"
                    )}
                  />
                  <span className="font-medium">{a.name}</span>
                  <Badge variant={a.protocol === "masque" ? "success" : "warning"} className="h-4 px-1.5 text-[10px]">
                    {a.protocol === "masque" ? "MASQUE" : "WG"}
                  </Badge>
                  {a.gool_outer_id && (
                    <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                      GOOL
                    </Badge>
                  )}
                </div>
              ))}
              {accounts.length > 16 && (
                <Button variant="ghost" size="sm" onClick={() => setPage("accounts")}>
                  +{accounts.length - 16} more
                </Button>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      <AddAccountDialog open={addOpen} onOpenChange={setAddOpen} />
      <BatchAddDialog open={batchOpen} onOpenChange={setBatchOpen} />
      <GoolPairDialog open={goolOpen} onOpenChange={setGoolOpen} />
    </div>
  )
}

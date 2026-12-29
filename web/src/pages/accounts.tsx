import { useMemo, useRef, useState } from "react"
import { toast } from "sonner"
import {
  ArrowUpRightIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ChevronsLeftIcon,
  ChevronsRightIcon,
  GlobeIcon,
  LayersIcon,
  NetworkIcon,
  PencilIcon,
  PlusIcon,
  RotateCwIcon,
  SearchIcon,
  Trash2Icon,
  TriangleAlertIcon,
} from "lucide-react"

import { api, ApiError } from "@/lib/api"
import type { Account } from "@/lib/types"
import { cn } from "@/lib/utils"
import { useApp } from "@/store/app"
import {
  AddAccountDialog,
  BatchAddDialog,
  EditEndpointDialog,
} from "@/components/account-dialogs"
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert"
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
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"

const PAGE_SIZE = 50

export function AccountsPage() {
  const accounts = useApp((s) => s.accounts)
  const ipCache = useApp((s) => s.ipCache)
  const pendingRestart = useApp((s) => s.pendingRestart)
  const restarting = useApp((s) => s.restarting)
  const refreshCore = useApp((s) => s.refreshCore)
  const setPendingRestart = useApp((s) => s.setPendingRestart)
  const restartEngine = useApp((s) => s.restartEngine)
  const checkAccountIP = useApp((s) => s.checkAccountIP)

  const [query, setQuery] = useState("")
  const [page, setPage] = useState(0)
  const header = useRef<HTMLDivElement>(null)
  const [addOpen, setAddOpen] = useState(false)
  const [batchOpen, setBatchOpen] = useState(false)
  const [editing, setEditing] = useState<Account | null>(null)
  const [deleting, setDeleting] = useState<Account | null>(null)
  const [enrolling, setEnrolling] = useState<Account | null>(null)

  const [busyToggle, setBusyToggle] = useState<Record<string, boolean>>({})
  const [busyIP, setBusyIP] = useState<Record<string, boolean>>({})
  const [busyEnroll, setBusyEnroll] = useState<Record<string, boolean>>({})
  const [deletingBusy, setDeletingBusy] = useState(false)

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return accounts
    return accounts.filter(
      (a) =>
        a.name.toLowerCase().includes(q) ||
        a.endpoint.toLowerCase().includes(q) ||
        a.ipv4.toLowerCase().includes(q) ||
        a.protocol.toLowerCase().includes(q)
    )
  }, [accounts, query])

  // Filter the entire pool, but only mount controls for the current page.
  // When the last row on a page is deleted, show the preceding page.
  const lastPage = Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1)
  const currentPage = Math.min(page, lastPage)
  const start = currentPage * PAGE_SIZE
  const visible = filtered.slice(start, start + PAGE_SIZE)

  function filterAccounts(value: string) {
    setQuery(value)
    setPage(0)
  }

  function goToPage(index: number) {
    setPage(index)
    header.current?.scrollIntoView({ block: "nearest" })
  }

  const pager = lastPage > 0 && (
    <div className="flex w-full flex-wrap items-center justify-between gap-2">
      <span className="text-xs text-muted-foreground tabular-nums">
        {start + 1}–{start + visible.length} of {filtered.length}
      </span>
      <div className="flex items-center gap-1">
        <Button variant="outline" size="icon-sm" aria-label="First page" disabled={currentPage === 0} onClick={() => goToPage(0)}>
          <ChevronsLeftIcon />
        </Button>
        <Button variant="outline" size="icon-sm" aria-label="Previous page" disabled={currentPage === 0} onClick={() => goToPage(currentPage - 1)}>
          <ChevronLeftIcon />
        </Button>
        <Button variant="outline" size="icon-sm" aria-label="Next page" disabled={currentPage === lastPage} onClick={() => goToPage(currentPage + 1)}>
          <ChevronRightIcon />
        </Button>
        <Button variant="outline" size="icon-sm" aria-label="Last page" disabled={currentPage === lastPage} onClick={() => goToPage(lastPage)}>
          <ChevronsRightIcon />
        </Button>
      </div>
    </div>
  )

  async function toggleEnabled(acc: Account, enabled: boolean) {
    setBusyToggle((m) => ({ ...m, [acc.id]: true }))
    try {
      await api(`/api/accounts/${encodeURIComponent(acc.id)}`, {
        method: "PATCH",
        body: { enabled },
      })
      setPendingRestart(true)
      toast.success(`${acc.name} ${enabled ? "enabled" : "disabled"} — restart engine to apply`)
      await refreshCore(true)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to toggle account")
      }
    } finally {
      setBusyToggle((m) => ({ ...m, [acc.id]: false }))
    }
  }

  async function runCheckIP(acc: Account) {
    setBusyIP((m) => ({ ...m, [acc.id]: true }))
    try {
      const res = await checkAccountIP(acc.id)
      if (!res) return
      const loc = res.loc ? ` (${res.loc}${res.colo ? ` / ${res.colo}` : ""})` : ""
      toast.success(`${acc.name} exit IP: ${res.ip}${loc}`)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "IP check failed")
      }
    } finally {
      setBusyIP((m) => ({ ...m, [acc.id]: false }))
    }
  }

  async function confirmEnroll() {
    if (!enrolling) return
    const target = enrolling
    setEnrolling(null)
    setBusyEnroll((m) => ({ ...m, [target.id]: true }))
    try {
      await api(`/api/accounts/${encodeURIComponent(target.id)}/enroll`, {
        method: "POST",
        body: {},
      })
      setPendingRestart(true)
      toast.success(`${target.name} upgraded to MASQUE — restart engine to apply`)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "MASQUE enrollment failed")
      }
    } finally {
      setBusyEnroll((m) => ({ ...m, [target.id]: false }))
      await refreshCore(true)
    }
  }

  async function confirmDelete() {
    if (!deleting) return
    setDeletingBusy(true)
    try {
      await api(`/api/accounts/${encodeURIComponent(deleting.id)}`, { method: "DELETE" })
      setPendingRestart(true)
      toast.success(`Deleted ${deleting.name} — restart engine to apply`)
      setDeleting(null)
      await refreshCore(true)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Delete failed")
      }
    } finally {
      setDeletingBusy(false)
    }
  }

  return (
    <div className="flex flex-col gap-5">
      {pendingRestart && (
        <Alert variant="warning">
          <TriangleAlertIcon />
          <AlertTitle>Pending account changes</AlertTitle>
          <AlertDescription>Restart the MASQUE engine to apply account additions, edits, or toggles.</AlertDescription>
          <AlertAction>
            <Button size="sm" onClick={() => void restartEngine()} disabled={restarting}>
              {restarting ? <Spinner data-icon="inline-start" /> : <RotateCwIcon data-icon="inline-start" />}
              Restart Engine
            </Button>
          </AlertAction>
        </Alert>
      )}

      <Card>
        <CardHeader ref={header} className="gap-3 sm:flex sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-col gap-1">
            <CardTitle>WARP Accounts</CardTitle>
            <CardDescription className="tabular-nums">
              {accounts.length} registered account{accounts.length === 1 ? "" : "s"} in pool
            </CardDescription>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <InputGroup className="w-full sm:w-56">
              <InputGroupAddon>
                <SearchIcon />
              </InputGroupAddon>
              <InputGroupInput
                placeholder="Filter accounts…"
                value={query}
                onChange={(e) => filterAccounts(e.target.value)}
              />
            </InputGroup>
            <Button size="sm" onClick={() => setAddOpen(true)}>
              <PlusIcon data-icon="inline-start" />
              Add Account
            </Button>
            <Button variant="outline" size="sm" onClick={() => setBatchOpen(true)}>
              <LayersIcon data-icon="inline-start" />
              Batch Add
            </Button>
          </div>
        </CardHeader>

        {pager && <CardContent>{pager}</CardContent>}
        <CardContent className="px-0">
          {accounts.length === 0 ? (
            <div className="px-4 py-6">
              <Empty className="border border-dashed">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <NetworkIcon />
                  </EmptyMedia>
                  <EmptyTitle>No WARP accounts yet</EmptyTitle>
                  <EmptyDescription>
                    Register a Cloudflare WARP MASQUE account to start routing proxy traffic.
                  </EmptyDescription>
                </EmptyHeader>
                <EmptyContent>
                  <Button onClick={() => setAddOpen(true)}>
                    <PlusIcon data-icon="inline-start" />
                    Register First Account
                  </Button>
                </EmptyContent>
              </Empty>
            </div>
          ) : filtered.length === 0 ? (
            <div className="px-4 py-6">
              <Empty className="border border-dashed">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <SearchIcon />
                  </EmptyMedia>
                  <EmptyTitle>No matching accounts</EmptyTitle>
                  <EmptyDescription>Try a different search term or clear the filter.</EmptyDescription>
                </EmptyHeader>
                <EmptyContent>
                  <Button variant="outline" size="sm" onClick={() => filterAccounts("")}>
                    Clear filter
                  </Button>
                </EmptyContent>
              </Empty>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Endpoint</TableHead>
                  <TableHead>Tunnel IPv4</TableHead>
                  <TableHead>External IP</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map((acc) => {
                  const isMasque = acc.protocol === "masque"
                  const ipInfo = ipCache[acc.id]
                  const checkingIP = Boolean(busyIP[acc.id])
                  const enrollingNow = Boolean(busyEnroll[acc.id])

                  return (
                    <TableRow key={acc.id}>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="font-medium">{acc.name}</span>
                          <Badge variant={isMasque ? "success" : "warning"}>
                            {isMasque ? "MASQUE" : "WG"}
                          </Badge>
                        </div>
                      </TableCell>

                      <TableCell>
                        <div className="flex flex-col">
                          <span className="font-mono text-xs tabular-nums">
                            {acc.endpoint}:{acc.endpoint_port}
                          </span>
                          {acc.sni && (
                            <span className="max-w-48 truncate font-mono text-[11px] text-muted-foreground">
                              {acc.sni}
                            </span>
                          )}
                        </div>
                      </TableCell>

                      <TableCell className="font-mono text-xs tabular-nums text-muted-foreground">
                        {acc.ipv4}
                      </TableCell>

                      <TableCell>
                        {ipInfo ? (
                          <div className="flex items-center gap-1.5 font-mono text-xs tabular-nums">
                            <span>{ipInfo.ip}</span>
                            {ipInfo.loc && (
                              <Badge variant="outline" className="text-[10px]">
                                {ipInfo.loc}
                                {ipInfo.colo ? `·${ipInfo.colo}` : ""}
                              </Badge>
                            )}
                          </div>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>

                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Switch
                            aria-label={`Toggle ${acc.name}`}
                            checked={acc.enabled}
                            disabled={Boolean(busyToggle[acc.id])}
                            onCheckedChange={(checked) => void toggleEnabled(acc, checked === true)}
                          />
                          {acc.enabled && !isMasque ? (
                            <Badge variant="warning">Enroll required</Badge>
                          ) : (
                            <span className={cn("text-xs", acc.enabled ? "text-success" : "text-muted-foreground")}>
                              {acc.enabled ? "Enabled" : "Disabled"}
                            </span>
                          )}
                        </div>
                      </TableCell>

                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          {!isMasque && (
                            <Button
                              size="xs"
                              disabled={enrollingNow}
                              onClick={() => setEnrolling(acc)}
                            >
                              {enrollingNow ? (
                                <Spinner data-icon="inline-start" />
                              ) : (
                                <ArrowUpRightIcon data-icon="inline-start" />
                              )}
                              Migrate to MASQUE
                            </Button>
                          )}

                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="outline"
                                  size="xs"
                                  aria-label={`Check external IP for ${acc.name}`}
                                  disabled={!acc.enabled || !isMasque || checkingIP}
                                  onClick={() => void runCheckIP(acc)}
                                />
                              }
                            >
                              {checkingIP ? <Spinner data-icon="inline-start" /> : <GlobeIcon data-icon="inline-start" />}
                              IP
                            </TooltipTrigger>
                            <TooltipContent>Probe exit IP via 1.1.1.1 trace</TooltipContent>
                          </Tooltip>

                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label={`Edit endpoint for ${acc.name}`}
                                  onClick={() => setEditing(acc)}
                                />
                              }
                            >
                              <PencilIcon />
                            </TooltipTrigger>
                            <TooltipContent>Edit endpoint &amp; SNI</TooltipContent>
                          </Tooltip>

                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label={`Delete ${acc.name}`}
                                  className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                                  onClick={() => setDeleting(acc)}
                                />
                              }
                            >
                              <Trash2Icon />
                            </TooltipTrigger>
                            <TooltipContent>Delete account</TooltipContent>
                          </Tooltip>
                        </div>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
        {pager && <CardFooter>{pager}</CardFooter>}
      </Card>

      <AddAccountDialog open={addOpen} onOpenChange={setAddOpen} />
      <BatchAddDialog open={batchOpen} onOpenChange={setBatchOpen} />
      <EditEndpointDialog account={editing} onClose={() => setEditing(null)} />

      <AlertDialog open={enrolling !== null} onOpenChange={(open) => { if (!open) setEnrolling(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Upgrade &ldquo;{enrolling?.name}&rdquo; to MASQUE?</AlertDialogTitle>
            <AlertDialogDescription>
              Cloudflare will replace this account’s WireGuard key with a MASQUE key. The old WireGuard profile will stop working.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmEnroll()}>Enroll MASQUE</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={deleting !== null} onOpenChange={(open) => { if (!open && !deletingBusy) setDeleting(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete account &ldquo;{deleting?.name}&rdquo;?</AlertDialogTitle>
            <AlertDialogDescription>
              This removes the account from your local pool and attempts to delete the device on Cloudflare.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deletingBusy}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deletingBusy}
              onClick={() => void confirmDelete()}
            >
              {deletingBusy && <Spinner data-icon="inline-start" />}
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

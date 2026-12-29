import { useEffect, useState, type FormEvent } from "react"
import { toast } from "sonner"

import { api, ApiError } from "@/lib/api"
import type { Account } from "@/lib/types"
import { useApp } from "@/store/app"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"

export function AddAccountDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const refreshCore = useApp((s) => s.refreshCore)
  const setPendingRestart = useApp((s) => s.setPendingRestart)

  const [name, setName] = useState("")
  const [endpoint, setEndpoint] = useState("")
  const [port, setPort] = useState("443")
  const [sni, setSni] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (open) {
      setName("")
      setEndpoint("")
      setPort("443")
      setSni("")
    }
  }, [open])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    try {
      await api("/api/accounts", {
        method: "POST",
        body: {
          name: name.trim(),
          protocol: "masque",
          endpoint: endpoint.trim(),
          endpoint_port: parseInt(port, 10) || 443,
          sni: sni.trim(),
        },
      })
      setPendingRestart(true)
      toast.success("MASQUE account registered — restart engine to apply")
      onOpenChange(false)
      await refreshCore(true)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to register account")
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!busy) onOpenChange(next) }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Register WARP MASQUE Account</DialogTitle>
          <DialogDescription>
            Creates a new Cloudflare WARP account and enrolls an ECDSA P-256 key for MASQUE (HTTP/3 + HTTP/2 fallback).
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col gap-4">
          <DialogBody>
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="addName">Name</FieldLabel>
                <Input
                  id="addName"
                  placeholder="auto (e.g. warp-1)"
                  value={name}
                  disabled={busy}
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <div className="grid gap-4 sm:grid-cols-3">
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor="addEndpoint">Endpoint</FieldLabel>
                  <Input
                    id="addEndpoint"
                    className="font-mono text-xs"
                    placeholder="162.159.198.1 (auto)"
                    value={endpoint}
                    disabled={busy}
                    onChange={(e) => setEndpoint(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="addPort">Port</FieldLabel>
                  <Input
                    id="addPort"
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    disabled={busy}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </Field>
              </div>
              <Field>
                <FieldLabel htmlFor="addSni">TLS SNI</FieldLabel>
                <Input
                  id="addSni"
                  className="font-mono text-xs"
                  placeholder="consumer-masque.cloudflareclient.com"
                  value={sni}
                  disabled={busy}
                  onChange={(e) => setSni(e.target.value)}
                />
                <FieldDescription>Leave empty to use Cloudflare&apos;s default MASQUE SNI.</FieldDescription>
              </Field>
            </FieldGroup>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              {busy && <Spinner data-icon="inline-start" />}
              {busy ? "Registering…" : "Register"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function BatchAddDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const refreshCore = useApp((s) => s.refreshCore)
  const setPendingRestart = useApp((s) => s.setPendingRestart)

  const [count, setCount] = useState("3")
  const [endpoint, setEndpoint] = useState("")
  const [port, setPort] = useState("443")
  const [sni, setSni] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (open) {
      setCount("3")
      setEndpoint("")
      setPort("443")
      setSni("")
    }
  }, [open])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    const n = parseInt(count, 10)
    if (!Number.isInteger(n) || n < 1 || n > 20) {
      toast.error("Count must be between 1 and 20")
      return
    }
    setBusy(true)
    try {
      const results = await api<Array<{ id?: string; name: string; error?: string }>>("/api/accounts/batch", {
        method: "POST",
        body: {
          count: n,
          protocol: "masque",
          endpoint: endpoint.trim(),
          endpoint_port: parseInt(port, 10) || 443,
          sni: sni.trim(),
        },
      })
      const okCount = results.filter((r) => !r.error).length
      const failCount = results.length - okCount
      if (okCount > 0) {
        setPendingRestart(true)
        toast.success(
          failCount > 0
            ? `Registered ${okCount}/${results.length} accounts (${failCount} failed) — restart engine to apply`
            : `Registered ${okCount} MASQUE accounts — restart engine to apply`
        )
      } else {
        toast.error("All batch registrations failed")
      }
      onOpenChange(false)
      await refreshCore(true)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Batch registration failed")
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!busy) onOpenChange(next) }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Batch Register (MASQUE)</DialogTitle>
          <DialogDescription>
            Sequentially registers up to 20 accounts with a 2-second interval to respect Cloudflare rate limits.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col gap-4">
          <DialogBody>
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="batchCount">Account Count</FieldLabel>
                <Input
                  id="batchCount"
                  type="number"
                  min={1}
                  max={20}
                  value={count}
                  disabled={busy}
                  onChange={(e) => setCount(e.target.value)}
                />
                <FieldDescription>Between 1 and 20 accounts per batch.</FieldDescription>
              </Field>
              <div className="grid gap-4 sm:grid-cols-3">
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor="batchEndpoint">Endpoint</FieldLabel>
                  <Input
                    id="batchEndpoint"
                    className="font-mono text-xs"
                    placeholder="162.159.198.1 (auto)"
                    value={endpoint}
                    disabled={busy}
                    onChange={(e) => setEndpoint(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="batchPort">Port</FieldLabel>
                  <Input
                    id="batchPort"
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    disabled={busy}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </Field>
              </div>
              <Field>
                <FieldLabel htmlFor="batchSni">TLS SNI</FieldLabel>
                <Input
                  id="batchSni"
                  className="font-mono text-xs"
                  placeholder="consumer-masque.cloudflareclient.com"
                  value={sni}
                  disabled={busy}
                  onChange={(e) => setSni(e.target.value)}
                />
              </Field>
            </FieldGroup>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              {busy && <Spinner data-icon="inline-start" />}
              {busy ? "Registering…" : "Start Batch"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function GoolPairDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const refreshCore = useApp((s) => s.refreshCore)
  const setPendingRestart = useApp((s) => s.setPendingRestart)

  const [name, setName] = useState("")
  const [endpoint, setEndpoint] = useState("")
  const [port, setPort] = useState("443")
  const [sni, setSni] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (open) {
      setName("")
      setEndpoint("")
      setPort("443")
      setSni("")
    }
  }, [open])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (!name.trim()) {
      toast.error("Name is required for a Gool pair")
      return
    }
    setBusy(true)
    try {
      await api("/api/accounts/gool", {
        method: "POST",
        body: {
          name: name.trim(),
          protocol: "masque",
          endpoint: endpoint.trim(),
          endpoint_port: parseInt(port, 10) || 443,
          sni: sni.trim(),
        },
      })
      setPendingRestart(true)
      toast.success("Gool pair created — restart engine to apply")
      onOpenChange(false)
      await refreshCore(true)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to create Gool pair")
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!busy) onOpenChange(next) }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Create Gool Pair (MASQUE-in-MASQUE)</DialogTitle>
          <DialogDescription>
            Creates a paired outer + inner MASQUE tunnel. Traffic exits through the inner tunnel nested inside the outer tunnel for an alternate exit IP.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col gap-4">
          <DialogBody>
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="goolName">Pair Name</FieldLabel>
                <Input
                  id="goolName"
                  placeholder="e.g. jp1"
                  value={name}
                  disabled={busy}
                  required
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <div className="grid gap-4 sm:grid-cols-3">
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor="goolEndpoint">Endpoint</FieldLabel>
                  <Input
                    id="goolEndpoint"
                    className="font-mono text-xs"
                    placeholder="162.159.198.1 (auto)"
                    value={endpoint}
                    disabled={busy}
                    onChange={(e) => setEndpoint(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="goolPort">Port</FieldLabel>
                  <Input
                    id="goolPort"
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    disabled={busy}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </Field>
              </div>
              <Field>
                <FieldLabel htmlFor="goolSni">TLS SNI</FieldLabel>
                <Input
                  id="goolSni"
                  className="font-mono text-xs"
                  placeholder="consumer-masque.cloudflareclient.com"
                  value={sni}
                  disabled={busy}
                  onChange={(e) => setSni(e.target.value)}
                />
              </Field>
            </FieldGroup>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              {busy && <Spinner data-icon="inline-start" />}
              {busy ? "Creating…" : "Create Pair"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function EditEndpointDialog({
  account,
  onClose,
}: {
  account: Account | null
  onClose: () => void
}) {
  const refreshCore = useApp((s) => s.refreshCore)
  const setPendingRestart = useApp((s) => s.setPendingRestart)

  const [endpoint, setEndpoint] = useState("")
  const [port, setPort] = useState("443")
  const [sni, setSni] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (account) {
      setEndpoint(account.endpoint)
      setPort(String(account.endpoint_port))
      setSni(account.sni || "")
    }
  }, [account])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (!account) return
    setBusy(true)
    try {
      const body: Record<string, unknown> = {
        endpoint: endpoint.trim(),
        endpoint_port: parseInt(port, 10) || 443,
      }
      if (account.protocol === "masque") {
        body.sni = sni.trim()
      }
      await api(`/api/accounts/${encodeURIComponent(account.id)}`, {
        method: "PATCH",
        body,
      })
      setPendingRestart(true)
      toast.success("Endpoint updated — restart engine to apply")
      onClose()
      await refreshCore(true)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to update endpoint")
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={account !== null} onOpenChange={(next) => { if (!next && !busy) onClose() }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Edit Endpoint · {account?.name}</DialogTitle>
          <DialogDescription>
            Customize the Cloudflare edge IP/host, port, and TLS SNI used for this tunnel.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col gap-4">
          <DialogBody>
            <FieldGroup>
              <div className="grid gap-4 sm:grid-cols-3">
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor="editEndpoint">Endpoint</FieldLabel>
                  <Input
                    id="editEndpoint"
                    className="font-mono text-xs"
                    value={endpoint}
                    disabled={busy}
                    onChange={(e) => setEndpoint(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="editPort">Port</FieldLabel>
                  <Input
                    id="editPort"
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    disabled={busy}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </Field>
              </div>
              {account?.protocol === "masque" && (
                <Field>
                  <FieldLabel htmlFor="editSni">TLS SNI</FieldLabel>
                  <Input
                    id="editSni"
                    className="font-mono text-xs"
                    placeholder="consumer-masque.cloudflareclient.com"
                    value={sni}
                    disabled={busy}
                    onChange={(e) => setSni(e.target.value)}
                  />
                </Field>
              )}
            </FieldGroup>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              {busy && <Spinner data-icon="inline-start" />}
              Save Changes
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

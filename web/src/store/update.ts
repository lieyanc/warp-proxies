import { create } from "zustand"
import { shallow } from "zustand/shallow"
import { toast } from "sonner"

import { api, ApiError } from "@/lib/api"
import type { UpdateCheckResult, UpdateStatus } from "@/lib/types"

interface UpdateStore {
  snapshot: UpdateStatus | null
  checking: boolean
  applying: boolean
  dismissing: boolean

  loadStatus: (silent?: boolean) => Promise<void>
  check: () => Promise<void>
  apply: (target: { version: string; pending: boolean }) => Promise<void>
  dismiss: () => Promise<void>
  startPolling: () => void
  stopPolling: () => void
}

let pollTimer: ReturnType<typeof setTimeout> | null = null
let pollingActive = false
let statusRequest: AbortController | null = null
let seenVersionKey: string | null = null
let sawApplying = false
let reloading = false

function versionKey(status: UpdateStatus): string {
  const ver = status.current_version || ""
  const commit = status.current_commit || ""
  return ver ? `${ver}:${commit}` : ""
}

function reloadPage() {
  if (reloading) return
  reloading = true
  if (pollTimer) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
  pollingActive = false
  // Embedded index.html is served with Cache-Control: no-store so reload always fetches the new bundle.
  window.location.reload()
}

function receiveStatus(data: UpdateStatus) {
  const key = versionKey(data)
  if (key) {
    if (seenVersionKey === null) {
      seenVersionKey = key
    } else if (seenVersionKey !== key) {
      reloadPage()
      return
    }
  }

  if (data.state === "applying") {
    sawApplying = true
  } else if (data.state === "idle" && sawApplying) {
    reloadPage()
    return
  } else if (data.state === "failed") {
    sawApplying = false
  }

  if (!shallow(useUpdate.getState().snapshot, data)) useUpdate.setState({ snapshot: data })
}

function isBusyState(state: UpdateStatus["state"] | undefined): boolean {
  return state === "checking" || state === "downloading" || state === "applying"
}

function scheduleNextPoll() {
  if (!pollingActive) return
  if (pollTimer) clearTimeout(pollTimer)
  const state = useUpdate.getState().snapshot?.state
  const delay = isBusyState(state) || sawApplying ? 1500 : 10000
  pollTimer = setTimeout(async () => {
    if (!pollingActive) return
    if (!document.hidden && !statusRequest) {
      await useUpdate.getState().loadStatus(true)
    }
    scheduleNextPoll()
  }, delay)
}

export const useUpdate = create<UpdateStore>((set, get) => ({
  snapshot: null,
  checking: false,
  applying: false,
  dismissing: false,

  loadStatus: async (silent = false) => {
    statusRequest?.abort()
    const controller = new AbortController()
    statusRequest = controller
    try {
      const data = await api<UpdateStatus>("/api/update/status", { signal: controller.signal, timeoutMs: 15000 })
      if (!controller.signal.aborted) receiveStatus(data)
    } catch (err) {
      if (!controller.signal.aborted && !silent && !(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to fetch update status")
      }
      /* Keep polling during service restart when applying */
    } finally {
      if (statusRequest === controller) statusRequest = null
    }
  },

  check: async () => {
    if (get().checking) return
    set({ checking: true })
    try {
      const result = await api<UpdateCheckResult>("/api/update/check", { method: "POST", body: {} })
      await get().loadStatus(true)
      const current = get().snapshot
      if (current?.state === "ready") {
        toast.info(result.latest_version && result.latest_version !== current.latest_version
          ? `Found ${result.latest_version}. Dismiss the staged build to download it.`
          : `${current.latest_version} is staged for installation.`)
      } else if (result.has_update) {
        toast.success(`Update available: ${result.latest_version}`)
      } else {
        toast.info("No newer release is available on this channel.")
      }
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Update check failed")
      }
    } finally {
      set({ checking: false })
    }
  },

  apply: async (target) => {
    if (get().applying) return
    set({ applying: true })
    try {
      if (seenVersionKey === null) {
        await get().loadStatus(true)
      }
      const next = await api<UpdateStatus>("/api/update/apply", { method: "POST", body: target })
      statusRequest?.abort()
      receiveStatus(next)
      if (!pollingActive) {
        get().startPolling()
      } else {
        scheduleNextPoll()
      }
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        await get().loadStatus(true)
        toast.error(err instanceof ApiError ? err.message : "Failed to start update")
      }
    } finally {
      set({ applying: false })
    }
  },

  dismiss: async () => {
    if (get().dismissing) return
    set({ dismissing: true })
    try {
      const next = await api<UpdateStatus>("/api/update/dismiss", { method: "POST", body: {} })
      statusRequest?.abort()
      receiveStatus(next)
      toast.success("Pending update dismissed")
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to dismiss update")
      }
    } finally {
      set({ dismissing: false })
    }
  },

  startPolling: () => {
    if (pollingActive) return
    pollingActive = true
    void get().loadStatus(true)
    scheduleNextPoll()
  },

  stopPolling: () => {
    pollingActive = false
    statusRequest?.abort()
    if (pollTimer) {
      clearTimeout(pollTimer)
      pollTimer = null
    }
  },
}))

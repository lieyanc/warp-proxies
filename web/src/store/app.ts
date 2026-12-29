import { create } from "zustand"
import { shallow } from "zustand/shallow"
import { toast } from "sonner"

import { api, ApiError, clearStoredAuth, getStoredAuth, setOnUnauthorized, setStoredAuth } from "@/lib/api"
import type {
  Account,
  IPCheckResult,
  RotationMode,
  SettingsResponse,
  SettingsUpdatePayload,
  StatusResponse,
  VersionResponse,
} from "@/lib/types"

export type PageId = "overview" | "accounts" | "logs" | "settings"
export type SettingsTab = "proxy" | "security" | "updates"

const REFRESH_KEY = "warp_refresh_sec"
let refreshRequest: AbortController | null = null
let settingsRequest: AbortController | null = null
let versionRequest: AbortController | null = null
let session = new AbortController()
let ipChecks = new AbortController()

function cancelIPChecks() {
  ipChecks.abort()
  ipChecks = new AbortController()
}

function loadRefreshInterval(): number {
  try {
    const raw = window.localStorage.getItem(REFRESH_KEY)
    if (raw !== null) {
      const n = parseInt(raw, 10)
      if ([0, 5, 10, 30, 60].includes(n)) return n
    }
  } catch {
    /* ignore */
  }
  return 5
}

interface AppState {
  authChecked: boolean
  authRequired: boolean
  authenticated: boolean

  page: PageId
  settingsTab: SettingsTab
  updateDialogOpen: boolean
  commandOpen: boolean

  status: StatusResponse | null
  accounts: Account[]
  settings: SettingsResponse | null
  versionInfo: VersionResponse | null
  ipCache: Record<string, IPCheckResult>

  loading: boolean
  restarting: boolean
  pendingRestart: boolean
  refreshInterval: number
  lastUpdated: Date | null

  setPage: (page: PageId) => void
  openSettings: (tab?: SettingsTab) => void
  setUpdateDialogOpen: (open: boolean) => void
  setCommandOpen: (open: boolean) => void
  setRefreshInterval: (sec: number) => void
  setPendingRestart: (val: boolean) => void

  initAuth: () => Promise<void>
  login: (user: string, pass: string) => Promise<void>
  logout: () => void

  refreshCore: (silent?: boolean, background?: boolean) => Promise<void>
  loadSettings: () => Promise<SettingsResponse | null>
  loadVersion: () => Promise<void>
  saveSettings: (payload: SettingsUpdatePayload, markRestart?: boolean) => Promise<SettingsResponse>
  switchMode: (mode: RotationMode, fixedAccountId?: string) => Promise<void>
  restartEngine: () => Promise<void>
  checkAccountIP: (id: string) => Promise<IPCheckResult | null>
}

export const useApp = create<AppState>((set, get) => ({
  authChecked: false,
  authRequired: true,
  authenticated: false,

  page: "overview",
  settingsTab: "proxy",
  updateDialogOpen: false,
  commandOpen: false,

  status: null,
  accounts: [],
  settings: null,
  versionInfo: null,
  ipCache: {},

  loading: false,
  restarting: false,
  pendingRestart: false,
  refreshInterval: loadRefreshInterval(),
  lastUpdated: null,

  setPage: (page) => set({ page }),
  openSettings: (tab = "proxy") => set({ page: "settings", settingsTab: tab }),
  setUpdateDialogOpen: (open) => set({ updateDialogOpen: open }),
  setCommandOpen: (open) => set({ commandOpen: open }),
  setRefreshInterval: (sec) => {
    try {
      window.localStorage.setItem(REFRESH_KEY, String(sec))
    } catch {
      /* ignore */
    }
    set({ refreshInterval: sec })
  },
  setPendingRestart: (val) => set({ pendingRestart: val }),

  initAuth: async () => {
    setOnUnauthorized(() => get().logout())
    try {
      const info = await api<{ auth_required: boolean }>("/api/auth/info", {
        skipUnauthorizedRedirect: true,
      })
      if (!info.auth_required) {
        set({ authRequired: false, authenticated: true, authChecked: true })
        return
      }
      set({ authRequired: true })
      if (!getStoredAuth()) {
        set({ authenticated: false, authChecked: true })
        return
      }
      await api("/api/login", { method: "POST", skipUnauthorizedRedirect: true })
      set({ authenticated: true, authChecked: true })
    } catch {
      clearStoredAuth()
      set({ authenticated: false, authChecked: true })
    }
  },

  login: async (user, pass) => {
    setStoredAuth(user, pass)
    try {
      await api("/api/login", { method: "POST", skipUnauthorizedRedirect: true })
      set({ authenticated: true, authChecked: true })
    } catch (err) {
      clearStoredAuth()
      throw err
    }
  },

  logout: () => {
    session.abort()
    session = new AbortController()
    cancelIPChecks()
    settingsRequest?.abort()
    versionRequest?.abort()
    refreshRequest?.abort()
    refreshRequest = null
    clearStoredAuth()
    set({
      authenticated: false,
      status: null,
      accounts: [],
      ipCache: {},
      settings: null,
      versionInfo: null,
      pendingRestart: false,
      restarting: false,
      loading: false,
      lastUpdated: null,
      updateDialogOpen: false,
      commandOpen: false,
    })
  },

  refreshCore: async (silent = false, background = false) => {
    // A timer tick can be skipped. A refresh after a mutation must supersede
    // any response that was already on its way before the edit.
    if (background && refreshRequest) return
    refreshRequest?.abort()
    const controller = new AbortController()
    refreshRequest = controller
    const { signal } = controller
    if (!silent) set({ loading: true })
    try {
      const status = await api<StatusResponse>("/api/status", { signal })
      if (controller.signal.aborted) return
      const previous = get().status
      const changed = !status.accounts_revision || status.accounts_revision !== previous?.accounts_revision
      const accounts = changed ? await api<Account[]>("/api/accounts", { signal }) : get().accounts
      if (controller.signal.aborted) return
      if (!Array.isArray(accounts)) throw new Error("Invalid account list")
      const updates: Partial<AppState> = {
        status: shallow(status, previous) ? previous : status,
        pendingRestart: status.pending_restart ?? get().pendingRestart,
        accounts,
        lastUpdated: new Date(),
      }
      if (changed) {
        const ids = new Set(accounts.filter((a) => a.enabled).map((a) => a.id))
        updates.ipCache = Object.fromEntries(Object.entries(get().ipCache).filter(([id]) => ids.has(id)))
      }
      set(updates)
    } catch (err) {
      if (!controller.signal.aborted && !(err instanceof ApiError && err.status === 401) && !silent) {
        toast.error(err instanceof ApiError ? err.message : "Failed to refresh status")
      }
    } finally {
      if (refreshRequest === controller) {
        refreshRequest = null
        if (get().loading) set({ loading: false })
      }
    }
  },

  loadSettings: async () => {
    settingsRequest?.abort()
    const controller = new AbortController()
    settingsRequest = controller
    try {
      const settings = await api<SettingsResponse>("/api/settings", { signal: controller.signal })
      if (controller.signal.aborted) return null
      set({ settings })
      return settings
    } catch (err) {
      if (!controller.signal.aborted && !(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to load settings")
      }
      return null
    } finally {
      if (settingsRequest === controller) settingsRequest = null
    }
  },

  loadVersion: async () => {
    versionRequest?.abort()
    const controller = new AbortController()
    versionRequest = controller
    try {
      const versionInfo = await api<VersionResponse>("/api/version", { signal: controller.signal })
      if (!controller.signal.aborted) set({ versionInfo })
    } catch {
      /* ignore */
    } finally {
      if (versionRequest === controller) versionRequest = null
    }
  },

  saveSettings: async (payload, markRestart = true) => {
    const { signal } = session
    const updated = await api<SettingsResponse>("/api/settings", {
      method: "PUT",
      body: payload,
      signal,
    })
    if (signal.aborted) return updated
    settingsRequest?.abort()
    const previousUser = get().settings?.web_user
    set({ settings: updated, authRequired: Boolean(updated.web_user) })
    if (!updated.web_user) {
      clearStoredAuth()
    } else if (payload.web_pass) {
      setStoredAuth(updated.web_user, payload.web_pass)
    } else if (payload.web_user !== undefined && previousUser !== updated.web_user) {
      get().logout()
      toast.info("Sign in again with your updated username.")
      return updated
    }
    if (markRestart) {
      set({ pendingRestart: true })
    }
    void get().refreshCore(true)
    void get().loadVersion()
    return updated
  },

  switchMode: async (mode, fixedAccountId) => {
    const { signal } = session
    const body: { mode: RotationMode; fixed_account_id?: string } = { mode }
    if (mode === "fixed" && fixedAccountId !== undefined) {
      body.fixed_account_id = fixedAccountId
    }
    try {
      await api("/api/engine/mode", { method: "POST", body, signal })
      if (signal.aborted) return
    } catch (err) {
      if (!signal.aborted && !(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to save rotation mode")
      }
      return
    }
    set({ pendingRestart: true })
    toast.success(
      mode === "fixed"
        ? "Fixed node saved — restart engine to apply"
        : `Mode set to ${mode} — restart engine to apply`
    )
    await get().refreshCore(true)
  },

  restartEngine: async () => {
    if (get().restarting) return
    const { signal } = session
    set({ restarting: true })
    try {
      await api("/api/engine/restart", { method: "POST", signal })
      if (signal.aborted) return
      cancelIPChecks()
      set({ pendingRestart: false, ipCache: {} })
      toast.success("MASQUE engine restarted")
    } catch (err) {
      if (!signal.aborted && !(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to restart engine")
      }
    } finally {
      if (!signal.aborted) {
        set({ restarting: false })
        if (get().authenticated) void get().refreshCore(true)
      }
    }
  },

  checkAccountIP: async (id) => {
    const { signal } = ipChecks
    try {
      const result = await api<IPCheckResult>(`/api/accounts/${encodeURIComponent(id)}/ip`, { signal })
      if (signal.aborted || !get().accounts.some((a) => a.id === id && a.enabled)) return null
      set((s) => ({ ipCache: { ...s.ipCache, [id]: result } }))
      return result
    } catch (err) {
      if (signal.aborted) return null
      throw err
    }
  },
}))

export function getSelectableFixedAccounts(accounts: Account[]): Account[] {
  return accounts.filter((a) => a.enabled && a.protocol === "masque")
}

import { create } from "zustand"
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

  refreshCore: (silent?: boolean) => Promise<void>
  loadSettings: () => Promise<SettingsResponse | null>
  loadVersion: () => Promise<void>
  saveSettings: (payload: SettingsUpdatePayload, markRestart?: boolean) => Promise<SettingsResponse>
  switchMode: (mode: RotationMode, fixedAccountId?: string) => Promise<void>
  restartEngine: () => Promise<void>
  checkAccountIP: (id: string) => Promise<IPCheckResult>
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
    setOnUnauthorized(() => {
      set({ authenticated: false })
    })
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
      await api<StatusResponse>("/api/status", { skipUnauthorizedRedirect: true })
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
    clearStoredAuth()
    set({
      authenticated: false,
      status: null,
      accounts: [],
      settings: null,
      updateDialogOpen: false,
      commandOpen: false,
    })
  },

  refreshCore: async (silent = false) => {
    if (!silent) set({ loading: true })
    try {
      const [status, accounts] = await Promise.all([
        api<StatusResponse>("/api/status"),
        api<Account[]>("/api/accounts"),
      ])
      set({ status, accounts, lastUpdated: new Date() })
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401) && !silent) {
        toast.error(err instanceof ApiError ? err.message : "Failed to refresh status")
      }
    } finally {
      if (!silent) set({ loading: false })
    }
  },

  loadSettings: async () => {
    try {
      const settings = await api<SettingsResponse>("/api/settings")
      set({ settings })
      return settings
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to load settings")
      }
      return null
    }
  },

  loadVersion: async () => {
    try {
      const versionInfo = await api<VersionResponse>("/api/version")
      set({ versionInfo })
    } catch {
      /* ignore */
    }
  },

  saveSettings: async (payload, markRestart = true) => {
    const updated = await api<SettingsResponse>("/api/settings", {
      method: "PUT",
      body: payload,
    })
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
    const body: { mode: RotationMode; fixed_account_id?: string } = { mode }
    if (mode === "fixed" && fixedAccountId !== undefined) {
      body.fixed_account_id = fixedAccountId
    }
    await api("/api/engine/mode", { method: "POST", body })
    set({ pendingRestart: true })
    toast.success(
      mode === "fixed"
        ? "Fixed node saved — restart engine to apply"
        : `Mode set to ${mode} — restart engine to apply`
    )
    await get().refreshCore(true)
  },

  restartEngine: async () => {
    set({ restarting: true })
    try {
      await api("/api/engine/restart", { method: "POST" })
      set({ pendingRestart: false })
      toast.success("MASQUE engine restarting…")
      setTimeout(() => {
        void get().refreshCore(true)
      }, 900)
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to restart engine")
      }
    } finally {
      set({ restarting: false })
    }
  },

  checkAccountIP: async (id) => {
    const result = await api<IPCheckResult>(`/api/accounts/${encodeURIComponent(id)}/ip`)
    set((s) => ({ ipCache: { ...s.ipCache, [id]: result } }))
    return result
  },
}))

export function getSelectableFixedAccounts(accounts: Account[]): Account[] {
  const outerIds = new Set(accounts.filter((a) => a.gool_outer_id).map((a) => a.gool_outer_id as string))
  const ready = new Set(accounts.filter((a) => a.enabled && a.protocol === "masque").map((a) => a.id))
  return accounts.filter((a) => ready.has(a.id) && !outerIds.has(a.id) && (!a.gool_outer_id || ready.has(a.gool_outer_id)))
}

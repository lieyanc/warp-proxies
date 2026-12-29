export type RotationMode = "urltest" | "random" | "roundrobin" | "fixed"
export type LogLevel = "debug" | "info" | "warn" | "error"
export type UpdateChannel = "stable" | "dev"
export type UpdateSource = "github" | "proxy"
export type UpdateState = "idle" | "checking" | "downloading" | "ready" | "applying" | "failed"

export interface StatusResponse {
  running: boolean
  mode: RotationMode
  fixed_account_id: string
  log_level: LogLevel
  account_count: number
  total_accounts: number
  accounts_revision?: string
  pending_restart?: boolean
  active_mode?: RotationMode | ""
  active_tunnels?: number
  socks_addr?: string
  http_addr?: string
  masque_enabled: number
  legacy_wg_count: number
  upgrade_blocked?: string
  account_migration_required?: boolean
  clash_api_port?: number
  current: string
  proxy_host: string
  socks_port: number
  http_port: number
  web_addr: string
  version: string
  commit: string
}

export interface Account {
  id: string
  name: string
  protocol: "masque" | "wireguard"
  public_key: string
  peer_public_key: string
  endpoint: string
  endpoint_port: number
  sni?: string
  ipv4: string
  ipv6: string
  enabled: boolean
  created_at: string
}

export interface UpdateSettings {
  enabled: boolean
  channel: UpdateChannel
  check_interval: number
  source: UpdateSource
  proxy_url: string
  repo: string
}

export interface SettingsResponse {
  proxy_host: string
  socks_port: number
  http_port: number
  proxy_user: string
  proxy_pass_set: boolean
  web_addr: string
  web_user: string
  web_pass_set: boolean
  clash_api_port?: number
  log_level: LogLevel
  rotation_mode: RotationMode
  fixed_account_id: string
  urltest_url: string
  urltest_interval: number
  urltest_tolerance: number
  random_interval: number
  update: UpdateSettings
}

export interface SettingsUpdatePayload {
  proxy_host?: string
  socks_port?: number
  http_port?: number
  proxy_user?: string
  proxy_pass?: string
  clear_proxy_pass?: boolean
  web_addr?: string
  web_user?: string
  web_pass?: string
  clear_web_pass?: boolean
  disable_clash_api?: boolean
  log_level?: LogLevel
  rotation_mode?: RotationMode
  fixed_account_id?: string
  urltest_url?: string
  urltest_interval?: number
  urltest_tolerance?: number
  random_interval?: number
  update?: Partial<UpdateSettings>
}

export interface VersionResponse {
  version: string
  commit: string
  build_time: string
  update_channel: UpdateChannel
  update_repo: string
  update_source: UpdateSource
}

export interface UpdateStatus {
  state: UpdateState
  current_version: string
  current_commit: string
  latest_version?: string
  is_prerelease?: boolean
  release_notes?: string
  has_update: boolean
  progress: number
  download_progress: number
  error?: string
  last_check?: string
}

export interface UpdateCheckResult {
  current_version: string
  current_commit: string
  latest_version?: string
  channel: UpdateChannel
  has_update: boolean
  is_prerelease?: boolean
  release_notes?: string
  checked_at: string
}

export interface IPCheckResult {
  ip: string
  warp: string
  loc: string
  colo: string
}

const AUTH_STORAGE_KEY = "warp_auth"

let onUnauthorizedHandler: (() => void) | null = null

export function setOnUnauthorized(handler: () => void) {
  onUnauthorizedHandler = handler
}

export function getStoredAuth(): string | null {
  try {
    return window.localStorage.getItem(AUTH_STORAGE_KEY)
  } catch {
    return null
  }
}

export function setStoredAuth(user: string, pass: string) {
  const bytes = new TextEncoder().encode(`${user}:${pass}`)
  let binary = ""
  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }
  const encoded = btoa(binary)
  try {
    window.localStorage.setItem(AUTH_STORAGE_KEY, encoded)
  } catch {
    /* ignore storage failures */
  }
}

export function clearStoredAuth() {
  try {
    window.localStorage.removeItem(AUTH_STORAGE_KEY)
  } catch {
    /* ignore storage failures */
  }
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = "ApiError"
    this.status = status
  }
}

interface ApiOptions {
  method?: string
  body?: unknown
  signal?: AbortSignal
  timeoutMs?: number
  skipUnauthorizedRedirect?: boolean
}

export async function request(path: string, options: ApiOptions = {}): Promise<Response> {
  const headers: Record<string, string> = {}
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json"
  }
  const authToken = getStoredAuth()
  if (authToken) {
    headers["Authorization"] = `Basic ${authToken}`
  }

  const method = options.method ?? (options.body !== undefined ? "POST" : "GET")
  const res = await fetch(path, {
    method,
    headers,
    signal: options.signal,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  })

  if (res.status === 401) {
    if (!options.signal?.aborted && !options.skipUnauthorizedRedirect && authToken === getStoredAuth()) {
      clearStoredAuth()
      onUnauthorizedHandler?.()
    }
    throw new ApiError("Unauthorized", 401)
  }

  return res
}

export async function api<T = unknown>(path: string, options: ApiOptions = {}): Promise<T> {
  const timeout = options.timeoutMs ?? (options.body === undefined && !options.method ? 30000 : 0)
  if (!timeout || options.signal?.aborted) return fetchJSON<T>(path, options)

  // The deadline covers reading the body too. Release the timer and caller
  // listener immediately, including in browsers without AbortSignal.any.
  const controller = new AbortController()
  const abort = () => controller.abort()
  const timer = setTimeout(abort, timeout)
  options.signal?.addEventListener("abort", abort, { once: true })
  try {
    return await fetchJSON<T>(path, { ...options, signal: controller.signal })
  } finally {
    clearTimeout(timer)
    options.signal?.removeEventListener("abort", abort)
  }
}

async function fetchJSON<T>(path: string, options: ApiOptions): Promise<T> {
  const res = await request(path, options)
  const text = await res.text()
  let parsed: unknown = null
  if (text) {
    try {
      parsed = JSON.parse(text)
    } catch {
      if (res.ok) throw new ApiError("Invalid JSON response", res.status)
      parsed = { error: text }
    }
  }

  if (!res.ok) {
    const errMsg =
      typeof parsed === "object" && parsed !== null && "error" in parsed && typeof (parsed as { error: unknown }).error === "string"
        ? (parsed as { error: string }).error
        : res.statusText || `HTTP ${res.status}`
    throw new ApiError(errMsg, res.status)
  }

  return parsed as T
}

export async function copyText(text: string): Promise<void> {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text)
    return
  }
  const area = document.createElement("textarea")
  area.value = text
  area.style.position = "fixed"
  area.style.opacity = "0"
  document.body.appendChild(area)
  area.select()
  document.execCommand("copy")
  area.remove()
}

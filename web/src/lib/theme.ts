import { create } from "zustand"

export type ThemeMode = "auto" | "light" | "dark"

const THEME_KEY = "ui_theme"
const VALID: ReadonlySet<string> = new Set(["auto", "light", "dark"])

function storedMode(): ThemeMode {
  try {
    const v = window.localStorage.getItem(THEME_KEY) || ""
    if (VALID.has(v)) return v as ThemeMode
  } catch {
    /* storage unavailable */
  }
  return "auto"
}

function resolve(mode: ThemeMode): "light" | "dark" {
  if (mode === "light" || mode === "dark") return mode
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light"
}

function apply(mode: ThemeMode) {
  const resolved = resolve(mode)
  document.documentElement.classList.toggle("dark", resolved === "dark")
  document.documentElement.style.colorScheme = resolved
}

interface ThemeState {
  mode: ThemeMode
  resolved: "light" | "dark"
  setMode: (mode: ThemeMode) => void
}

export const useTheme = create<ThemeState>((set) => ({
  mode: storedMode(),
  resolved: resolve(storedMode()),
  setMode: (mode) => {
    const target: ThemeMode = VALID.has(mode) ? mode : "auto"
    try {
      window.localStorage.setItem(THEME_KEY, target)
    } catch {
      /* storage unavailable */
    }
    apply(target)
    set({ mode: target, resolved: resolve(target) })
  },
}))

apply(useTheme.getState().mode)

if (typeof window !== "undefined" && window.matchMedia) {
  const media = window.matchMedia("(prefers-color-scheme: dark)")
  const onChange = () => {
    if (useTheme.getState().mode === "auto") {
      apply("auto")
      useTheme.setState({ resolved: resolve("auto") })
    }
  }
  if (typeof media.addEventListener === "function") media.addEventListener("change", onChange)
  else if (typeof media.addListener === "function") media.addListener(onChange)
}

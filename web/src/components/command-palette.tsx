import {
  ActivityIcon,
  DownloadIcon,
  MonitorIcon,
  MoonIcon,
  NetworkIcon,
  RefreshCwIcon,
  RotateCwIcon,
  SettingsIcon,
  ShuffleIcon,
  SunIcon,
  TerminalIcon,
} from "lucide-react"

import { useTheme } from "@/lib/theme"
import type { RotationMode } from "@/lib/types"
import { useApp } from "@/store/app"
import { useUpdate } from "@/store/update"
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command"

const MODES: Array<{ value: RotationMode; label: string }> = [
  { value: "urltest", label: "Switch mode to URLTest" },
  { value: "random", label: "Switch mode to Random" },
  { value: "roundrobin", label: "Switch mode to RoundRobin" },
  { value: "fixed", label: "Switch mode to Fixed" },
]

export function CommandPalette() {
  const open = useApp((s) => s.commandOpen)
  const setOpen = useApp((s) => s.setCommandOpen)
  const setPage = useApp((s) => s.setPage)
  const openSettings = useApp((s) => s.openSettings)
  const setUpdateDialogOpen = useApp((s) => s.setUpdateDialogOpen)
  const restartEngine = useApp((s) => s.restartEngine)
  const switchMode = useApp((s) => s.switchMode)
  const refreshCore = useApp((s) => s.refreshCore)
  const setTheme = useTheme((s) => s.setMode)

  function run(fn: () => void) {
    setOpen(false)
    fn()
  }

  return (
    <CommandDialog open={open} onOpenChange={setOpen}>
      <Command>
        <CommandInput placeholder="Type a command or navigate…" />
        <CommandList>
          <CommandEmpty>No matching commands.</CommandEmpty>

          <CommandGroup heading="Navigation">
            <CommandItem onSelect={() => run(() => setPage("overview"))}>
              <ActivityIcon />
              Overview
            </CommandItem>
            <CommandItem onSelect={() => run(() => setPage("accounts"))}>
              <NetworkIcon />
              Accounts
            </CommandItem>
            <CommandItem onSelect={() => run(() => setPage("logs"))}>
              <TerminalIcon />
              Live Logs
            </CommandItem>
            <CommandItem onSelect={() => run(() => openSettings("proxy"))}>
              <SettingsIcon />
              Settings
            </CommandItem>
            <CommandItem onSelect={() => run(() => setUpdateDialogOpen(true))}>
              <DownloadIcon />
              Software Update
            </CommandItem>
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading="Engine Actions">
            <CommandItem onSelect={() => run(() => void restartEngine())}>
              <RotateCwIcon />
              Restart MASQUE Engine
            </CommandItem>
            <CommandItem onSelect={() => run(() => void refreshCore())}>
              <RefreshCwIcon />
              Refresh Status &amp; Accounts
            </CommandItem>
            <CommandItem
              onSelect={() =>
                run(() => {
                  setUpdateDialogOpen(true)
                  void useUpdate.getState().check()
                })
              }
            >
              <DownloadIcon />
              Check for Updates Now
            </CommandItem>
            {MODES.map((m) => (
              <CommandItem key={m.value} onSelect={() => run(() => void switchMode(m.value))}>
                <ShuffleIcon />
                {m.label}
              </CommandItem>
            ))}
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading="Appearance">
            <CommandItem onSelect={() => run(() => setTheme("light"))}>
              <SunIcon />
              Theme: Light
            </CommandItem>
            <CommandItem onSelect={() => run(() => setTheme("dark"))}>
              <MoonIcon />
              Theme: Dark
            </CommandItem>
            <CommandItem onSelect={() => run(() => setTheme("auto"))}>
              <MonitorIcon />
              Theme: System
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}

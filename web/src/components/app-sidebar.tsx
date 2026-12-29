import {
  ActivityIcon,
  LogOutIcon,
  NetworkIcon,
  RadioIcon,
  SettingsIcon,
  TerminalIcon,
} from "lucide-react"

import { cn } from "@/lib/utils"
import { useApp, type PageId } from "@/store/app"
import { useUpdate } from "@/store/update"
import { Badge } from "@/components/ui/badge"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarSeparator,
  useSidebar,
} from "@/components/ui/sidebar"

const PRIMARY_NAV: Array<{ id: PageId; label: string; icon: typeof ActivityIcon }> = [
  { id: "overview", label: "Overview", icon: ActivityIcon },
  { id: "accounts", label: "Accounts", icon: NetworkIcon },
]

const SYSTEM_NAV: Array<{ id: PageId; label: string; icon: typeof TerminalIcon }> = [
  { id: "logs", label: "Live Logs", icon: TerminalIcon },
  { id: "settings", label: "Settings", icon: SettingsIcon },
]

export function AppSidebar() {
  const page = useApp((s) => s.page)
  const setPage = useApp((s) => s.setPage)
  const status = useApp((s) => s.status)
  const authRequired = useApp((s) => s.authRequired)
  const logout = useApp((s) => s.logout)
  const setUpdateDialogOpen = useApp((s) => s.setUpdateDialogOpen)
  const snapshot = useUpdate((s) => s.snapshot)
  const { setOpenMobile } = useSidebar()

  const hasUpdate = Boolean(snapshot?.has_update || snapshot?.state === "ready")

  function navigate(target: PageId) {
    setPage(target)
    setOpenMobile(false)
  }

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader className="h-13 justify-center border-b border-sidebar-border px-3">
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              size="lg"
              onClick={() => navigate("overview")}
              className="data-[state=open]:bg-sidebar-accent"
            >
              <div className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-brand text-white shadow-xs">
                <RadioIcon className="size-4" />
              </div>
              <div className="grid flex-1 text-left text-sm leading-tight">
                <span className="truncate font-semibold tracking-tight">WARP Proxies</span>
                <span className="truncate text-xs text-muted-foreground">MASQUE Pool</span>
              </div>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>

      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupLabel>Proxy Pool</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {PRIMARY_NAV.map((item) => (
                <SidebarMenuItem key={item.id}>
                  <SidebarMenuButton
                    isActive={page === item.id}
                    tooltip={item.label}
                    onClick={() => navigate(item.id)}
                  >
                    <item.icon />
                    <span>{item.label}</span>
                  </SidebarMenuButton>
                  {item.id === "accounts" && status && (
                    <SidebarMenuBadge className="tabular-nums">{status.total_accounts}</SidebarMenuBadge>
                  )}
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>

        <SidebarGroup>
          <SidebarGroupLabel>Operations</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {SYSTEM_NAV.map((item) => (
                <SidebarMenuItem key={item.id}>
                  <SidebarMenuButton
                    isActive={page === item.id}
                    tooltip={item.label}
                    onClick={() => navigate(item.id)}
                  >
                    <item.icon />
                    <span>{item.label}</span>
                  </SidebarMenuButton>
                  {item.id === "settings" && hasUpdate && (
                    <SidebarMenuBadge>
                      <span className="size-2 rounded-full bg-success" aria-label="Update available" />
                    </SidebarMenuBadge>
                  )}
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      <SidebarFooter className="gap-2 border-t border-sidebar-border p-2">
        <div className="flex items-center justify-between gap-2 rounded-lg bg-sidebar-accent/40 px-2.5 py-2 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-0">
          <div className="flex items-center gap-2 group-data-[collapsible=icon]:gap-0">
            <span
              className={cn(
                "size-2 shrink-0 rounded-full",
                status?.running ? "bg-success shadow-[0_0_6px_var(--success)]" : "bg-destructive"
              )}
            />
            <span className="truncate text-xs font-medium group-data-[collapsible=icon]:hidden">
              {status?.running ? "Engine Running" : "Engine Stopped"}
            </span>
          </div>
          {status?.mode && (
            <Badge
              variant="outline"
              className="text-[10px] uppercase group-data-[collapsible=icon]:hidden"
            >
              {status.active_mode || status.mode}
            </Badge>
          )}
        </div>

        <SidebarSeparator className="mx-0" />

        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              size="sm"
              tooltip="Software Update"
              onClick={() => {
                setUpdateDialogOpen(true)
                setOpenMobile(false)
              }}
              className="text-muted-foreground"
            >
              <span className="truncate font-mono text-xs tabular-nums">
                {snapshot?.current_version || status?.version || "dev"}
              </span>
              {hasUpdate && <span className="ml-auto size-2 rounded-full bg-success" />}
            </SidebarMenuButton>
          </SidebarMenuItem>

          {authRequired && (
            <SidebarMenuItem>
              <SidebarMenuButton
                size="sm"
                tooltip="Sign out"
                onClick={logout}
                className="text-muted-foreground hover:text-destructive"
              >
                <LogOutIcon />
                <span>Sign out</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          )}
        </SidebarMenu>
      </SidebarFooter>
    </Sidebar>
  )
}
